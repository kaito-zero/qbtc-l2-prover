//! A batch as a chain of roots (design notes, section 25.8).
//!
//! A batch moves the committed state root to a new one in segments, each with
//! its own proof and its own public old and new root:
//!
//! 1. deposits, each one update: a credit into an account that exists
//!    ([`Kind::Plain`]) or the opening of one on an empty leaf ([`Kind::Create`]);
//! 2. at most one batch of transfers ([`TransferAir`]);
//! 3. live single exits, each one update ([`Kind::LiveExit`]).
//!
//! L1 checks that the roots chain from its committed root to the batch's new
//! one, and reads the money that has to move from the public values: what the
//! deposits credit, what the exits debit, and the transfer fees.
//!
//! Every segment proof carries the batch's payout hash as nine more public
//! values, through [`Bound`]. No constraint reads them; the transcript absorbs
//! every public value, so a proof made for one set of payouts does not verify
//! for another, and a miner cannot copy the batch with its own address
//! (section 25.4).

use p3_air::{Air, AirBuilder, BaseAir};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_mersenne_31::Mersenne31 as F;
use p3_uni_stark::{
    Proof, prove, prove_with_preprocessed, setup_preprocessed, verify, verify_with_preprocessed,
};
use qbtc_l2_state::hash::{Digest, Hasher};
use qbtc_l2_state::keytree::Signer;
use qbtc_l2_state::limbs::{LIMB_BITS, PKH_LIMBS, pkh_to_limbs};
use qbtc_l2_state::state::{Account, StateTree, Transfer};

use crate::config::{Config, Fri, config};
use crate::transfer::{self, TransferAir};
use crate::update::{self, Delta, Kind, Update, UpdateAir};

/// Any AIR with the payout hash appended to its public values.
#[derive(Clone, Copy, Debug)]
pub struct Bound<A>(pub A);

impl<A: BaseAir<F>> BaseAir<F> for Bound<A> {
    fn width(&self) -> usize {
        self.0.width()
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        self.0.preprocessed_trace()
    }
    fn preprocessed_width(&self) -> usize {
        self.0.preprocessed_width()
    }
    fn num_periodic_columns(&self) -> usize {
        self.0.num_periodic_columns()
    }
    fn periodic_columns(&self) -> std::borrow::Cow<'_, [Vec<F>]> {
        self.0.periodic_columns()
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        self.0.main_next_row_columns()
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        self.0.preprocessed_next_row_columns()
    }
    fn num_constraints(&self) -> Option<usize> {
        self.0.num_constraints()
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        self.0.max_constraint_degree()
    }
    fn num_public_values(&self) -> usize {
        self.0.num_public_values() + PKH_LIMBS
    }
}

impl<AB: AirBuilder<F = F>, A: Air<AB>> Air<AB> for Bound<A> {
    fn eval(&self, builder: &mut AB) {
        // The inner AIR reads its public values by position from the start,
        // so the payout limbs after them are invisible to it.
        self.0.eval(builder);
    }
}

/// The payout hash as public values.
pub fn payout_limbs(payouts: &[u8; 32]) -> [F; PKH_LIMBS] {
    pkh_to_limbs(payouts)
}

/// What one segment does, in the terms L1 needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// A credit into an existing account, sweeping a DEPOSIT ticket.
    Deposit { index: u32, amount: u64 },
    /// A DEPOSIT ticket that opens an account.
    Create { index: u32, amount: u64, auth_root: Digest, owner: [u8; 32] },
    /// A batch of transfers proven at `height` rows.
    Transfers { height: usize, total_fees: u64 },
    /// A FORCE ticket paid: the account's whole balance leaves to its owner.
    LiveExit { index: u32, amount: u64, old_counter: u32 },
}

/// One segment: what it claims, the roots it moves between, and its proof.
pub struct Segment {
    pub step: Step,
    pub old_root: Digest,
    pub new_root: Digest,
    pub proof: Proof<Config>,
}

/// Why a batch was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    /// The segments are not deposits, then at most one transfer batch, then exits.
    Order(usize),
    /// A segment does not start where the one before it ended.
    Broken(usize),
    /// The last segment does not end at the batch's new root.
    WrongEnd,
    /// A segment's proof does not verify against what it claims.
    Proof(usize),
    /// An amount does not fit two thirty-bit limbs.
    Amount(usize),
    /// An opening names the all-zero owner, which no key hashes to.
    ZeroOwner(usize),
    /// Nothing to do.
    Empty,
}

/// What L1 takes from a valid batch.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub deposits: u64,
    pub exits: u64,
    pub fees: u64,
    /// The live exits, for paying their owners and closing their FORCE tickets.
    pub paid: Vec<(u32, u64, u32)>,
}

fn phase(step: &Step) -> u8 {
    match step {
        Step::Deposit { .. } | Step::Create { .. } => 0,
        Step::Transfers { .. } => 1,
        Step::LiveExit { .. } => 2,
    }
}

const AMOUNT_MAX: u64 = (1 << (2 * LIMB_BITS)) - 1;

fn bound_public(mut public: Vec<F>, payouts: &[u8; 32]) -> Vec<F> {
    public.extend_from_slice(&payout_limbs(payouts));
    public
}

/// The public values a segment's proof has to verify against.
pub fn segment_public(step: &Step, old_root: Digest, new_root: Digest, payouts: &[u8; 32]) -> Vec<F> {
    let public = match step {
        Step::Deposit { index, amount } => update::public_values(
            old_root,
            new_root,
            &Delta { credit: *amount, debit: 0, counter_step: 0 },
            *index,
        ),
        Step::Create { index, amount, auth_root, owner } => {
            update::create_public_values(old_root, new_root, *amount, *index, auth_root, owner)
        }
        Step::Transfers { total_fees, .. } => {
            let mut out = old_root.to_vec();
            out.extend_from_slice(&new_root);
            out.push(F::from_u64(total_fees & ((1 << LIMB_BITS) - 1)));
            out.push(F::from_u64(total_fees >> LIMB_BITS));
            out
        }
        Step::LiveExit { index, amount, old_counter } => {
            update::live_exit_public_values(old_root, new_root, *amount, *index, *old_counter)
        }
    };
    bound_public(public, payouts)
}

/// Check a batch the way L1 would, from its committed root.
pub fn verify_batch(
    committed_root: Digest,
    new_root: Digest,
    payouts: &[u8; 32],
    segments: &[Segment],
) -> Result<Summary, Reject> {
    if segments.is_empty() {
        return Err(Reject::Empty);
    }
    let cfg = config(Fri::default());
    let mut summary = Summary::default();
    let mut at = committed_root;
    let mut last_phase = 0u8;
    let mut transfers_seen = false;
    for (i, seg) in segments.iter().enumerate() {
        let p = phase(&seg.step);
        if p < last_phase || (p == 1 && transfers_seen) {
            return Err(Reject::Order(i));
        }
        last_phase = p;
        transfers_seen |= p == 1;
        if seg.old_root != at {
            return Err(Reject::Broken(i));
        }
        let public = segment_public(&seg.step, seg.old_root, seg.new_root, payouts);
        let ok = match &seg.step {
            Step::Deposit { amount, .. } | Step::Create { amount, .. } | Step::LiveExit { amount, .. }
                if *amount > AMOUNT_MAX =>
            {
                return Err(Reject::Amount(i));
            }
            Step::Create { owner, .. } if *owner == [0u8; 32] => return Err(Reject::ZeroOwner(i)),
            Step::Deposit { .. } => verify(&cfg, &Bound(UpdateAir::of(Kind::Plain)), &seg.proof, &public).is_ok(),
            Step::Create { .. } => verify(&cfg, &Bound(UpdateAir::of(Kind::Create)), &seg.proof, &public).is_ok(),
            Step::LiveExit { .. } => {
                verify(&cfg, &Bound(UpdateAir::of(Kind::LiveExit)), &seg.proof, &public).is_ok()
            }
            Step::Transfers { height, .. } => {
                // L1 holds one preprocessed commitment per accepted height.
                if !(10..=20).contains(&height.trailing_zeros()) || !height.is_power_of_two() {
                    false
                } else {
                    let air = Bound(TransferAir::with_height(*height));
                    match setup_preprocessed(&cfg, &air, height.trailing_zeros() as usize).ok().flatten() {
                        Some((_, vk)) => verify_with_preprocessed(&cfg, &air, &seg.proof, &public, Some(&vk)).is_ok(),
                        None => false,
                    }
                }
            }
        };
        if !ok {
            return Err(Reject::Proof(i));
        }
        match &seg.step {
            Step::Deposit { amount, .. } | Step::Create { amount, .. } => summary.deposits += amount,
            Step::Transfers { total_fees, .. } => summary.fees += total_fees,
            Step::LiveExit { index, amount, old_counter } => {
                summary.exits += amount;
                summary.paid.push((*index, *amount, *old_counter));
            }
        }
        at = seg.new_root;
    }
    if at != new_root {
        return Err(Reject::WrongEnd);
    }
    Ok(summary)
}

// --- the prover's side -------------------------------------------------------

fn prove_update(kind: Kind, update: &Update, step: Step, tree: &mut StateTree, h: &Hasher, payouts: &[u8; 32]) -> Segment {
    let old_root = tree.root();
    let (trace, _, _) = update::generate_trace(update);
    tree.set(h, update.index, update.new);
    let new_root = tree.root();
    let public = segment_public(&step, old_root, new_root, payouts);
    let cfg = config(Fri::default());
    let proof = prove(&cfg, &Bound(UpdateAir::of(kind)), trace, &public).expect("proving an update failed");
    Segment { step, old_root, new_root, proof }
}

/// Credit `amount` into the existing account at `index`.
pub fn prove_deposit(tree: &mut StateTree, h: &Hasher, index: u32, amount: u64, payouts: &[u8; 32]) -> Segment {
    let mut new = tree.account(index);
    new.balance += amount;
    let delta = Delta { credit: amount, debit: 0, counter_step: 0 };
    let update = Update::read(tree, index, new, delta);
    prove_update(Kind::Plain, &update, Step::Deposit { index, amount }, tree, h, payouts)
}

/// Open an account at the empty leaf `index`.
pub fn prove_create(
    tree: &mut StateTree,
    h: &Hasher,
    index: u32,
    amount: u64,
    auth_root: Digest,
    owner: [u8; 32],
    payouts: &[u8; 32],
) -> Segment {
    let new = Account { balance: amount, leaf_counter: 0, l2_auth_root: auth_root, l1_owner_pkh: owner };
    let delta = Delta { credit: amount, debit: 0, counter_step: 0 };
    let update = Update::read(tree, index, new, delta);
    prove_update(Kind::Create, &update, Step::Create { index, amount, auth_root, owner }, tree, h, payouts)
}

/// Pay out the whole balance of the account at `index`.
pub fn prove_live_exit(tree: &mut StateTree, h: &Hasher, index: u32, payouts: &[u8; 32]) -> Segment {
    let old = tree.account(index);
    let mut new = old;
    new.balance = 0;
    new.leaf_counter += 1;
    let delta = Delta { credit: 0, debit: old.balance, counter_step: 1 };
    let update = Update::read(tree, index, new, delta);
    let step = Step::LiveExit { index, amount: old.balance, old_counter: old.leaf_counter };
    prove_update(Kind::LiveExit, &update, step, tree, h, payouts)
}

/// Prove a batch of transfers at the smallest accepted height.
pub fn prove_transfers(
    tree: &mut StateTree,
    h: &Hasher,
    txs: &[(&Signer, Transfer)],
    payouts: &[u8; 32],
) -> Segment {
    let old_root = tree.root();
    let witnesses: Vec<_> = txs.iter().map(|(s, tx)| transfer::prepare(tree, h, s, tx)).collect();
    let new_root = tree.root();
    let total_fees = witnesses.iter().map(|w| w.tx.fee).sum();
    let height = (witnesses.len() * transfer::ROWS_PER_TRANSFER).next_power_of_two().max(1 << 10);
    let trace = transfer::generate_trace_at(&witnesses, height);
    let step = Step::Transfers { height, total_fees };
    let public = segment_public(&step, old_root, new_root, payouts);
    let cfg = config(Fri::default());
    let air = Bound(TransferAir::with_height(height));
    let (pd, _) = setup_preprocessed(&cfg, &air, height.trailing_zeros() as usize)
        .expect("preprocessing failed")
        .expect("the transfer AIR has preprocessed columns");
    let proof = prove_with_preprocessed(&cfg, &air, trace, &public, Some(&pd)).expect("proving transfers failed");
    Segment { step, old_root, new_root, proof }
}
