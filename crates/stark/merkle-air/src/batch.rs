//! A batch as a chain of roots (design notes, section 25.8).
//!
//! A batch moves the committed state root to a new one in segments, each with
//! its own proof and its own public old and new root:
//!
//! 1. deposits: credits into accounts that exist ([`Kind::Deposit`]) and
//!    openings of new ones on empty leaves ([`Kind::Opening`]);
//! 2. at most one batch of transfers ([`TransferAir`]);
//! 3. live single exits ([`Kind::LiveExit`]).
//!
//! The first and third are lists: one [`MultiAir`] proof covers every update
//! of its kind, and binds the list by a digest L1 recomputes.
//!
//! L1 checks that the roots chain from its committed root to the batch's new
//! one, and reads the money that has to move from the lists and the public
//! values: what the deposits credit, what the exits debit, and the transfer fees.
//!
//! Every segment proof carries the batch's payout hash as nine more public
//! values, through [`Bound`]. No constraint reads them; the transcript absorbs
//! every public value, so a proof made for one set of payouts does not verify
//! for another, and a miner cannot copy the batch with its own address
//! (section 25.4).

use p3_air::{Air, AirBuilder, BaseAir};
use p3_field::PrimeField32;
use p3_matrix::dense::RowMajorMatrix;
use p3_mersenne_31::Mersenne31 as F;
use p3_uni_stark::{Proof, prove_with_preprocessed, setup_preprocessed};
use qbtc_l2_state::hash::{Digest, Hasher};
use qbtc_l2_state::keytree::Signer;
use qbtc_l2_state::limbs::{LIMB_BITS, PKH_LIMBS, pkh_to_limbs};
use qbtc_l2_state::state::{Account, StateTree, Transfer};

use crate::config::{Config, Fri, config};
use crate::multi::{self, Kind, MultiAir, Record};
use crate::transfer::{self, Entry, MAX_MONEY, TransferAir};
use crate::update::{Delta, PATH_LEVELS, Update};
use crate::verifier::{Circuit, check_proof};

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
    /// Updates of one kind, proven at `height` rows: DEPOSIT tickets swept into
    /// existing accounts or opening new ones, or FORCE tickets paid.
    Updates { kind: Kind, height: usize, records: Vec<Record> },
    /// Transfers in order, proven at `height` rows.
    Transfers { height: usize, list: Vec<Entry> },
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
    /// A segment's list is empty, or has an entry of the wrong form: an index
    /// past the tree, a counter past the field, an amount past two thirty-bit
    /// limbs, or an account identity where the kind has none or the reverse.
    /// The circuit sees field elements, so L1 has to refuse these before it
    /// folds them, or two lists could share a digest. The same holds for the
    /// list of transfers.
    Record(usize),
    /// A height L1 holds no key for.
    Height(usize),
    /// An opening names the all-zero owner, which no key hashes to.
    ZeroOwner(usize),
    /// The amounts add up to more than fits.
    Overflow,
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
        Step::Updates { kind: Kind::Deposit | Kind::Opening, .. } => 0,
        Step::Transfers { .. } => 1,
        Step::Updates { kind: Kind::LiveExit, .. } => 2,
    }
}

const AMOUNT_MAX: u64 = (1 << (2 * LIMB_BITS)) - 1;

/// Trace heights L1 keeps a key for, as logarithms.
pub const TRANSFER_HEIGHTS: core::ops::RangeInclusive<u32> = 10..=20;
pub const UPDATE_HEIGHTS: core::ops::RangeInclusive<u32> = 7..=16;

fn accepted(height: usize, range: core::ops::RangeInclusive<u32>) -> bool {
    height.is_power_of_two() && range.contains(&height.trailing_zeros())
}

/// Whether a record means the same thing to L1 and to the circuit.
fn well_formed(kind: Kind, r: &Record) -> bool {
    r.index < 1 << PATH_LEVELS
        && r.old_counter < F::ORDER_U32
        && r.amount <= AMOUNT_MAX
        && r.opened.is_some() == (kind == Kind::Opening)
        && (kind == Kind::LiveExit || r.old_counter == 0)
}

fn bound_public(mut public: Vec<F>, payouts: &[u8; 32]) -> Vec<F> {
    public.extend_from_slice(&payout_limbs(payouts));
    public
}

/// The public values a segment's proof has to verify against.
pub fn segment_public(step: &Step, old_root: Digest, new_root: Digest, payouts: &[u8; 32]) -> Vec<F> {
    let public = match step {
        Step::Updates { records, .. } => {
            multi::public_values(old_root, new_root, multi::records_digest(&Hasher::new(), records))
        }
        Step::Transfers { list, .. } => {
            let fees = list.iter().map(|e| e.fee).sum();
            let digest = transfer::list_digest(&Hasher::new(), list);
            transfer::public_values(old_root, new_root, fees, digest)
        }
    };
    bound_public(public, payouts)
}

fn add(total: &mut u64, amount: u64) -> Result<(), Reject> {
    *total = total.checked_add(amount).ok_or(Reject::Overflow)?;
    Ok(())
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
        // The cheap checks first.
        match &seg.step {
            Step::Updates { kind, height, records } => {
                if !accepted(*height, UPDATE_HEIGHTS) {
                    return Err(Reject::Height(i));
                }
                if records.is_empty()
                    || records.len() > MultiAir::with_height(*kind, *height).slots()
                    || !records.iter().all(|r| well_formed(*kind, r))
                {
                    return Err(Reject::Record(i));
                }
                if records.iter().any(|r| matches!(r.opened, Some((_, owner)) if owner == [0; 32])) {
                    return Err(Reject::ZeroOwner(i));
                }
            }
            Step::Transfers { height, list } => {
                if !accepted(*height, TRANSFER_HEIGHTS) {
                    return Err(Reject::Height(i));
                }
                let sane = |e: &Entry| {
                    e.sender < 1 << PATH_LEVELS
                        && e.recipient < 1 << PATH_LEVELS
                        && e.amount <= MAX_MONEY
                        && e.fee <= MAX_MONEY
                };
                if list.is_empty()
                    || list.len() > TransferAir::with_height(*height).slots()
                    || !list.iter().all(sane)
                {
                    return Err(Reject::Record(i));
                }
                let mut fees = 0;
                list.iter().try_for_each(|e| add(&mut fees, e.fee))?;
                if fees > MAX_MONEY {
                    return Err(Reject::Overflow);
                }
            }
        }
        let public = segment_public(&seg.step, seg.old_root, seg.new_root, payouts);
        let ok = match &seg.step {
            Step::Updates { kind, height, .. } => {
                let air = Bound(MultiAir::with_height(*kind, *height));
                let circuit = Circuit::Updates(*kind);
                check_proof!(circuit, air, height.trailing_zeros(), &seg.proof, &public)
            }
            Step::Transfers { height, .. } => {
                let air = Bound(TransferAir::with_height(*height));
                check_proof!(Circuit::Transfer, air, height.trailing_zeros(), &seg.proof, &public)
            }
        };
        if !ok {
            return Err(Reject::Proof(i));
        }
        match &seg.step {
            Step::Updates { kind, records, .. } => {
                for r in records {
                    if *kind == Kind::LiveExit {
                        add(&mut summary.exits, r.amount)?;
                        summary.paid.push((r.index, r.amount, r.old_counter));
                    } else {
                        add(&mut summary.deposits, r.amount)?;
                    }
                }
            }
            Step::Transfers { list, .. } => {
                list.iter().try_for_each(|e| add(&mut summary.fees, e.fee))?;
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

/// Prove at a height. A macro for the reason `check_proof` is one.
macro_rules! prove_at {
    ($air:expr, $height:expr, $trace:expr, $public:expr) => {{
        let (cfg, air) = (config(Fri::default()), $air);
        let (pd, _) = setup_preprocessed(&cfg, &air, $height.trailing_zeros() as usize)
            .expect("preprocessing failed")
            .expect("the AIR has preprocessed columns");
        prove_with_preprocessed(&cfg, &air, $trace, $public, Some(&pd)).expect("proving failed")
    }};
}

/// Apply a list of updates of one kind to the tree and prove them together.
/// `write` gives the new account and its record from the old one.
fn prove_updates<T>(
    tree: &mut StateTree,
    h: &Hasher,
    kind: Kind,
    items: &[T],
    payouts: &[u8; 32],
    write: impl Fn(&T, &dyn Fn(u32) -> Account) -> (Account, Record),
) -> Segment {
    let old_root = tree.root();
    let mut updates = Vec::with_capacity(items.len());
    let mut records = Vec::with_capacity(items.len());
    for item in items {
        let (new, record) = write(item, &|index| tree.account(index));
        let delta = if kind == Kind::LiveExit {
            Delta { credit: 0, debit: record.amount, counter_step: 1 }
        } else {
            Delta { credit: record.amount, debit: 0, counter_step: 0 }
        };
        updates.push(Update::read(tree, record.index, new, delta));
        tree.set(h, record.index, new);
        records.push(record);
    }
    let air = MultiAir::new(kind, items.len());
    let (trace, new_root, _) = multi::generate_trace(&air, old_root, &updates);
    assert_eq!(new_root, tree.root(), "the trace and the tree disagree");
    let height = air.height();
    let step = Step::Updates { kind, height, records };
    let public = segment_public(&step, old_root, new_root, payouts);
    let proof = prove_at!(Bound(air), height, trace, &public);
    Segment { step, old_root, new_root, proof }
}

/// Credit each amount into the existing account at its index.
pub fn prove_deposits(
    tree: &mut StateTree,
    h: &Hasher,
    deposits: &[(u32, u64)],
    payouts: &[u8; 32],
) -> Segment {
    prove_updates(tree, h, Kind::Deposit, deposits, payouts, |&(index, amount), account| {
        let mut new = account(index);
        new.balance += amount;
        (new, Record { index, amount, old_counter: 0, opened: None })
    })
}

/// One account to open.
#[derive(Clone, Debug)]
pub struct Opening {
    pub index: u32,
    pub amount: u64,
    pub auth_root: Digest,
    pub owner: [u8; 32],
}

/// Open each account at its empty leaf.
pub fn prove_openings(
    tree: &mut StateTree,
    h: &Hasher,
    openings: &[Opening],
    payouts: &[u8; 32],
) -> Segment {
    prove_updates(tree, h, Kind::Opening, openings, payouts, |o, _| {
        let new = Account {
            balance: o.amount,
            leaf_counter: 0,
            l2_auth_root: o.auth_root,
            l1_owner_pkh: o.owner,
        };
        let opened = Some((o.auth_root, o.owner));
        (new, Record { index: o.index, amount: o.amount, old_counter: 0, opened })
    })
}

/// Pay out the whole balance of each account.
pub fn prove_live_exits(
    tree: &mut StateTree,
    h: &Hasher,
    indices: &[u32],
    payouts: &[u8; 32],
) -> Segment {
    prove_updates(tree, h, Kind::LiveExit, indices, payouts, |&index, account| {
        let old = account(index);
        let mut new = old;
        new.balance = 0;
        new.leaf_counter += 1;
        (new, Record { index, amount: old.balance, old_counter: old.leaf_counter, opened: None })
    })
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
    let list = txs.iter().map(|(_, tx)| Entry::from(tx)).collect();
    let height = (witnesses.len() * transfer::ROWS_PER_TRANSFER).next_power_of_two().max(1 << 10);
    let trace = transfer::generate_trace_at(&witnesses, height);
    let step = Step::Transfers { height, list };
    let public = segment_public(&step, old_root, new_root, payouts);
    let proof = prove_at!(Bound(TransferAir::with_height(height)), height, trace, &public);
    Segment { step, old_root, new_root, proof }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The state here refuses balances past the supply, so no batch it builds
    /// gets this far. Another prover's could: amounts are only held to two limbs.
    #[test]
    fn a_sum_that_overflows_is_refused() {
        let mut total = u64::MAX - AMOUNT_MAX;
        assert_eq!(add(&mut total, AMOUNT_MAX), Ok(()));
        assert_eq!(add(&mut total, 1), Err(Reject::Overflow));
    }
}
