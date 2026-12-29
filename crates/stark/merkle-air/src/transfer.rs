//! The transfer circuit.
//!
//! One transfer is 662 rows:
//!
//! ```text
//!     0        the transaction digest
//!     1..64    the sender's account update
//!    65..128   the recipient's
//!   129..640   the signature
//!   641..660   the sender's WOTS+ key tree path
//!   661        the fold into the list of transfers
//! ```
//!
//! The signature runs before the key path so that the public key the chains
//! fold up to is the input the path's first row reads, one row later. Carrying
//! it the other way round would cost eight columns on every row to move a
//! digest across a boundary that two adjacent rows already share.
//!
//! ## What is proved
//!
//! The state transition: the two accounts move from the public old root to the
//! public new root, the sender's balance falls by the amount plus the fee, the
//! recipient's rises by the amount, the sender's counter steps by one and
//! equals the nonce the transaction claims, and the transaction digest is the
//! hash of the fields all of that used.
//!
//! The authorisation: 128 WOTS+ chains are walked from the positions the
//! transaction digest's own digits name to their ends, those ends fold into a
//! one-time public key, and that key sits at leaf `nonce` of the key tree whose
//! root is in the sender's account leaf. Since the nonce has to equal the
//! counter and the counter steps, a key signs once; a second transfer under the
//! same key has no satisfying trace rather than a forgeable signature.
//!
//! ## Why the digits cannot be chosen
//!
//! Two things hold them down, and it is worth being clear about which does
//! what, because they are often run together.
//!
//! The first is the element binding. A chain's digit is `w - 1` minus the
//! number of steps it applied, and the fifteen digits of one digest element
//! have to add back up to that element, at their weights, on the row that
//! closes it. So for a *given* transaction digest there is no freedom in the
//! digits at all: raising one is caught there, even when the chain was walked
//! forward so that the public key never moves.
//!
//! The second is the checksum, which the closing slots of the last five
//! elements carry. It is not there for that case; it is there for the forger
//! who goes looking for a *different* transfer whose digest happens to dominate
//! this one's digit by digit. Any such digest has a smaller checksum, and
//! reaching a smaller checksum digit means walking a chain backwards. Both
//! sides of the sum are accumulated across the region and compared on its last
//! row.
//!
//! ## Where the roots go
//!
//! Two updates, three roots. The sender's old root is the public one, the
//! sender's new root is the recipient's old root, and the recipient's new root
//! is the public new root. The middle one is carried in columns of its own
//! rather than exposed: it is an artefact of doing the updates one after the
//! other, and nothing outside the circuit should depend on the order.
//!
//! ## What is published
//!
//! The two roots, the fees, and a digest over the list of transfers: sender,
//! recipient, amount and fee of each, in order. L1 computes the digest from the
//! list the batch carries, so the list is the one that was proven. Anyone can
//! rebuild the state from it, and L1 can see that every recipient exists. The
//! nonce is left out, since the sender's counter gives it.
//!
//! ## Range checks
//!
//! Every value that enters the balance arithmetic is bounded here: the amount,
//! the fee, their sum, both new balances and the running fee total. L1 bounds
//! the published fields too, but the circuit does not lean on that.
//!
//! The sender's new balance needs both of its limbs checked. A payment of more
//! than the sender has makes the high limb negative, which in the field is a
//! large number and not an error.
//!
//! The bits go one a row into rows the hashing needs anyway, as in the exit and
//! update circuits.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_mersenne_31::Mersenne31 as F;
use qbtc_l2_state::hash::{DIGEST_ELEMS, Digest, Hasher};
use qbtc_l2_state::limbs::LIMB_BITS;
use qbtc_l2_state::keytree::Signer;
use qbtc_l2_state::state::{Account, LEAF_ELEMS, StateTree, Transfer};

use crate::perm::{self, DIGEST, WIDTH};

/// Levels in the state tree.
pub const PATH_LEVELS: usize = 30;

/// Rows one account update occupies: two leaf compressions and thirty path
/// levels, each done twice, old and new interleaved.
pub const UPDATE_ROWS: usize = 2 * (2 + PATH_LEVELS);

/// Levels in an account's WOTS+ key tree.
pub const KEY_PATH_LEVELS: usize = 20;

/// Winternitz chain length for w = 4: three steps from position 0 to the end.
pub const STEPS: usize = 3;

/// Rows one chain occupies: its steps, then the row folding its end into the
/// public key.
pub const ROWS_PER_CHAIN: usize = STEPS + 1;

/// Chains per signature, rounded up from the scheme's 125 to a power of two.
pub const CHAINS: usize = 128;

/// Digits an element's bits make at w = 4: thirty bits, two to a digit.
pub const DIGITS_PER_ELEMENT: usize = 15;

/// Chain slots an element gets: its digits, plus one that closes it.
pub const SLOTS_PER_ELEMENT: usize = 16;

/// Chains carrying checksum digits, in the closing slots of the last elements.
pub const CHECKSUM_CHAINS: usize = 5;

/// Closing slots before the checksum ones, which carry no digit at all.
pub const SPARE_ELEMENTS: usize = DIGEST - CHECKSUM_CHAINS;

/// Rows one signature occupies: 128 chains of three steps and a fold.
pub const SIGNATURE_ROWS: usize = CHAINS * ROWS_PER_CHAIN;

/// Where each region starts within a transfer.
pub const DIGEST_ROW: usize = 0;
pub const SENDER_BASE: usize = 1;
pub const RECIPIENT_BASE: usize = SENDER_BASE + UPDATE_ROWS;
pub const SIGNATURE_BASE: usize = RECIPIENT_BASE + UPDATE_ROWS;
pub const KEY_PATH_BASE: usize = SIGNATURE_BASE + SIGNATURE_ROWS;

/// The row that folds the transfer into the list, its last.
pub const FOLD_ROW: usize = KEY_PATH_BASE + KEY_PATH_LEVELS;

/// Rows one transfer occupies.
pub const ROWS_PER_TRANSFER: usize = FOLD_ROW + 1;

/// How a chain index and a step index combine into a tweak, so that no two hash
/// calls in the scheme share an input. Mirrors `Wots::walk`.
pub const fn tweak(chain: usize, step: usize) -> u32 {
    ((chain as u32) << 8) | step as u32
}

/// Limbs a balance or an amount takes.
pub const LIMBS: usize = 2;

/// Where the fields sit in a leaf preimage.
const BALANCE: usize = 0;
const COUNTER: usize = LIMBS;

// --- columns carried the length of a transfer -------------------------------

/// The transaction digest, produced on row 0 and read by the signature.
pub const TXD: usize = 0;

/// The transfer's own fields, in the order the digest hashes them.
pub const SENDER_ID: usize = TXD + DIGEST;
pub const RECIPIENT_ID: usize = SENDER_ID + 1;
pub const AMOUNT: usize = RECIPIENT_ID + 1;
pub const FEE: usize = AMOUNT + LIMBS;
pub const NONCE: usize = FEE + LIMBS;

/// The amount plus the fee, which is what leaves the sender.
pub const TOTAL: usize = NONCE + 1;

/// The root between the two updates.
pub const MID_ROOT: usize = TOTAL + LIMBS;

/// The new balances, carried so the range check has something to compare
/// against when its bits run out.
pub const SENDER_NEW: usize = MID_ROOT + DIGEST;
pub const RECIPIENT_NEW: usize = SENDER_NEW + LIMBS;

/// The fees this transfer and every one before it took, in two limbs.
///
/// Carried, so the bit-a-row range check can reach it the way it reaches the
/// new balances. The batch-level column it advances from is [`FEES`], which
/// holds what the transfers before this one took.
pub const FEES_NEW: usize = ROOM + LIMBS;

/// How much of the supply the recipient's new balance leaves unused:
/// `MAX_MONEY - recipient_new`, in the same two limbs. Range-checking this
/// rather than comparing directly is what makes the bound exact, since a
/// balance is wider than the field.
pub const ROOM: usize = RECIPIENT_NEW + LIMBS;

/// The root of the sender's WOTS+ key tree, read off its account leaf on row 1
/// and reached by the key path on its last row.
///
/// The only column the authorisation adds. Everything else it needs lives in
/// columns the update rows use and the signature rows do not.
pub const AUTH_ROOT: usize = FEES_NEW + LIMBS;

/// Where the carried block ends.
pub const CARRIED_END: usize = AUTH_ROOT + DIGEST;

/// One bit of a range-checked value, and those bits accumulated.
pub const RBIT: usize = CARRIED_END;

/// The fees the transfers before this one took, in two limbs.
///
/// Batch-level, like [`ROOT`]: held across a transfer and advanced at its last
/// row, so that it enters each transfer holding everything earlier. The last
/// transfer's [`FEES_NEW`] is what the batch publishes.
pub const FEES: usize = RBIT + 1;
pub const RACC: usize = FEES + LIMBS;

/// The state root this transfer starts from.
///
/// Carried across the whole batch rather than within a transfer: each transfer
/// begins where the one before it left off, so the public roots bind only the
/// two ends. A column rather than a public value per transfer, since a
/// constraint cannot index public values by row.
pub const ROOT: usize = RACC + 1;

/// The digest over the transfers before this one. Batch-level, like [`ROOT`].
pub const LIST: usize = ROOT + DIGEST;

// --- columns a region uses while it is running ------------------------------

/// The old side's running value: a leaf-hash intermediate, then the digest
/// climbing the old path. Also the key tree path's running digest.
pub const OLD: usize = LIST + DIGEST;

/// The same for the new side.
pub const NEW: usize = OLD + DIGEST;

/// The sibling at this level, shared by an update's two paths.
pub const SIB: usize = NEW + DIGEST;

/// Which side the running digest sits on, and the index still to be consumed.
pub const BIT: usize = SIB + DIGEST;
pub const IDX: usize = BIT + 1;

/// Borrows: one for the amount plus the fee, one for each account's balance.
pub const CARRY: usize = IDX + 1;
pub const SENDER_BORROW: usize = CARRY + 1;
pub const RECIPIENT_BORROW: usize = SENDER_BORROW + 1;

// --- the same columns, under the names the signature region uses ------------
//
// A region column is only ever read under its own region's marker, so the
// signature can spend the update's columns rather than ask for its own. The
// aliases are what keep that legible: `V` and `OLD` are one column, used by two
// regions that never share a row.

/// The value entering this row: the signature element on a chain's first row,
/// and the chain's end on its fold row. Shares the old side's digest columns.
pub const V: usize = OLD;

/// The running digest over the chain ends. Shares the new side's.
pub const ACC: usize = NEW;

/// Whether this row's step is applied. Boolean, and non-decreasing within a
/// chain. Shares the path bit, which is boolean on every row anyway.
pub const ACTIVE: usize = BIT;

/// Which chain this row belongs to; with the step index it makes the tweak.
/// Shares the path index.
pub const CHAIN: usize = IDX;

/// Flags applied so far in this chain. On a fold row this is the whole count,
/// and the chain's digit is `STEPS - APPLIED`.
pub const APPLIED: usize = SIB;

/// This element's digits accumulated back into the element, to be checked
/// against the transaction digest.
pub const BITACC: usize = SIB + 1;

/// The checksum as the message digits define it: the sum of `w - 1 - digit`.
pub const CSUM: usize = SIB + 2;

/// The checksum as the checksum digits spell it, so the two can be compared.
pub const CSDIG: usize = SIB + 3;

/// The bit above the thirty a message element carries, and the witness that
/// rules out the one aliasing pair. Read only on the eight rows that close an
/// element. See [`crate::canonical`].
pub const MSG_TOP: usize = SIB + 4;
pub const MSG_ALIAS: usize = SIB + 5;

/// Where the permutation's own columns start.
pub const PERM: usize = RECIPIENT_BORROW + 1;

/// The permutation's inputs.
pub const INPUTS: usize = PERM;

/// Total columns.
/// Whether this row's slot holds a real transfer. Constant across a slot,
/// and once a slot is empty every later one is.
///
/// The preprocessed trace lays out every slot a height can hold, so that its
/// commitment depends on the height alone and L1 can keep one per height. A
/// batch smaller than that fills the rest with a dummy transfer on a tree of
/// its own, and this column cuts those slots off from the batch's root and
/// fee total.
pub const LIVE: usize = PERM + perm::COLUMNS;

pub const WIDTH_COLS: usize = LIVE + 1;

/// The digest this row's permutation produced.
pub const fn output() -> usize {
    perm::output(PERM)
}

/// The whole supply, as the state implementation defines it, in two limbs.
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;
pub const MAX_MONEY_LO: u64 = MAX_MONEY & ((1 << LIMB_BITS) - 1);
pub const MAX_MONEY_HI: u64 = MAX_MONEY >> LIMB_BITS;

/// Bits a balance's high limb needs, which is what MAX_MONEY's own high limb
/// takes.
pub const HIGH_BITS: usize = 21;

/// The values the arithmetic rests on, in the order their bits arrive.
const RANGED: [(usize, usize); 13] = [
    (TOTAL, LIMB_BITS as usize),
    (SENDER_NEW, LIMB_BITS as usize),
    (RECIPIENT_NEW, LIMB_BITS as usize),
    // The recipient's balance is the one that can grow, so it is the one that
    // can pass the supply. Its high limb is bounded here and the two limbs of
    // what is left of the supply below, which together say
    // `recipient_new <= MAX_MONEY` exactly.
    (RECIPIENT_NEW + 1, HIGH_BITS),
    (ROOM, LIMB_BITS as usize),
    (ROOM + 1, HIGH_BITS),
    // The running fee total. Bounded so that the carry between its limbs
    // cannot be chosen: without this a prover could move 2^30 between them
    // and publish a total the batch never took.
    (FEES_NEW, LIMB_BITS as usize),
    (FEES_NEW + 1, HIGH_BITS),
    // What the sender has left. Negative if it paid more than it had.
    (SENDER_NEW + 1, HIGH_BITS),
    // The transfer's own fields. A negative amount would pay the sender out of
    // the recipient's balance.
    (AMOUNT, LIMB_BITS as usize),
    (AMOUNT + 1, HIGH_BITS),
    (FEE, LIMB_BITS as usize),
    (FEE + 1, HIGH_BITS),
];

/// Where each range-checked value's bits start, and how many bits in all.
const fn range_offset(k: usize) -> usize {
    let mut at = 0;
    let mut i = 0;
    while i < k {
        at += RANGED[i].1;
        i += 1;
    }
    at
}

/// Bits the range check covers, one a row from the sender's first row on.
pub const RANGE_BITS: usize = range_offset(RANGED.len());

/// Where the signature's markers start among the preprocessed columns.
const SIG_MARKS: usize = 15 + RANGED.len();

/// Where the key path's start.
const KEY_MARKS: usize = SIG_MARKS + 8 + DIGEST;

/// Preprocessed columns, in the order [`Marks::read`] expects.
pub const PREPROCESSED_COLS: usize = KEY_MARKS + 3;

/// Proves a batch of transfers.
#[derive(Clone, Copy, Debug)]
pub struct TransferAir {
    height: usize,
}

impl TransferAir {
    /// The AIR for a batch of `transfers`, at the smallest height that holds
    /// them.
    ///
    /// # Panics
    ///
    /// If `transfers` is zero.
    pub fn new(transfers: usize) -> Self {
        assert!(transfers > 0, "no transfers to prove");
        Self::with_height((transfers * ROWS_PER_TRANSFER).next_power_of_two())
    }

    /// The AIR for a trace of `height` rows, holding up to
    /// [`batch_filling`](Self::batch_filling) transfers. This is all a
    /// verifier needs: the circuit, and so its preprocessed commitment, depends
    /// on the height and nothing else.
    ///
    /// # Panics
    ///
    /// If `height` is not a power of two or holds no transfer.
    pub fn with_height(height: usize) -> Self {
        assert!(height.is_power_of_two(), "the height is not a power of two");
        assert!(height >= ROWS_PER_TRANSFER, "the height holds no transfer");
        Self { height }
    }

    pub const fn height(&self) -> usize {
        self.height
    }

    /// Transfers the height has room for, live or not.
    pub const fn slots(&self) -> usize {
        Self::batch_filling(self.height)
    }

    /// The largest batch that fills a trace of `height` rows.
    pub const fn batch_filling(height: usize) -> usize {
        height / ROWS_PER_TRANSFER
    }
}

/// Which kind of row this is.
struct Marks<E> {
    /// The transaction digest row.
    digest: E,
    /// A leaf hash's first compression, in either update.
    leaf_first: E,
    /// Its second.
    leaf_second: E,
    /// An update's path row.
    path: E,
    /// The new side of an update rather than the old.
    new_side: E,
    /// The first path row of an update, where the index is checked.
    path_first: E,
    /// The last old row and the last new row of the sender's update.
    sender_old_last: E,
    sender_new_last: E,
    /// The same for the recipient's.
    recipient_old_last: E,
    recipient_new_last: E,
    /// The sender's leaf-first row, where its arithmetic is stated, and the
    /// recipient's.
    sender_arith: E,
    recipient_arith: E,
    /// The weight this row's range bit carries, zero where there is none.
    weight: E,
    /// Every row of the sender's update, to tell the two apart.
    sender_region: E,
    /// The last row of a transfer, where everything carried is let go.
    transfer_last: E,
    /// The row where each range-checked value's bits have all arrived.
    limb_end: Vec<E>,

    // --- the signature ---
    /// A chain's step row.
    sig_step: E,
    /// The last step row of a chain, where the rising flags stop being checked.
    sig_last_step: E,
    /// A chain's fold row.
    sig_fold: E,
    /// The step index, for the tweak.
    sig_index: E,
    /// The signature region's first row, where its counters start from zero.
    sig_first: E,
    /// A chain's first step row, where the applied-flag count starts over.
    sig_first_step: E,
    /// The region's last fold row, where the public key is complete and the two
    /// checksums have to agree.
    sig_last: E,
    /// On a fold row, the weight this chain's digit carries in its element:
    /// `4^slot`, and zero in a closing slot.
    sig_weight: E,
    /// One per digest element, marking the fold row of its closing slot.
    sig_closing: Vec<E>,

    // --- the key path ---
    /// A key path row.
    key_row: E,
    /// Its first, which reads the public key the signature just folded.
    key_first: E,
    /// Its last, which has to reach the account's key tree root.
    key_last: E,
}

impl<E: Clone> Marks<E> {
    fn read(values: &[E]) -> Self {
        Self {
            digest: values[0].clone(),
            leaf_first: values[1].clone(),
            leaf_second: values[2].clone(),
            path: values[3].clone(),
            new_side: values[4].clone(),
            path_first: values[5].clone(),
            sender_old_last: values[6].clone(),
            sender_new_last: values[7].clone(),
            recipient_old_last: values[8].clone(),
            recipient_new_last: values[9].clone(),
            sender_arith: values[10].clone(),
            recipient_arith: values[11].clone(),
            weight: values[12].clone(),
            sender_region: values[13].clone(),
            transfer_last: values[14].clone(),
            limb_end: values[15..15 + RANGED.len()].to_vec(),
            sig_step: values[SIG_MARKS].clone(),
            sig_last_step: values[SIG_MARKS + 1].clone(),
            sig_fold: values[SIG_MARKS + 2].clone(),
            sig_index: values[SIG_MARKS + 3].clone(),
            sig_first: values[SIG_MARKS + 4].clone(),
            sig_first_step: values[SIG_MARKS + 5].clone(),
            sig_last: values[SIG_MARKS + 6].clone(),
            sig_weight: values[SIG_MARKS + 7].clone(),
            sig_closing: values[SIG_MARKS + 8..SIG_MARKS + 8 + DIGEST].to_vec(),
            key_row: values[KEY_MARKS].clone(),
            key_first: values[KEY_MARKS + 1].clone(),
            key_last: values[KEY_MARKS + 2].clone(),
        }
    }
}

/// Where a row sits inside a transfer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Region {
    Digest,
    /// An update, with the row's offset inside it and whether it is the
    /// sender's.
    Update { sender: bool, offset: usize },
    KeyPath { level: usize },
    Signature { offset: usize },
    Fold,
    /// Past the last transfer.
    Padding,
}

/// Classify a row of the trace.
pub fn region(row: usize, transfers: usize) -> Region {
    if row >= transfers * ROWS_PER_TRANSFER {
        return Region::Padding;
    }
    let within = row % ROWS_PER_TRANSFER;
    if within == DIGEST_ROW {
        Region::Digest
    } else if within < RECIPIENT_BASE {
        Region::Update { sender: true, offset: within - SENDER_BASE }
    } else if within < SIGNATURE_BASE {
        Region::Update { sender: false, offset: within - RECIPIENT_BASE }
    } else if within < KEY_PATH_BASE {
        Region::Signature { offset: within - SIGNATURE_BASE }
    } else if within < FOLD_ROW {
        Region::KeyPath { level: within - KEY_PATH_BASE }
    } else {
        Region::Fold
    }
}

/// The last path row of an update, old side and new side.
const OLD_LAST: usize = UPDATE_ROWS - 2;
const NEW_LAST: usize = UPDATE_ROWS - 1;
const FIRST_PATH: usize = 4;

impl BaseAir<F> for TransferAir {
    fn width(&self) -> usize {
        WIDTH_COLS
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (TXD..=RACC)
            .chain(ROOT..ROOT + 2 * DIGEST)
            .chain(OLD..OLD + 2 * DIGEST)
            .chain(SIB..SIB + DIGEST)
            .chain([BIT, IDX])
            .chain(INPUTS..INPUTS + WIDTH)
            .chain([LIVE])
            .collect()
    }

    fn preprocessed_width(&self) -> usize {
        PREPROCESSED_COLS
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let height = self.height();
        let mut values = vec![F::ZERO; height * PREPROCESSED_COLS];
        // Where each range-checked value's bits sit: one a row, from the first
        // row of the sender's update onward.
        let weight_of = |row: usize| -> F {
            let within = row % ROWS_PER_TRANSFER;
            if !(SENDER_BASE..SENDER_BASE + RANGE_BITS).contains(&within) {
                return F::ZERO;
            }
            let n = within - SENDER_BASE;
            let k = (0..RANGED.len())
                .rev()
                .find(|&k| range_offset(k) <= n)
                .expect("a range bit belongs to some value");
            F::from_u64(1 << (n - range_offset(k)))
        };
        let slots = self.slots();
        for row in 0..slots * ROWS_PER_TRANSFER {
            let cells = &mut values[row * PREPROCESSED_COLS..(row + 1) * PREPROCESSED_COLS];
            let r = region(row, slots);
            cells[0] = F::from_bool(r == Region::Digest);
            if let Region::Update { sender, offset } = r {
                cells[1] = F::from_bool(offset < 2);
                cells[2] = F::from_bool((2..4).contains(&offset));
                cells[3] = F::from_bool(offset >= FIRST_PATH);
                cells[4] = F::from_bool(offset % 2 == 1);
                cells[5] = F::from_bool(offset == FIRST_PATH);
                cells[6] = F::from_bool(sender && offset == OLD_LAST);
                cells[7] = F::from_bool(sender && offset == NEW_LAST);
                cells[8] = F::from_bool(!sender && offset == OLD_LAST);
                cells[9] = F::from_bool(!sender && offset == NEW_LAST);
                cells[10] = F::from_bool(sender && offset == 0);
                cells[11] = F::from_bool(!sender && offset == 0);
            }
            cells[12] = weight_of(row);
            cells[13] = F::from_bool(matches!(r, Region::Update { sender: true, .. }));
            cells[14] = F::from_bool((row + 1) % ROWS_PER_TRANSFER == 0);
            let within = row % ROWS_PER_TRANSFER;
            for k in 0..RANGED.len() {
                let last = SENDER_BASE + range_offset(k + 1) - 1;
                cells[15 + k] = F::from_bool(within == last);
            }
            if let Region::Signature { offset } = r {
                let (chain, step) = (offset / ROWS_PER_CHAIN, offset % ROWS_PER_CHAIN);
                let slot = chain % SLOTS_PER_ELEMENT;
                let element = chain / SLOTS_PER_ELEMENT;
                cells[SIG_MARKS] = F::from_bool(step < STEPS);
                cells[SIG_MARKS + 1] = F::from_bool(step == STEPS - 1);
                cells[SIG_MARKS + 2] = F::from_bool(step == STEPS);
                cells[SIG_MARKS + 3] = F::from_usize(step.min(STEPS));
                cells[SIG_MARKS + 4] = F::from_bool(offset == 0);
                cells[SIG_MARKS + 5] = F::from_bool(step == 0);
                cells[SIG_MARKS + 6] = F::from_bool(offset == SIGNATURE_ROWS - 1);
                cells[SIG_MARKS + 7] = if step == STEPS && slot < DIGITS_PER_ELEMENT {
                    F::from_u64(1 << (2 * slot))
                } else {
                    F::ZERO
                };
                if step == STEPS && slot == DIGITS_PER_ELEMENT {
                    cells[SIG_MARKS + 8 + element] = F::ONE;
                }
            }
            if let Region::KeyPath { level } = r {
                cells[KEY_MARKS] = F::ONE;
                cells[KEY_MARKS + 1] = F::from_bool(level == 0);
                cells[KEY_MARKS + 2] = F::from_bool(level + 1 == KEY_PATH_LEVELS);
            }
        }
        Some(RowMajorMatrix::new(values, PREPROCESSED_COLS))
    }

    /// The old state root, the new one, the fees the batch took, in two limbs,
    /// and the digest over its transfers.
    fn num_public_values(&self) -> usize {
        3 * DIGEST + LIMBS
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for TransferAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice().to_vec();
        let next = main.next_slice().to_vec();
        let pre = builder.preprocessed().current_slice().to_vec();

        let mark = Marks::<AB::Expr>::read(&pre.iter().map(|&v| v.into()).collect::<Vec<_>>());
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();
        let (old_root, rest) = public.split_at(DIGEST);
        let (new_root, rest) = rest.split_at(DIGEST);
        let (total_fees, list) = rest.split_at(LIMBS);

        let at = |row: &[AB::Var], col: usize, i: usize| -> AB::Expr { row[col + i].into() };
        let out = |row: &[AB::Var], i: usize| -> AB::Expr { row[output() + i].into() };
        let scale = AB::Expr::from_u64(1 << LIMB_BITS);

        perm::eval(builder, &local, PERM);

        let bit: AB::Expr = local[BIT].into();
        builder.assert_bool(bit.clone());
        let rbit: AB::Expr = local[RBIT].into();
        builder.assert_bool(rbit.clone());
        let live: AB::Expr = local[LIVE].into();
        builder.assert_bool(live.clone());

        // The three update markers partition an update's sixty-four rows, so
        // their sum is the region itself.
        let update =
            mark.leaf_first.clone() + mark.leaf_second.clone() + mark.path.clone();

        let new_side = mark.new_side.clone();
        let side = |i: usize| -> AB::Expr {
            new_side.clone() * at(&local, NEW, i)
                + (AB::Expr::ONE - new_side.clone()) * at(&local, OLD, i)
        };

        // --- the transaction digest -------------------------------------------
        //
        // Seven fields in one block, which is what the sender signs.
        {
            let gate = mark.digest.clone();
            let fields = [SENDER_ID, RECIPIENT_ID, AMOUNT, AMOUNT + 1, FEE, FEE + 1, NONCE];
            for (i, col) in fields.iter().enumerate() {
                builder.assert_zero(gate.clone() * (at(&local, INPUTS, i) - at(&local, *col, 0)));
            }
            for i in fields.len()..WIDTH {
                builder.assert_zero(gate.clone() * at(&local, INPUTS, i));
            }
            for i in 0..DIGEST {
                builder.assert_zero(gate.clone() * (at(&local, TXD, i) - out(&local, i)));
            }
            // What leaves the sender is the amount plus the fee. Two terms,
            // each under 2^30, so the sum stays inside the field.
            let carry: AB::Expr = local[CARRY].into();
            builder.assert_bool(carry.clone());
            builder.assert_zero(
                gate.clone()
                    * (at(&local, TOTAL, 0) - at(&local, AMOUNT, 0) - at(&local, FEE, 0)
                        + carry.clone() * scale.clone()),
            );
            // No carry out of the top limb: both high limbs are range-checked
            // to twenty-one bits, so this stays under 2^22.
            builder.assert_zero(
                gate * (at(&local, TOTAL, 1) - at(&local, AMOUNT, 1) - at(&local, FEE, 1) - carry),
            );
        }

        // --- what each update may change ---------------------------------------
        //
        // Stated on an old leaf's first row, where the next row holds the new
        // leaf's own fields.
        for sender in [true, false] {
            let gate = if sender { mark.sender_arith.clone() } else { mark.recipient_arith.clone() };
            let (delta, borrow_col, new_col) = if sender {
                (TOTAL, SENDER_BORROW, SENDER_NEW)
            } else {
                (AMOUNT, RECIPIENT_BORROW, RECIPIENT_NEW)
            };
            let borrow: AB::Expr = local[borrow_col].into();
            builder.assert_zero(gate.clone() * borrow.clone() * (AB::Expr::ONE - borrow.clone()));

            // Ownership and the key tree do not move.
            for i in COUNTER + 1..WIDTH {
                builder.assert_zero(
                    gate.clone() * (at(&next, INPUTS, i) - at(&local, INPUTS, i)),
                );
            }
            if sender {
                // The counter steps once, and the nonce has to be what it was
                // before the step.
                builder.assert_zero(
                    gate.clone()
                        * (at(&next, INPUTS, COUNTER) - at(&local, INPUTS, COUNTER)
                            - AB::Expr::ONE),
                );
                builder.assert_zero(gate.clone() * (at(&local, NONCE, 0) - at(&local, INPUTS, COUNTER)));
                // old = new + total, limb by limb.
                builder.assert_zero(
                    gate.clone()
                        * (at(&local, INPUTS, BALANCE) - at(&next, INPUTS, BALANCE)
                            - at(&local, delta, 0)
                            + borrow.clone() * scale.clone()),
                );
                builder.assert_zero(
                    gate.clone()
                        * (at(&local, INPUTS, BALANCE + 1) - at(&next, INPUTS, BALANCE + 1)
                            - at(&local, delta, 1)
                            - borrow),
                );
            } else {
                builder.assert_zero(
                    gate.clone() * (at(&next, INPUTS, COUNTER) - at(&local, INPUTS, COUNTER)),
                );
                // new = old + amount.
                builder.assert_zero(
                    gate.clone()
                        * (at(&next, INPUTS, BALANCE) - at(&local, INPUTS, BALANCE)
                            - at(&local, delta, 0)
                            + borrow.clone() * scale.clone()),
                );
                builder.assert_zero(
                    gate.clone()
                        * (at(&next, INPUTS, BALANCE + 1) - at(&local, INPUTS, BALANCE + 1)
                            - at(&local, delta, 1)
                            - borrow),
                );
            }
            // Hand the new balance to the range check.
            for limb in 0..LIMBS {
                builder.assert_zero(
                    gate.clone() * (at(&local, new_col, limb) - at(&next, INPUTS, BALANCE + limb)),
                );
            }
        }

        // --- the leaf hash ------------------------------------------------------
        for i in 0..DIGEST {
            builder.assert_zero(mark.leaf_second.clone() * (at(&local, INPUTS, i) - side(i)));
        }
        for i in LEAF_ELEMS - 2 * DIGEST..DIGEST {
            builder.assert_zero(mark.leaf_second.clone() * at(&local, INPUTS + DIGEST, i));
        }

        // The four leaf elements past the first block are the last limbs of
        // the owner's key hash. The first block's check does not reach them,
        // so they are held equal across the old and new leaf here, on the old
        // side's second compression, whose next row is the new side's.
        {
            let tail_gate = mark.leaf_second.clone() * (AB::Expr::ONE - new_side.clone());
            let mut t = builder.when_transition();
            for i in 0..LEAF_ELEMS - WIDTH {
                t.assert_zero(
                    tail_gate.clone()
                        * (at(&next, INPUTS + DIGEST, i) - at(&local, INPUTS + DIGEST, i)),
                );
            }
        }

        // --- the paths -----------------------------------------------------------
        for i in 0..DIGEST {
            let left = at(&local, INPUTS, i);
            let right = at(&local, INPUTS + DIGEST, i);
            let sib = at(&local, SIB, i);
            // Four constraints, not two sums: with only `left + right` pinned
            // a prover hashes the tree's real pair while the running digest is a
            // leaf that was never there, and hides the difference in the sibling.
            let off = mark.path.clone() * (AB::Expr::ONE - bit.clone());
            let on = mark.path.clone() * bit.clone();
            let running = side(i);
            builder.assert_zero(off.clone() * (left.clone() - running.clone()));
            builder.assert_zero(off * (right.clone() - sib.clone()));
            builder.assert_zero(on.clone() * (left - sib));
            builder.assert_zero(on * (right - running));
        }

        // Each update climbs from the account the transfer names.
        let claimed = mark.sender_region.clone() * at(&local, SENDER_ID, 0)
            + (AB::Expr::ONE - mark.sender_region.clone()) * at(&local, RECIPIENT_ID, 0);
        builder.assert_zero(mark.path_first.clone() * (at(&local, IDX, 0) - claimed));
        // Thirty bits consume the whole of it. Otherwise the field has a
        // remainder for every account, and the transfer could name one and
        // move another.
        builder.assert_zero(
            (mark.sender_new_last.clone() + mark.recipient_new_last.clone())
                * (at(&local, IDX, 0) - bit.clone()),
        );

        // Three roots across two updates: the sender's old is the public one,
        // its new is the recipient's old, and the recipient's new is the public
        // new root.
        //
        // Each transfer starts where the one before it finished, so the public
        // roots bind the two ends of the batch and the carried root binds every
        // join in between.
        for i in 0..DIGEST {
            builder.assert_zero(
                mark.sender_old_last.clone() * live.clone() * (out(&local, i) - at(&local, ROOT, i)),
            );
            builder.assert_zero(
                mark.sender_new_last.clone() * (out(&local, i) - at(&local, MID_ROOT, i)),
            );
            builder.assert_zero(
                mark.recipient_old_last.clone() * (out(&local, i) - at(&local, MID_ROOT, i)),
            );
        }

        // --- the signature ------------------------------------------------------
        //
        // The same machinery as the standalone chain AIR, on the columns the
        // update rows leave idle: the running chain value shares the old side's
        // digest columns, the public key accumulator the new side's, and the
        // four counters the first four sibling columns.
        let active: AB::Expr = local[ACTIVE].into();
        let applied: AB::Expr = local[APPLIED].into();
        // Valid on a fold row, where every flag of the chain has been counted.
        // A sum of three booleans, so the digit is in range with nothing
        // further to constrain.
        let digit = AB::Expr::from_usize(STEPS) - applied.clone();
        let closing_slot: AB::Expr = mark
            .sig_closing
            .iter()
            .fold(AB::Expr::ZERO, |acc, m| acc + m.clone());
        // The closing slots of the last elements spell the checksum in base w.
        let checksum_weight = mark.sig_closing[SPARE_ELEMENTS..]
            .iter()
            .enumerate()
            .fold(AB::Expr::ZERO, |acc, (k, m)| {
                acc + m.clone() * AB::Expr::from_u64(1 << (2 * k))
            });
        {
            // A step row compresses the running value against a block holding
            // only the tweak, which is where `Hasher::chain_step` puts it.
            for i in 0..DIGEST {
                builder.assert_zero(
                    mark.sig_step.clone() * (at(&local, INPUTS, i) - at(&local, V, i)),
                );
            }
            let chain: AB::Expr = local[CHAIN].into();
            let tweak = chain * AB::Expr::from_u32(256) + mark.sig_index.clone();
            builder
                .assert_zero(mark.sig_step.clone() * (at(&local, INPUTS + DIGEST, 0) - tweak));
            for i in 1..DIGEST {
                builder.assert_zero(mark.sig_step.clone() * at(&local, INPUTS + DIGEST, i));
            }

            // A fold row folds the chain's end into the digest over all ends.
            for i in 0..DIGEST {
                builder.assert_zero(
                    mark.sig_fold.clone() * (at(&local, INPUTS, i) - at(&local, ACC, i)),
                );
                builder.assert_zero(
                    mark.sig_fold.clone() * (at(&local, INPUTS + DIGEST, i) - at(&local, V, i)),
                );
            }

            // The region starts with an empty key and empty counters.
            let first = mark.sig_first.clone();
            builder.assert_zero(first.clone() * at(&local, CHAIN, 0));
            builder.assert_zero(first.clone() * at(&local, BITACC, 0));
            builder.assert_zero(first.clone() * at(&local, CSUM, 0));
            builder.assert_zero(first.clone() * at(&local, CSDIG, 0));
            for i in 0..DIGEST {
                builder.assert_zero(first.clone() * at(&local, ACC, i));
            }

            // Each chain's flag count starts over.
            builder.assert_zero(mark.sig_first_step.clone() * applied.clone());

            // An element's digits have to rebuild the element of the
            // transaction digest they came from. This is what makes the chains
            // a signature over *this* transfer rather than over anything.
            //
            // What is signed is the low thirty bits of each element, not the
            // element: a Mersenne31 element is thirty-one bits and fifteen
            // base-four digits reach thirty. So the digits rebuild the low
            // part, and the split states how that relates to the element the
            // digest row produced. The accumulator needs no range check of its
            // own: fifteen digits of two bits at weights `4^slot` cannot exceed
            // `2^30 - 1` whatever the prover puts in them.
            for (e, closing_e) in mark.sig_closing.iter().enumerate() {
                crate::canonical::eval_split(
                    builder,
                    closing_e.clone(),
                    at(&local, TXD, e),
                    at(&local, BITACC, 0),
                    at(&local, MSG_TOP, 0),
                    at(&local, MSG_ALIAS, 0),
                );
            }

            // The closing slots before the checksum ones carry no digit, so
            // their chains are walked their full length.
            let unused: AB::Expr = mark.sig_closing[..SPARE_ELEMENTS]
                .iter()
                .fold(AB::Expr::ZERO, |acc, m| acc + m.clone());
            builder.assert_zero(unused * digit.clone());

            // The region's last row closes the final element, so both
            // checksums are complete and have to agree. Without this a forger
            // could walk every digit forward and claim a larger message.
            builder.assert_zero(
                mark.sig_last.clone()
                    * (at(&local, CSDIG, 0) + digit.clone() * checksum_weight.clone()
                        - at(&local, CSUM, 0)),
            );
        }

        // --- the key tree path ----------------------------------------------------
        //
        // The public key the signature folded sits at leaf `nonce` of the key
        // tree in the sender's account leaf. The running digest is the
        // accumulator column the signature just finished with, so the public
        // key crosses the boundary as an ordinary row-to-row advance.
        {
            let gate = mark.key_row.clone();
            for i in 0..DIGEST {
                let left = at(&local, INPUTS, i);
                let right = at(&local, INPUTS + DIGEST, i);
                let sib = at(&local, SIB, i);
                let running = at(&local, ACC, i);
                // Four constraints, not two sums: with only `left + right` pinned
                // a prover hashes the tree's real pair while the running digest is a
                // leaf that was never there, and hides the difference in the sibling.
                let off = gate.clone() * (AB::Expr::ONE - bit.clone());
                let on = gate.clone() * bit.clone();
                builder.assert_zero(off.clone() * (left.clone() - running.clone()));
                builder.assert_zero(off * (right.clone() - sib.clone()));
                builder.assert_zero(on.clone() * (left - sib));
                builder.assert_zero(on * (right - running));
            }

            // The leaf is the one the nonce names, and twenty levels consume
            // the whole of it, which is what bounds the nonce.
            builder.assert_zero(
                mark.key_first.clone() * (at(&local, IDX, 0) - at(&local, NONCE, 0)),
            );
            builder.assert_zero(
                mark.key_last.clone() * (at(&local, IDX, 0) - bit.clone()),
            );

            // And the root it climbs to is the account's.
            for i in 0..DIGEST {
                builder.assert_zero(
                    mark.key_last.clone() * (out(&local, i) - at(&local, AUTH_ROOT, i)),
                );
            }
        }

        // The key tree root is read off the sender's leaf, where the account's
        // own fields are stated. The update already holds it fixed across the
        // transfer, so binding the old leaf binds the new one too.
        for i in 0..DIGEST {
            builder.assert_zero(
                mark.sender_arith.clone()
                    * (at(&local, AUTH_ROOT, i) - at(&local, INPUTS, COUNTER + 1 + i)),
            );
        }

        // --- the list of transfers ------------------------------------------------
        {
            let gate = mark.transfer_last.clone();
            for i in 0..DIGEST {
                builder.assert_zero(gate.clone() * (at(&local, INPUTS, i) - at(&local, LIST, i)));
            }
            for (i, col) in LISTED.iter().enumerate() {
                builder.assert_zero(
                    gate.clone() * (at(&local, INPUTS + DIGEST, i) - at(&local, *col, 0)),
                );
            }
            for i in LISTED.len()..DIGEST {
                builder.assert_zero(gate.clone() * at(&local, INPUTS + DIGEST, i));
            }
        }

        // --- the fees -------------------------------------------------------------
        //
        // The sender pays the amount and the fee, and the recipient receives
        // the amount: the fee is the difference, and until it was counted the
        // circuit let it vanish, so a batch did not conserve value.
        //
        // It is not credited to an account here. Jack settled that a batch
        // accumulates its fees and credits them once rather than paying for a
        // third account update every transfer, so what the circuit owes is the
        // total, published, for L1 to check against the fees the posted
        // transactions add up to.
        //
        // Two limbs with a carry, like every other balance-sized sum. The
        // carry sits in the recipient's borrow column, which the sender's row
        // does not use.
        {
            let gate = mark.sender_arith.clone();
            let carry: AB::Expr = local[RECIPIENT_BORROW].into();
            builder.assert_zero(gate.clone() * carry.clone() * (AB::Expr::ONE - carry.clone()));
            builder.assert_zero(
                gate.clone()
                    * (at(&local, FEES_NEW, 0)
                        - at(&local, FEES, 0)
                        - at(&local, FEE, 0)
                        + carry.clone() * scale.clone()),
            );
            builder.assert_zero(
                gate * (at(&local, FEES_NEW, 1) - at(&local, FEES, 1) - at(&local, FEE, 1) - carry),
            );
        }


        // --- the supply ----------------------------------------------------------
        //
        // The recipient's balance is the only one a transfer can grow, so it is
        // the only one that can pass MAX_MONEY. The state implementation
        // rejects that, and until this was here a batch could prove a
        // transition the state would refuse.
        //
        // Stated as a subtraction rather than a comparison, because a balance
        // is fifty-one bits and the field is thirty-one: what is left of the
        // supply is computed limb by limb with a borrow, and both of its limbs
        // are range-checked above, which is what says the subtraction did not
        // go below zero. The recipient's own high limb is checked too, so that
        // the equations cannot be satisfied by reading it as a field element
        // that wrapped.
        //
        // The borrow sits in the sender's borrow column, which that row does
        // not use: this is the recipient's row.
        {
            let gate = mark.recipient_arith.clone();
            let borrow: AB::Expr = local[SENDER_BORROW].into();
            builder.assert_zero(gate.clone() * borrow.clone() * (AB::Expr::ONE - borrow.clone()));
            builder.assert_zero(
                gate.clone()
                    * (AB::Expr::from_u64(MAX_MONEY_LO)
                        - at(&local, RECIPIENT_NEW, 0)
                        + borrow.clone() * scale.clone()
                        - at(&local, ROOM, 0)),
            );
            builder.assert_zero(
                gate
                    * (AB::Expr::from_u64(MAX_MONEY_HI)
                        - at(&local, RECIPIENT_NEW, 1)
                        - borrow
                        - at(&local, ROOM, 1)),
            );
        }

        // --- the range checks -------------------------------------------------
        let accumulated = at(&local, RACC, 0) + rbit * mark.weight.clone();
        for (k, end) in mark.limb_end.iter().enumerate() {
            builder.assert_zero(
                end.clone() * (accumulated.clone() - at(&local, RANGED[k].0, 0)),
            );
        }

        // --- what carries between rows ------------------------------------------
        let mut t = builder.when_transition();

        // Each row advances its own side and leaves the other alone.
        //
        // Only within an update: the signature and the key path spend the same
        // two digest columns under their own rules, and the last update row of
        // a transfer is excluded so that it does not reach across the boundary
        // and hand its root to the signature's accumulator, which starts empty.
        let advancing = update.clone() - mark.recipient_new_last.clone();
        for i in 0..DIGEST {
            let advance_new = advancing.clone() * new_side.clone();
            let advance_old = advancing.clone() * (AB::Expr::ONE - new_side.clone());
            t.assert_zero(advance_old.clone() * (at(&next, OLD, i) - out(&local, i)));
            t.assert_zero(advance_old.clone() * (at(&next, NEW, i) - at(&local, NEW, i)));
            t.assert_zero(advance_new.clone() * (at(&next, NEW, i) - out(&local, i)));
            t.assert_zero(advance_new * (at(&next, OLD, i) - at(&local, OLD, i)));
        }

        // An old path row hands its sibling and its bit to the new row beside
        // it, so an update's two paths cannot diverge.
        let paired = mark.path.clone() * (AB::Expr::ONE - new_side.clone());
        for i in 0..DIGEST {
            t.assert_zero(paired.clone() * (at(&next, SIB, i) - at(&local, SIB, i)));
        }
        t.assert_zero(paired.clone() * (at(&next, BIT, 0) - bit.clone()));
        t.assert_zero(paired * (at(&next, IDX, 0) - at(&local, IDX, 0)));
        let new_path = mark.path.clone() * new_side.clone();
        t.assert_zero(
            new_path * (at(&local, IDX, 0) - bit.clone() - at(&next, IDX, 0) - at(&next, IDX, 0)),
        );

        // The root advances once a transfer has finished with both accounts,
        // and only if the transfer is live.
        let advance_root = mark.recipient_new_last.clone() * live.clone();
        for i in 0..DIGEST {
            t.assert_zero(advance_root.clone() * (at(&next, ROOT, i) - out(&local, i)));
            t.assert_zero(
                (AB::Expr::ONE - advance_root.clone()) * (at(&next, ROOT, i) - at(&local, ROOT, i)),
            );
        }

        // --- what the signature carries ------------------------------------------
        //
        // The running value advances only where the step is applied: a chain
        // whose digit is already the end carries its signature element
        // through untouched.
        for i in 0..DIGEST {
            let carried = (AB::Expr::ONE - active.clone()) * at(&local, V, i)
                + active.clone() * out(&local, i);
            t.assert_zero(mark.sig_step.clone() * (at(&next, V, i) - carried));
        }

        // The flags rise once and never fall, so a chain's applied steps are
        // the contiguous tail the scheme defines rather than any subset of
        // three. Without this a forger could skip a step in the middle.
        let next_active: AB::Expr = next[ACTIVE].into();
        t.assert_zero(
            (mark.sig_step.clone() - mark.sig_last_step.clone())
                * active.clone()
                * (AB::Expr::ONE - next_active),
        );

        // The chain index holds across a chain and advances on its fold. Not
        // at the region's last fold, where the key path takes the column over.
        let next_chain: AB::Expr = next[CHAIN].into();
        t.assert_zero(
            mark.sig_step.clone() * (next_chain.clone() - at(&local, CHAIN, 0)),
        );
        t.assert_zero(
            (mark.sig_fold.clone() - mark.sig_last.clone())
                * (next_chain - at(&local, CHAIN, 0) - AB::Expr::ONE),
        );

        // The key accumulator takes a chain end on each fold and stands still
        // between. The fold case is deliberately left on at the region's last
        // row: that is how the finished public key reaches the key path.
        for i in 0..DIGEST {
            t.assert_zero(mark.sig_fold.clone() * (at(&next, ACC, i) - out(&local, i)));
            t.assert_zero(
                mark.sig_step.clone() * (at(&next, ACC, i) - at(&local, ACC, i)),
            );
        }

        // The flag count rises across a chain's step rows.
        let next_applied: AB::Expr = next[APPLIED].into();
        t.assert_zero(
            mark.sig_step.clone() * (next_applied - applied.clone() - active.clone()),
        );

        // The three accumulators take what a fold row produced and stand still
        // between, and are let go at the region's last row, where they have
        // already been checked and the key path wants the columns.
        {
            let folding = mark.sig_fold.clone() - mark.sig_last.clone();
            let holding = mark.sig_step.clone();
            let bitacc = at(&local, BITACC, 0);
            t.assert_zero(
                folding.clone()
                    * (at(&next, BITACC, 0)
                        - (AB::Expr::ONE - closing_slot.clone())
                            * (bitacc.clone() + digit.clone() * mark.sig_weight.clone())),
            );
            t.assert_zero(holding.clone() * (at(&next, BITACC, 0) - bitacc));

            // The checksum the message digits imply is the sum of
            // `w - 1 - digit`, which is the sum of the flag counts.
            let csum = at(&local, CSUM, 0);
            t.assert_zero(
                folding.clone()
                    * (at(&next, CSUM, 0)
                        - csum.clone()
                        - applied * (AB::Expr::ONE - closing_slot.clone())),
            );
            t.assert_zero(holding.clone() * (at(&next, CSUM, 0) - csum));

            // And the checksum the checksum digits spell.
            let csdig = at(&local, CSDIG, 0);
            t.assert_zero(
                folding * (at(&next, CSDIG, 0) - csdig.clone() - digit * checksum_weight),
            );
            t.assert_zero(holding * (at(&next, CSDIG, 0) - csdig));
        }

        // --- what the key path carries --------------------------------------------
        let climbing = mark.key_row.clone() - mark.key_last.clone();
        for i in 0..DIGEST {
            t.assert_zero(climbing.clone() * (at(&next, ACC, i) - out(&local, i)));
        }
        t.assert_zero(
            climbing
                * (at(&local, IDX, 0) - bit.clone() - at(&next, IDX, 0) - at(&next, IDX, 0)),
        );

        // The fee total enters each transfer holding what the ones before it
        // took, and advances at the boundary.
        // An empty slot takes nothing.
        let advance_fees = mark.transfer_last.clone() * live.clone();
        for i in 0..LIMBS {
            t.assert_zero(
                (AB::Expr::ONE - advance_fees.clone()) * (at(&next, FEES, i) - at(&local, FEES, i)),
            );
            t.assert_zero(advance_fees.clone() * (at(&next, FEES, i) - at(&local, FEES_NEW, i)));
        }
        // So does the list, which an empty slot does not join.
        for i in 0..DIGEST {
            t.assert_zero(
                at(&next, LIST, i)
                    - at(&local, LIST, i)
                    - advance_fees.clone() * (out(&local, i) - at(&local, LIST, i)),
            );
        }

        // A slot is live or not as a whole, and the live ones come first.
        let next_live: AB::Expr = next[LIVE].into();
        t.assert_zero(
            (AB::Expr::ONE - mark.transfer_last.clone()) * (next_live.clone() - live.clone()),
        );
        t.assert_zero(mark.transfer_last.clone() * next_live * (AB::Expr::ONE - live.clone()));

        // Everything about the transfer holds for the length of it.
        let within_transfer = AB::Expr::ONE - mark.transfer_last.clone();
        for col in TXD..CARRIED_END {
            t.assert_zero(
                within_transfer.clone() * (at(&next, col, 0) - at(&local, col, 0)),
            );
        }

        // The range accumulator takes this row's bit and empties when a value
        // has had all of its.
        let closing: AB::Expr = mark
            .limb_end
            .iter()
            .fold(AB::Expr::ZERO, |acc, m| acc + m.clone());
        t.assert_zero(at(&next, RACC, 0) - (AB::Expr::ONE - closing) * accumulated);

        // The batch's ends. Root, fee total and list are held through the empty slots
        // and the padding, so the last row has what the last live transfer
        // reached, whichever slot that was.
        {
            let mut last = builder.when_last_row();
            for i in 0..DIGEST {
                last.assert_zero(at(&local, ROOT, i) - new_root[i].clone());
                last.assert_zero(at(&local, LIST, i) - list[i].clone());
            }
            for i in 0..LIMBS {
                last.assert_zero(at(&local, FEES, i) - total_fees[i].clone());
            }
        }

        let mut first = builder.when_first_row();
        first.assert_zero(at(&local, RACC, 0));
        first.assert_one(at(&local, LIVE, 0));
        for i in 0..LIMBS {
            first.assert_zero(at(&local, FEES, i));
        }
        for i in 0..DIGEST {
            first.assert_zero(at(&local, ROOT, i) - old_root[i].clone());
            first.assert_zero(at(&local, LIST, i));
        }
    }
}

/// The columns a transfer adds to the list, in order.
const LISTED: [usize; 6] = [SENDER_ID, RECIPIENT_ID, AMOUNT, AMOUNT + 1, FEE, FEE + 1];

/// One entry of the list of transfers L1 reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub sender: u32,
    pub recipient: u32,
    pub amount: u64,
    pub fee: u64,
}

impl From<&Transfer> for Entry {
    fn from(tx: &Transfer) -> Self {
        Self { sender: tx.sender_id, recipient: tx.recipient_id, amount: tx.amount, fee: tx.fee }
    }
}

/// The digest L1 computes from the list. The caller has checked that accounts
/// are under 2^30 and amounts and fees under 2^60, or two lists could share a
/// digest.
pub fn list_digest(h: &Hasher, list: &[Entry]) -> Digest {
    list.iter().fold([F::ZERO; DIGEST_ELEMS], |acc, e| {
        let mut chunk = [F::ZERO; DIGEST_ELEMS];
        chunk[0] = F::from_u32(e.sender);
        chunk[1] = F::from_u32(e.recipient);
        for i in 0..LIMBS {
            chunk[2 + i] = F::from_u64(limb(e.amount, i));
            chunk[2 + LIMBS + i] = F::from_u64(limb(e.fee, i));
        }
        h.compress(acc, chunk)
    })
}

/// The public values of a batch.
pub fn public_values(old_root: Digest, new_root: Digest, fees: u64, list: Digest) -> Vec<F> {
    let fees: [F; LIMBS] = core::array::from_fn(|i| F::from_u64(limb(fees, i)));
    [&old_root[..], &new_root, &fees, &list].concat()
}

/// Everything one transfer's trace needs, read from the tree as it stands
/// before the transfer and again between the two updates.
pub struct Witness {
    pub tx: Transfer,
    /// The root this transfer starts from.
    pub old_root: Digest,
    pub sender_before: Account,
    pub sender_after: Account,
    pub recipient_before: Account,
    pub recipient_after: Account,
    /// The sender's path, from the tree before either write.
    pub sender_siblings: Vec<Digest>,
    /// The recipient's, from the tree after the sender's write.
    pub recipient_siblings: Vec<Digest>,
    /// The root between the two updates.
    pub mid_root: Digest,
    /// The sender's signature over the transaction digest, one element a
    /// chain, in the circuit's chain order.
    pub signature: Vec<Digest>,
    /// The digit each of those chains stops at.
    pub digits: Vec<u8>,
    /// The key tree path from the one-time key the nonce names.
    pub key_siblings: Vec<Digest>,
    /// The one-time public key the chains fold up to, which is that path's
    /// leaf. Derivable from the signature, but the trace would have to run the
    /// chains twice to get it.
    pub signature_public_key: Digest,
}

/// Apply a transfer to the tree and collect what proving it needs.
///
/// The two sets of siblings are read at different moments on purpose: the
/// recipient's path climbs through the tree the sender's write left behind, so
/// reading both up front would prove the wrong thing.
///
/// The sender signs the transaction digest with the one-time key its nonce
/// names, so the signer has to be the account's.
///
/// # Panics
///
/// If the sender cannot cover the amount and the fee, the nonce does not match
/// the sender's counter, or the signer's key tree root is not the one in the
/// sender's leaf. The circuit cannot express a failed transfer, so a caller has
/// to have checked it.
pub fn prepare(
    tree: &mut StateTree,
    h: &Hasher,
    signer: &Signer,
    tx: &Transfer,
) -> Witness {

    let old_root = tree.root();
    let sender_before = tree.account(tx.sender_id);
    let recipient_before_read = tree.account(tx.recipient_id);
    assert_eq!(tx.nonce, sender_before.leaf_counter, "the nonce is not the counter");
    assert_eq!(
        sender_before.l2_auth_root,
        signer.root(),
        "the signer does not hold the account's key tree"
    );
    let signed = signer.sign(h, &tx.digest(h), tx.nonce);
    let total = tx.amount.checked_add(tx.fee).expect("amount plus fee overflows");
    assert!(sender_before.balance >= total, "the sender cannot cover it");

    let sender_siblings = tree.path(tx.sender_id);
    let mut sender_after = sender_before;
    sender_after.balance -= total;
    sender_after.leaf_counter += 1;
    tree.set(h, tx.sender_id, sender_after);
    let mid_root = tree.root();

    let recipient_before = tree.account(tx.recipient_id);
    debug_assert_eq!(recipient_before, recipient_before_read);
    let recipient_siblings = tree.path(tx.recipient_id);
    let mut recipient_after = recipient_before;
    recipient_after.balance += tx.amount;
    tree.set(h, tx.recipient_id, recipient_after);

    Witness {
        tx: *tx,
        old_root,
        sender_before,
        sender_after,
        recipient_before,
        recipient_after,
        sender_siblings,
        recipient_siblings,
        mid_root,
        signature: signed.signature,
        digits: signed.digits,
        key_siblings: signed.key_siblings,
        signature_public_key: signed.public_key,
    }
}

fn limb(value: u64, index: usize) -> u64 {
    (value >> (index as u32 * LIMB_BITS)) & ((1 << LIMB_BITS) - 1)
}

/// Build the trace for a batch of transfers.
///
/// # Panics
///
/// If a path is not [`PATH_LEVELS`] deep.
pub fn generate_trace(batch: &[Witness]) -> RowMajorMatrix<F> {
    assert!(!batch.is_empty(), "no transfers to prove");
    generate_trace_at(batch, TransferAir::new(batch.len()).height())
}

/// The dummy that fills a slot no transfer uses: one account paying another
/// nothing, on a tree of its own, signed by a key that exists only for it.
///
/// It has to be a transfer the circuit accepts in every respect except where
/// it would touch the batch, because the only thing an empty slot switches off
/// is the link to the batch's root and fee total. Built once.
pub fn dummy() -> &'static Witness {
    static DUMMY: std::sync::OnceLock<Witness> = std::sync::OnceLock::new();
    DUMMY.get_or_init(|| {
        let h = Hasher::new();
        let signer = Signer::new(&h, qbtc_l2_state::wots::Wots::W4, [F::ONE; DIGEST_ELEMS], 1);
        let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
        let mut sender = Account::empty();
        sender.l2_auth_root = signer.root();
        tree.set(&h, 1, sender);
        let tx = Transfer { sender_id: 1, recipient_id: 2, amount: 0, fee: 0, nonce: 0 };
        prepare(&mut tree, &h, &signer, &tx)
    })
}

/// [`generate_trace`] at a chosen height, which can be larger than the batch
/// needs: an operator with the memory for it can prove at any height L1 keeps
/// a commitment for.
///
/// # Panics
///
/// If the batch is empty or does not fit.
pub fn generate_trace_at(batch: &[Witness], height: usize) -> RowMajorMatrix<F> {
    assert!(!batch.is_empty(), "no transfers to prove");
    let air = TransferAir::with_height(height);
    let slots = air.slots();
    assert!(batch.len() <= slots, "{} transfers do not fit in {height} rows", batch.len());
    let live = batch.len();
    let witness = |n: usize| if n < live { &batch[n] } else { dummy() };
    let mut values = vec![F::ZERO; height * WIDTH_COLS];
    let h = Hasher::new();

    // Carried columns hold whatever the last transfer left them at, which is
    // what the padding rows past the batch keep.
    let mut carried = vec![F::ZERO; CARRIED_END];
    // What the signature and the key path carry between their own rows.
    let mut chain_value = [F::ZERO; DIGEST];
    let mut key_acc = [F::ZERO; DIGEST];
    let mut bitacc = F::ZERO;
    let mut csum = F::ZERO;
    let mut csdig = F::ZERO;
    let mut side_value = [[F::ZERO; DIGEST_ELEMS]; 2];
    let mut racc = F::ZERO;
    // The fees the transfers before the current one took.
    let mut fees = 0u64;
    let mut list = [F::ZERO; DIGEST];
    // The root each transfer starts from: the first one's, then whatever the
    // transfer before it reached.
    let mut root = batch[0].old_root;

    for row in 0..height {
        let start = row * WIDTH_COLS;
        let r = region(row, slots);
        let transfer = row / ROWS_PER_TRANSFER;

        // At the start of a transfer, lay out everything it carries.
        if r != Region::Padding && row % ROWS_PER_TRANSFER == 0 {
            let w = witness(transfer);
            let total = w.tx.amount + w.tx.fee;
            carried = vec![F::ZERO; CARRIED_END];
            let digest = w.tx.digest(&h);
            carried[TXD..TXD + DIGEST].copy_from_slice(&digest);
            carried[SENDER_ID] = F::from_u32(w.tx.sender_id);
            carried[RECIPIENT_ID] = F::from_u32(w.tx.recipient_id);
            for i in 0..LIMBS {
                carried[AMOUNT + i] = F::from_u64(limb(w.tx.amount, i));
                carried[FEE + i] = F::from_u64(limb(w.tx.fee, i));
                carried[TOTAL + i] = F::from_u64(limb(total, i));
                carried[SENDER_NEW + i] = F::from_u64(limb(w.sender_after.balance, i));
                carried[RECIPIENT_NEW + i] = F::from_u64(limb(w.recipient_after.balance, i));
            }
            // What is left of the supply once the recipient is paid, limb by
            // limb with a borrow. A balance over MAX_MONEY makes the high
            // limb negative, which lands in the field as a value far wider
            // than twenty-one bits, so the range check refuses it. Written
            // without a panic on purpose: a trace generator's answer to a
            // witness the rules reject is a trace that cannot satisfy them,
            // not a crash, or the circuit could never be tested against one.
            let paid = w.recipient_after.balance;
            let short = limb(MAX_MONEY, 0) < limb(paid, 0);
            carried[ROOM] = F::from_u64(
                limb(MAX_MONEY, 0) + if short { 1 << LIMB_BITS } else { 0 } - limb(paid, 0),
            );
            let high = limb(MAX_MONEY, 1) as i64 - limb(paid, 1) as i64 - i64::from(short);
            carried[ROOM + 1] = if high >= 0 {
                F::from_u64(high as u64)
            } else {
                -F::from_u64(high.unsigned_abs())
            };
            for i in 0..LIMBS {
                carried[FEES_NEW + i] = F::from_u64(limb(fees + w.tx.fee, i));
            }
            carried[NONCE] = F::from_u32(w.tx.nonce);
            carried[MID_ROOT..MID_ROOT + DIGEST].copy_from_slice(&w.mid_root);
            carried[AUTH_ROOT..AUTH_ROOT + DIGEST]
                .copy_from_slice(&w.sender_before.l2_auth_root);
        }

        {
            let cells = &mut values[start..start + WIDTH_COLS];
            cells[..carried.len()].copy_from_slice(&carried);
            cells[RACC] = racc;
            for i in 0..LIMBS {
                cells[FEES + i] = F::from_u64(limb(fees, i));
            }
            cells[ROOT..ROOT + DIGEST].copy_from_slice(&root);
            cells[LIST..LIST + DIGEST].copy_from_slice(&list);
            cells[LIVE] = F::from_bool(r != Region::Padding && transfer < live);
            cells[OLD..OLD + DIGEST].copy_from_slice(&side_value[0]);
            cells[NEW..NEW + DIGEST].copy_from_slice(&side_value[1]);
        }

        // The bits of the values the circuit has to bound itself.
        let within = row % ROWS_PER_TRANSFER;
        let mut weight = F::ZERO;
        if r != Region::Padding && (SENDER_BASE..SENDER_BASE + RANGE_BITS).contains(&within) {
            let n = within - SENDER_BASE;
            let k = (0..RANGED.len())
                .rev()
                .find(|&k| range_offset(k) <= n)
                .expect("a range bit belongs to some value");
            let bit = n - range_offset(k);
            let value = carried[RANGED[k].0].as_canonical_u32();
            values[start + RBIT] = F::from_u32((value >> bit) & 1);
            weight = F::from_u64(1 << bit);
        }

        let which = match r {
            Region::Update { offset, .. } => offset % 2,
            _ => 0,
        };

        let state = match r {
            Region::Digest => {
                let w = witness(transfer);
                let mut state = [F::ZERO; WIDTH];
                let elements = w.tx.to_elements();
                state[..elements.len()].copy_from_slice(&elements);
                let total = w.tx.amount + w.tx.fee;
                values[start + CARRY] = F::from_u64(
                    u64::from(limb(w.tx.amount, 0) + limb(w.tx.fee, 0) != limb(total, 0)),
                );
                state
            }
            Region::Update { sender, offset } => {
                let w = witness(transfer);
                let accounts = if sender {
                    [w.sender_before, w.sender_after]
                } else {
                    [w.recipient_before, w.recipient_after]
                };
                let fields = accounts[which].to_elements();
                if offset == 0 {
                    // The borrow this account's arithmetic needs.
                    let (col, before, after, delta) = if sender {
                        (
                            SENDER_BORROW,
                            w.sender_before.balance,
                            w.sender_after.balance,
                            w.tx.amount + w.tx.fee,
                        )
                    } else {
                        (
                            RECIPIENT_BORROW,
                            w.recipient_after.balance,
                            w.recipient_before.balance,
                            w.tx.amount,
                        )
                    };
                    // old == new + delta on the low limb, so the borrow is one
                    // exactly when the low limbs do not subtract cleanly.
                    let borrow = u64::from(limb(before, 0) != limb(after, 0) + limb(delta, 0));
                    values[start + col] = F::from_u64(borrow);
                    if sender {
                        // The carry adding this transfer's fee to the running
                        // total, in the recipient's borrow column, which this
                        // row does not use.
                        let over = limb(fees, 0) + limb(w.tx.fee, 0) >= 1 << LIMB_BITS;
                        values[start + RECIPIENT_BORROW] = F::from_bool(over);
                    }
                    if !sender {
                        // The borrow for `MAX_MONEY - recipient_new`, in the
                        // sender's borrow column, which this row does not use.
                        let short = limb(MAX_MONEY, 0) < limb(w.recipient_after.balance, 0);
                        values[start + SENDER_BORROW] = F::from_bool(short);
                    }
                }
                let mut state = [F::ZERO; WIDTH];
                match offset {
                    0 | 1 => state.copy_from_slice(&fields[..WIDTH]),
                    2 | 3 => {
                        state[..DIGEST].copy_from_slice(&side_value[which]);
                        state[DIGEST..DIGEST + LEAF_ELEMS - WIDTH]
                            .copy_from_slice(&fields[WIDTH..]);
                    }
                    _ => {
                        let level = (offset - FIRST_PATH) / 2;
                        let (index, siblings) = if sender {
                            (w.tx.sender_id, &w.sender_siblings)
                        } else {
                            (w.tx.recipient_id, &w.recipient_siblings)
                        };
                        let bit = (index as u64 >> level) & 1;
                        let sibling = siblings[level];
                        {
                            let cells = &mut values[start..start + WIDTH_COLS];
                            cells[SIB..SIB + DIGEST].copy_from_slice(&sibling);
                            cells[BIT] = F::from_u64(bit);
                            cells[IDX] = F::from_u64(index as u64 >> level);
                        }
                        let running = side_value[which];
                        let (left, right) =
                            if bit == 0 { (running, sibling) } else { (sibling, running) };
                        state[..DIGEST].copy_from_slice(&left);
                        state[DIGEST..].copy_from_slice(&right);
                    }
                }
                state
            }
            Region::Signature { offset } => {
                let w = witness(transfer);
                let (chain, step) = (offset / ROWS_PER_CHAIN, offset % ROWS_PER_CHAIN);
                let digit = w.digits[chain] as usize;
                if offset == 0 {
                    // The region starts with an empty key and empty counters.
                    chain_value = w.signature[0];
                    key_acc = [F::ZERO; DIGEST];
                    bitacc = F::ZERO;
                    csum = F::ZERO;
                    csdig = F::ZERO;
                }
                {
                    let cells = &mut values[start..start + WIDTH_COLS];
                    cells[V..V + DIGEST].copy_from_slice(&chain_value);
                    cells[ACC..ACC + DIGEST].copy_from_slice(&key_acc);
                    cells[CHAIN] = F::from_usize(chain);
                    cells[BITACC] = bitacc;
                    cells[CSUM] = csum;
                    cells[CSDIG] = csdig;
                }
                if step < STEPS {
                    // The step is applied from the digit's position onward.
                    let on = step >= digit;
                    values[start + APPLIED] = F::from_usize(step.saturating_sub(digit));
                    values[start + ACTIVE] = F::from_bool(on);
                    let mut state = [F::ZERO; WIDTH];
                    state[..DIGEST].copy_from_slice(&chain_value);
                    state[DIGEST] = F::from_u32(tweak(chain, step));
                    state
                } else {
                    values[start + APPLIED] = F::from_usize(STEPS - digit);
                    let slot = chain % SLOTS_PER_ELEMENT;
                    let element = chain / SLOTS_PER_ELEMENT;
                    if slot == DIGITS_PER_ELEMENT {
                        // This row closes an element, so it states how the
                        // digits it accumulated relate to the digest element.
                        let (_, top) = crate::canonical::split(carried[TXD + element]);
                        values[start + MSG_TOP] = top;
                        values[start + MSG_ALIAS] =
                            crate::canonical::alias_witness(bitacc, top);
                    }
                    let mut state = [F::ZERO; WIDTH];
                    state[..DIGEST].copy_from_slice(&key_acc);
                    state[DIGEST..].copy_from_slice(&chain_value);
                    state
                }
            }
            Region::KeyPath { level } => {
                let w = witness(transfer);
                if level == 0 {
                    key_acc = w.signature_public_key;
                }
                let index = u64::from(w.tx.nonce) >> level;
                let sibling = w.key_siblings[level];
                {
                    let cells = &mut values[start..start + WIDTH_COLS];
                    cells[ACC..ACC + DIGEST].copy_from_slice(&key_acc);
                    cells[SIB..SIB + DIGEST].copy_from_slice(&sibling);
                    cells[BIT] = F::from_u64(index & 1);
                    cells[IDX] = F::from_u64(index);
                }
                let (left, right) = if index & 1 == 0 {
                    (key_acc, sibling)
                } else {
                    (sibling, key_acc)
                };
                let mut state = [F::ZERO; WIDTH];
                state[..DIGEST].copy_from_slice(&left);
                state[DIGEST..].copy_from_slice(&right);
                state
            }
            Region::Fold => {
                let mut state = [F::ZERO; WIDTH];
                state[..DIGEST].copy_from_slice(&list);
                for (i, col) in LISTED.iter().enumerate() {
                    state[DIGEST + i] = carried[*col];
                }
                state
            }
            Region::Padding => [F::ZERO; WIDTH],
        };

        let cells = &mut values[start..start + WIDTH_COLS];
        let produced = perm::fill(cells, PERM, state);
        match r {
            Region::Signature { offset } => {
                let (chain, step) = (offset / ROWS_PER_CHAIN, offset % ROWS_PER_CHAIN);
                if step < STEPS {
                    if values[start + ACTIVE] == F::ONE {
                        chain_value = produced;
                    }
                } else {
                    key_acc = produced;
                    chain_value = witness(transfer)
                        .signature
                        .get(chain + 1)
                        .copied()
                        .unwrap_or([F::ZERO; DIGEST]);
                    let digit = witness(transfer).digits[chain] as usize;
                    let slot = chain % SLOTS_PER_ELEMENT;
                    let element = chain / SLOTS_PER_ELEMENT;
                    if slot < DIGITS_PER_ELEMENT {
                        bitacc += F::from_usize(digit) * F::from_u64(1 << (2 * slot));
                        csum += F::from_usize(STEPS - digit);
                    } else {
                        bitacc = F::ZERO;
                        if element >= SPARE_ELEMENTS {
                            csdig += F::from_usize(digit)
                                * F::from_u64(1 << (2 * (element - SPARE_ELEMENTS)));
                        }
                    }
                }
            }
            Region::KeyPath { .. } => key_acc = produced,
            Region::Fold if transfer < live => list = produced,
            _ => {}
        }
        side_value[which] = produced;
        if let Region::Update { sender: false, offset: NEW_LAST } = r {
            if transfer < live {
                root = produced;
            }
        }

        if (row + 1) % ROWS_PER_TRANSFER == 0 && transfer < live {
            fees += batch[transfer].tx.fee;
        }

        racc = if weight == F::ZERO {
            racc
        } else {
            racc + values[start + RBIT] * weight
        };
        if r != Region::Padding {
            let n = within.wrapping_sub(SENDER_BASE);
            if within >= SENDER_BASE
                && n < RANGE_BITS
                && (1..=RANGED.len()).any(|k| n + 1 == range_offset(k))
            {
                racc = F::ZERO;
            }
        }
    }

    RowMajorMatrix::new(values, WIDTH_COLS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transfer_is_six_hundred_and_sixty_two_rows() {
        assert_eq!(UPDATE_ROWS, 64);
        assert_eq!(SENDER_BASE, 1);
        assert_eq!(RECIPIENT_BASE, 65);
        assert_eq!(SIGNATURE_BASE, 129);
        assert_eq!(SIGNATURE_ROWS, 512);
        assert_eq!(KEY_PATH_BASE, 641);
        assert_eq!(FOLD_ROW, 661);
        assert_eq!(ROWS_PER_TRANSFER, 662);
    }

    /// The signature's last row and the key path's first have to be adjacent,
    /// since that is how the public key crosses between them.
    #[test]
    fn the_public_key_crosses_on_one_row_boundary() {
        assert_eq!(SIGNATURE_BASE + SIGNATURE_ROWS, KEY_PATH_BASE);
    }

    /// Five hundred permutations of real work in five hundred and twelve rows,
    /// with only the three padding chains wasted.
    #[test]
    fn the_signature_fills_its_rows() {
        assert_eq!(CHAINS * ROWS_PER_CHAIN, SIGNATURE_ROWS);
        assert_eq!(DIGEST * SLOTS_PER_ELEMENT, CHAINS);
        assert_eq!(SPARE_ELEMENTS + CHECKSUM_CHAINS, DIGEST);
    }

    /// The tweak has to match the reference implementation's, or a circuit
    /// proof would not correspond to any signature the signer can produce.
    #[test]
    fn the_tweak_matches_the_reference() {
        assert_eq!(tweak(0, 0), 0);
        assert_eq!(tweak(1, 2), 258);
        assert_eq!(tweak(125, 1), (125 << 8) | 1);
    }

    /// Fifteen base-four digits reach `2^30 - 1`, so the accumulator the
    /// digits build cannot overflow the thirty bits the split gives it and
    /// needs no range check of its own.
    #[test]
    fn the_digit_accumulator_cannot_exceed_thirty_bits() {
        let largest: u64 =
            (0..DIGITS_PER_ELEMENT).map(|slot| (STEPS as u64) << (2 * slot)).sum();
        assert_eq!(largest, (1 << LIMB_BITS) - 1);
    }

    /// The range bits have to fit in the rows before the row that checks them.
    #[test]
    fn the_range_bits_fit() {
        // Three derived values at thirty bits, the recipient's high limb at
        // twenty-one, both limbs of what is left of the supply, and both of
        // the running fee total. Then the sender's high limb, the amount and
        // the fee.
        assert_eq!(RANGE_BITS, 7 * 30 + 6 * 21);
        assert!(SENDER_BASE + RANGE_BITS <= ROWS_PER_TRANSFER);
    }

    /// The supply splits into the two limbs the circuit compares against, and
    /// its high limb fits the width the range check gives it.
    #[test]
    fn the_supply_splits_into_its_limbs() {
        assert_eq!(MAX_MONEY, 2_100_000_000_000_000);
        assert_eq!(
            MAX_MONEY_HI * (1 << LIMB_BITS) + MAX_MONEY_LO,
            MAX_MONEY
        );
        assert!(MAX_MONEY_HI < (1 << HIGH_BITS));
        assert!(MAX_MONEY_LO < (1 << LIMB_BITS));
    }

    /// Every range-checked value gets a slot of its own, in order, with no
    /// overlap: the markers the preprocessed trace writes depend on it.
    #[test]
    fn the_range_slots_do_not_overlap() {
        for k in 0..RANGED.len() {
            assert_eq!(range_offset(k + 1) - range_offset(k), RANGED[k].1);
        }
        assert_eq!(range_offset(RANGED.len()), RANGE_BITS);
    }

    /// Regions tile a transfer with nothing left over.
    #[test]
    fn the_regions_tile_a_transfer() {
        let mut seen = vec![0usize; ROWS_PER_TRANSFER];
        for row in 0..ROWS_PER_TRANSFER {
            seen[row] += match region(row, 1) {
                Region::Digest | Region::Update { .. } | Region::KeyPath { .. }
                | Region::Signature { .. } | Region::Fold => 1,
                Region::Padding => 0,
            };
        }
        assert!(seen.iter().all(|&n| n == 1), "a row belongs to no region");
        assert_eq!(region(ROWS_PER_TRANSFER, 1), Region::Padding);
    }
}
