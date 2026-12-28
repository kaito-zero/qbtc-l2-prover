//! The forced-exit circuit.
//!
//! Against a public state root and a public digest over the exit list, it proves
//! for every exit in a batch: the prover knows an account whose leaf is at the
//! public index under the root, and the account id, balance and owner it is
//! claiming are the ones the published list says.
//!
//! ## Why the leaf is hashed here rather than taken as witness
//!
//! The first version committed `hash(index, leaf)` with the leaf as witness,
//! which left L1 recomputing the leaf to check the digest, so L1 needed the
//! whole preimage: counter and L2 auth root on top of the balance and owner it
//! already reads from the payout output. Forty bytes an exit, against a proof
//! share of about 122.
//!
//! Hashing the leaf here and committing `hash(index, balance, counter, owner)`
//! instead costs two compressions an exit and saves L1 the auth root. L1 still
//! carries the id and the counter, eight bytes, so an exit is 41 + 8 + about
//! 112 of proof, roughly 161 bytes, or about 27,000 a 4.43 MB block.
//!
//! The counter is in the record so that a live single exit request and a
//! frozen batch use the same circuit: L1 needs the snapshot counter
//! authenticated to know what a later batch has to advance past to cancel a
//! stale request.
//!
//! ## Shape
//!
//! Thirty-four rows an exit:
//!
//! ```text
//!   0  leaf, first compression
//!   1  the exit record: index, balance, counter and owner
//!   2  leaf, second compression
//!   3  path, level 0
//!  ...
//!  32  path, level 29
//!  33  fold the record into the batch digest
//! ```
//!
//! The record sits between the leaf's two compressions so that everything it
//! has to agree with is one row away. Its balance, counter and the first five
//! limbs of its owner come from the leaf's first block, which is the row before
//! it; the last four limbs of the owner come from the leaf's last block, which
//! is the row after. Put anywhere else it would need those twelve elements
//! carried in columns of their own.
//!
//! ## Why the row markers are preprocessed rather than periodic
//!
//! Thirty-four is not a power of two, and a periodic column's period has to
//! divide the trace height. A preprocessed column can hold any pattern, which
//! also frees the batch size: with periodic markers a batch had to be a power
//! of two because the height is, while here only the height does, so a batch
//! can be chosen to fill the trace. 65,536 rows holds 1,927 exits at
//! thirty-four rows each rather than 1,024 at a sixty-four row period.
//!
//! The cost is a second committed trace, six columns against the main trace's
//! 327, so each query opens a few percent more.
//!
//! ## One verifying key per height
//!
//! The markers cover every slot the height holds, not only the exits in the
//! batch, so the preprocessed commitment depends on the height alone and L1
//! keeps one per height it accepts. Slots past the batch hold a dummy exit on
//! a tree of its own, and the `LIVE` column cuts them off: their path need not
//! reach the state root, and their record is not folded into the digest. The
//! digest is held through them and the padding, and checked on the last row.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_mersenne_31::Mersenne31 as F;
use qbtc_l2_state::hash::{DIGEST_ELEMS, Digest, Hasher};
use qbtc_l2_state::state::{Account, LEAF_ELEMS, StateTree};

use crate::perm::{self, DIGEST, WIDTH};

/// Levels in the state tree.
pub const PATH_LEVELS: usize = 30;

/// Rows one exit occupies.
pub const ROWS_PER_EXIT: usize = 3 + PATH_LEVELS + 1;

/// Row positions within an exit.
pub const LEAF_FIRST_ROW: usize = 0;
pub const RECORD_ROW: usize = 1;
pub const LEAF_SECOND_ROW: usize = 2;
pub const FIRST_PATH_ROW: usize = 3;
pub const LAST_PATH_ROW: usize = FIRST_PATH_ROW + PATH_LEVELS - 1;
pub const ACC_ROW: usize = ROWS_PER_EXIT - 1;

/// Where the owner's public key hash starts in the leaf preimage, and how many
/// limbs it takes.
const PKH_START: usize = 11;
const PKH_LIMBS: usize = LEAF_ELEMS - PKH_START;

/// Limbs of the owner that live in the leaf's first block, and so in the
/// record's.
const PKH_IN_FIRST: usize = 2 * DIGEST - PKH_START;

/// Where the leaf keeps its counter, after the two balance limbs.
const COUNTER_IN_LEAF: usize = 2;

/// The record's layout: index, two balance limbs, the counter, then the nine
/// owner limbs. Thirteen elements, so still one compression.
const REC_COUNTER: usize = 3;
const REC_PKH: usize = 4;
const RECORD_ELEMS: usize = REC_PKH + PKH_LIMBS;

/// The digest climbing the path, and the leaf hash's intermediate before it.
pub const CUR: usize = 0;

/// This exit's record, carried from the record row to the fold row.
pub const RECORD: usize = CUR + DIGEST;

/// The batch digest entering this row.
pub const ACC: usize = RECORD + DIGEST;

/// Which side the running digest sits on at this level.
pub const BIT: usize = ACC + DIGEST;

/// The part of the index not yet consumed.
pub const IDX: usize = BIT + 1;

/// Where the permutation's own columns start.
pub const PERM: usize = IDX + 1;

/// The permutation's inputs.
pub const INPUTS: usize = PERM;

/// Total columns.
/// Whether this row's slot holds a real exit. Constant across a slot, and once
/// a slot is empty every later one is.
///
/// The preprocessed trace lays out every slot a height can hold, so its
/// commitment depends on the height alone and L1 can keep one per height. A
/// batch smaller than that fills the rest with a dummy exit on a tree of its
/// own, and this column cuts those slots off from the state root and the batch
/// digest.
pub const LIVE: usize = PERM + perm::COLUMNS;

pub const WIDTH_COLS: usize = LIVE + 1;

/// The digest this row's permutation produced.
pub const fn output() -> usize {
    perm::output(PERM)
}

/// Preprocessed columns, in the order [`Marks::read`] expects.
pub const PREPROCESSED_COLS: usize = 6;

/// Proves a batch of forced exits.
///
/// The circuit depends on the trace height and nothing else, so a verifier
/// built from the height checks a batch of any size that fits it.
#[derive(Clone, Copy, Debug)]
pub struct ExitAir {
    height: usize,
}

impl ExitAir {
    /// The AIR for `exits` exits, at the smallest height that holds them.
    ///
    /// # Panics
    ///
    /// If `exits` is zero.
    pub fn new(exits: usize) -> Self {
        assert!(exits > 0, "no exits to prove");
        Self::with_height((exits * ROWS_PER_EXIT).next_power_of_two())
    }

    /// The AIR for a trace of `height` rows, holding up to
    /// [`batch_filling`](Self::batch_filling) exits. This is all a verifier
    /// needs.
    ///
    /// # Panics
    ///
    /// If `height` is not a power of two or holds no exit.
    pub fn with_height(height: usize) -> Self {
        assert!(height.is_power_of_two(), "the height is not a power of two");
        assert!(height >= ROWS_PER_EXIT, "the height holds no exit");
        Self { height }
    }

    /// Rows the trace has.
    pub const fn height(&self) -> usize {
        self.height
    }

    /// Exits the height has room for, live or not.
    pub const fn slots(&self) -> usize {
        Self::batch_filling(self.height)
    }

    /// The largest batch that fits a trace of `height` rows with nothing
    /// wasted but the remainder.
    pub const fn batch_filling(height: usize) -> usize {
        height / ROWS_PER_EXIT
    }
}

/// Which kind of row this is. Every marker is zero on the padding rows past the
/// last slot, so nothing but the permutation is asked of them.
struct Marks<E> {
    leaf_first: E,
    record: E,
    leaf_second: E,
    path: E,
    path_last: E,
    acc: E,
}

impl<E: Clone> Marks<E> {
    fn read(values: &[E]) -> Self {
        Self {
            leaf_first: values[0].clone(),
            record: values[1].clone(),
            leaf_second: values[2].clone(),
            path: values[3].clone(),
            path_last: values[4].clone(),
            acc: values[5].clone(),
        }
    }
}

impl BaseAir<F> for ExitAir {
    fn width(&self) -> usize {
        WIDTH_COLS
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (CUR..CUR + 3 * DIGEST)
            .chain(core::iter::once(IDX))
            .chain(INPUTS..INPUTS + WIDTH)
            .chain(core::iter::once(LIVE))
            .collect()
    }

    fn preprocessed_width(&self) -> usize {
        PREPROCESSED_COLS
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let height = self.height;
        let mut values = vec![F::ZERO; height * PREPROCESSED_COLS];
        for row in 0..self.slots() * ROWS_PER_EXIT {
            let within = row % ROWS_PER_EXIT;
            let cells = &mut values[row * PREPROCESSED_COLS..(row + 1) * PREPROCESSED_COLS];
            cells[0] = F::from_bool(within == LEAF_FIRST_ROW);
            cells[1] = F::from_bool(within == RECORD_ROW);
            cells[2] = F::from_bool(within == LEAF_SECOND_ROW);
            cells[3] = F::from_bool((FIRST_PATH_ROW..=LAST_PATH_ROW).contains(&within));
            cells[4] = F::from_bool(within == LAST_PATH_ROW);
            cells[5] = F::from_bool(within == ACC_ROW);
        }
        Some(RowMajorMatrix::new(values, PREPROCESSED_COLS))
    }

    /// The state root, then the digest over the exit list.
    fn num_public_values(&self) -> usize {
        2 * DIGEST
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for ExitAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice().to_vec();
        let next = main.next_slice().to_vec();
        let pre = builder.preprocessed().current_slice().to_vec();

        let mark = Marks::<AB::Expr>::read(
            &pre.iter().map(|&v| v.into()).collect::<Vec<_>>(),
        );
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();
        let (root, digest) = public.split_at(DIGEST);

        let at = |row: &[AB::Var], col: usize, i: usize| -> AB::Expr { row[col + i].into() };
        let out = |row: &[AB::Var], i: usize| -> AB::Expr { row[output() + i].into() };

        perm::eval(builder, &local, PERM);

        let bit: AB::Expr = local[BIT].into();
        builder.assert_bool(bit.clone());

        // --- the leaf ---------------------------------------------------------
        //
        // Twenty elements in three blocks. The first two are compressed
        // together on row 0; the third into that result on row 2. The account's
        // own fields are witness, and what pins them down is that the digest
        // they make has to climb to the public root.
        for i in 0..DIGEST {
            builder.assert_zero(
                mark.leaf_second.clone() * (at(&local, INPUTS, i) - at(&local, CUR, i)),
            );
        }
        // The third block is four elements, so the rest has to be zero or a
        // prover could hide a second preimage in it.
        for i in LEAF_ELEMS - 2 * DIGEST..DIGEST {
            builder.assert_zero(mark.leaf_second.clone() * at(&local, INPUTS + DIGEST, i));
        }

        // --- the record -------------------------------------------------------
        //
        // Stated from the leaf's first row, which is the row before it: the
        // record's balance, its counter and the limbs of its owner that live in
        // this block have to be the leaf's.
        {
            let gate = mark.leaf_first.clone();
            for limb in 0..2 {
                builder.assert_zero(
                    gate.clone() * (at(&next, INPUTS, 1 + limb) - at(&local, INPUTS, limb)),
                );
            }
            builder.assert_zero(
                gate.clone()
                    * (at(&next, INPUTS, REC_COUNTER) - at(&local, INPUTS, COUNTER_IN_LEAF)),
            );
            for k in 0..PKH_IN_FIRST {
                builder.assert_zero(
                    gate.clone()
                        * (at(&next, INPUTS, REC_PKH + k) - at(&local, INPUTS, PKH_START + k)),
                );
            }
        }
        // And the rest of the owner is in the leaf's last block, which is the
        // row after the record.
        {
            let gate = mark.record.clone();
            for k in 0..PKH_LIMBS - PKH_IN_FIRST {
                builder.assert_zero(
                    gate.clone()
                        * (at(&local, INPUTS, REC_PKH + PKH_IN_FIRST + k)
                            - at(&next, INPUTS + DIGEST, k)),
                );
            }
            // The record's own padding.
            for k in RECORD_ELEMS..WIDTH {
                builder.assert_zero(gate.clone() * at(&local, INPUTS, k));
            }
            // The index the record claims is the one the path will consume.
            builder.assert_zero(gate * (at(&local, IDX, 0) - at(&local, INPUTS, 0)));
        }

        // --- the path ---------------------------------------------------------
        for i in 0..DIGEST {
            let left = at(&local, INPUTS, i);
            let right = at(&local, INPUTS + DIGEST, i);
            let cur = at(&local, CUR, i);
            builder.assert_zero(
                mark.path.clone() * (AB::Expr::ONE - bit.clone()) * (left.clone() - cur.clone()),
            );
            builder.assert_zero(mark.path.clone() * bit.clone() * (right - cur));
        }
        // Only a live slot's path has to reach the state root.
        let live: AB::Expr = local[LIVE].into();
        builder.assert_bool(live.clone());
        for i in 0..DIGEST {
            builder.assert_zero(
                mark.path_last.clone() * live.clone() * (out(&local, i) - root[i].clone()),
            );
        }

        // --- the fold ---------------------------------------------------------
        for i in 0..DIGEST {
            builder.assert_zero(
                mark.acc.clone() * (at(&local, INPUTS, i) - at(&local, ACC, i)),
            );
            builder.assert_zero(
                mark.acc.clone() * (at(&local, INPUTS + DIGEST, i) - at(&local, RECORD, i)),
            );
        }

        // --- what carries between rows -----------------------------------------
        let mut t = builder.when_transition();

        // The running digest advances wherever it is produced: the leaf's two
        // compressions and every path row but the last. The record row carries
        // it instead, which is how the first compression's result reaches the
        // second across the row between them.
        let advance = mark.leaf_first.clone() + mark.leaf_second.clone()
            + (mark.path.clone() - mark.path_last.clone());
        for i in 0..DIGEST {
            t.assert_zero(advance.clone() * (at(&next, CUR, i) - out(&local, i)));
            t.assert_zero(
                mark.record.clone() * (at(&next, CUR, i) - at(&local, CUR, i)),
            );
        }

        // The record is written on its own row and read thirty-two rows later.
        let record_carry = mark.leaf_second.clone() + mark.path.clone();
        for i in 0..DIGEST {
            t.assert_zero(mark.record.clone() * (at(&next, RECORD, i) - out(&local, i)));
            t.assert_zero(
                record_carry.clone() * (at(&next, RECORD, i) - at(&local, RECORD, i)),
            );
        }

        // The batch digest stands still except on a live slot's fold row.
        let fold = mark.acc.clone() * live.clone();
        for i in 0..DIGEST {
            t.assert_zero(fold.clone() * (at(&next, ACC, i) - out(&local, i)));
            t.assert_zero(
                (AB::Expr::ONE - fold.clone()) * (at(&next, ACC, i) - at(&local, ACC, i)),
            );
        }

        // A slot is live or not as a whole, and the live ones come first.
        let next_live: AB::Expr = next[LIVE].into();
        t.assert_zero((AB::Expr::ONE - mark.acc.clone()) * (next_live.clone() - live.clone()));
        t.assert_zero(mark.acc.clone() * next_live * (AB::Expr::ONE - live.clone()));

        // The index reaches the path through the leaf's second row, and the
        // path consumes it a bit at a time.
        let idx: AB::Expr = local[IDX].into();
        let next_idx: AB::Expr = next[IDX].into();
        t.assert_zero(
            (mark.record.clone() + mark.leaf_second.clone()) * (next_idx.clone() - idx.clone()),
        );
        t.assert_zero(
            mark.path.clone() * (idx - bit - next_idx.clone() - next_idx),
        );
        // By the fold row every bit has been accounted for.
        builder.assert_zero(mark.acc.clone() * at(&local, IDX, 0));

        // The digest is held through empty slots and padding, so the last row
        // has what the last live exit folded in.
        {
            let mut last = builder.when_last_row();
            for i in 0..DIGEST {
                last.assert_zero(at(&local, ACC, i) - digest[i].clone());
            }
        }

        let mut first = builder.when_first_row();
        for i in 0..DIGEST {
            first.assert_zero(at(&local, ACC, i));
        }
        first.assert_one(at(&local, LIVE, 0));
    }
}

/// One exit, as the witness needs it.
pub struct Exit {
    pub index: u32,
    pub account: Account,
    pub siblings: Vec<Digest>,
}

impl Exit {
    pub fn read(tree: &StateTree, index: u32) -> Self {
        Self {
            index,
            account: tree.account(index),
            siblings: tree.path(index),
        }
    }

    /// The elements the record commits to: the index, the balance, the
    /// counter and the owner. What L1 reads from the payout output, plus the id
    /// and the counter it carries beside it.
    ///
    /// The counter is there for live forcing. A single exit request has to tell
    /// L1 which counter the account had at the snapshot, so that a later batch
    /// advancing past it can cancel a stale or already spent request. With the
    /// counter in the record, that request and a frozen batch prove through the
    /// same circuit.
    pub fn record_elements(&self) -> Vec<F> {
        let leaf = self.account.to_elements();
        let mut out = vec![F::from_u32(self.index)];
        out.extend_from_slice(&leaf[..2]);
        out.push(leaf[COUNTER_IN_LEAF]);
        out.extend_from_slice(&leaf[PKH_START..]);
        debug_assert_eq!(out.len(), RECORD_ELEMS);
        out
    }
}

/// The digest L1 computes from the exit list it was handed.
///
/// Written against the records rather than against the trace, so a test
/// comparing the two compares two implementations.
pub fn exit_digest(exits: &[Exit]) -> Digest {
    let h = Hasher::new();
    let mut acc = [F::ZERO; DIGEST_ELEMS];
    for exit in exits {
        acc = h.compress(acc, h.hash_tree(&exit.record_elements()));
    }
    acc
}

/// Build the trace for a batch, and return the digest over its records.
///
/// # Panics
///
/// If a path is not [`PATH_LEVELS`] deep.
pub fn generate_trace(exits: &[Exit]) -> (RowMajorMatrix<F>, Digest) {
    assert!(!exits.is_empty(), "no exits to prove");
    let height = ExitAir::new(exits.len()).height();
    build(exits, Exit::record_elements, height)
}

/// [`generate_trace`] at a chosen height, which can be larger than the batch
/// needs.
///
/// # Panics
///
/// If the batch is empty or does not fit.
pub fn generate_trace_at(exits: &[Exit], height: usize) -> (RowMajorMatrix<F>, Digest) {
    build(exits, Exit::record_elements, height)
}

/// The exit that fills a slot no exit uses: an empty account on a tree of its
/// own. Built once.
pub fn dummy() -> &'static Exit {
    static DUMMY: std::sync::OnceLock<Exit> = std::sync::OnceLock::new();
    DUMMY.get_or_init(|| {
        let h = Hasher::new();
        let tree = StateTree::new(&h, PATH_LEVELS as u32);
        Exit::read(&tree, 0)
    })
}

/// [`generate_trace`] with the record supplied by the caller.
///
/// Only for tests: it builds a trace that is consistent everywhere except
/// where a forged record meets the leaf, which is the one place the circuit
/// has to catch it.
#[doc(hidden)]
pub fn generate_trace_with(
    exits: &[Exit],
    record_of: impl Fn(&Exit) -> Vec<F>,
) -> (RowMajorMatrix<F>, Digest) {
    assert!(!exits.is_empty(), "no exits to prove");
    let height = ExitAir::new(exits.len()).height();
    build(exits, record_of, height)
}

fn build(
    exits: &[Exit],
    record_of: impl Fn(&Exit) -> Vec<F>,
    height: usize,
) -> (RowMajorMatrix<F>, Digest) {
    assert!(!exits.is_empty(), "no exits to prove");
    let slots = ExitAir::with_height(height).slots();
    assert!(exits.len() <= slots, "{} exits do not fit in {height} rows", exits.len());
    assert!(
        exits.iter().all(|e| e.siblings.len() == PATH_LEVELS),
        "a path is not {PATH_LEVELS} deep"
    );

    let mut values = vec![F::ZERO; height * WIDTH_COLS];
    let mut acc = [F::ZERO; DIGEST_ELEMS];

    for n in 0..slots {
        let live = n < exits.len();
        let exit = if live { &exits[n] } else { dummy() };
        let base = n * ROWS_PER_EXIT;
        let leaf = exit.account.to_elements();
        let record = if live { record_of(exit) } else { exit.record_elements() };
        let mut cur = [F::ZERO; DIGEST_ELEMS];
        let mut written_record = [F::ZERO; DIGEST_ELEMS];
        let mut remaining = exit.index as u64;

        for within in 0..ROWS_PER_EXIT {
            let row = base + within;
            let start = row * WIDTH_COLS;
            {
                let cells = &mut values[start..start + WIDTH_COLS];
                cells[CUR..CUR + DIGEST].copy_from_slice(&cur);
                cells[RECORD..RECORD + DIGEST].copy_from_slice(&written_record);
                cells[ACC..ACC + DIGEST].copy_from_slice(&acc);
                cells[LIVE] = F::from_bool(live);
                if within >= RECORD_ROW {
                    cells[IDX] = F::from_u64(remaining);
                }
            }

            let mut state = [F::ZERO; WIDTH];
            match within {
                LEAF_FIRST_ROW => state.copy_from_slice(&leaf[..WIDTH]),
                RECORD_ROW => state[..record.len()].copy_from_slice(&record),
                LEAF_SECOND_ROW => {
                    state[..DIGEST].copy_from_slice(&cur);
                    state[DIGEST..DIGEST + LEAF_ELEMS - WIDTH]
                        .copy_from_slice(&leaf[WIDTH..]);
                }
                ACC_ROW => {
                    state[..DIGEST].copy_from_slice(&acc);
                    state[DIGEST..].copy_from_slice(&written_record);
                }
                _ => {
                    let level = within - FIRST_PATH_ROW;
                    let bit = (exit.index as u64 >> level) & 1;
                    let sibling = exit.siblings[level];
                    values[start + BIT] = F::from_u64(bit);
                    let (left, right) = if bit == 0 { (cur, sibling) } else { (sibling, cur) };
                    state[..DIGEST].copy_from_slice(&left);
                    state[DIGEST..].copy_from_slice(&right);
                }
            }

            let cells = &mut values[start..start + WIDTH_COLS];
            let produced = perm::fill(cells, PERM, state);
            match within {
                RECORD_ROW => written_record = produced,
                ACC_ROW if live => acc = produced,
                ACC_ROW => {}
                LAST_PATH_ROW => {}
                _ => cur = produced,
            }
            if (FIRST_PATH_ROW..LAST_PATH_ROW).contains(&within) {
                remaining >>= 1;
            } else if within == LAST_PATH_ROW {
                remaining >>= 1;
            }
        }
    }

    // The padding rows past the last exit carry the batch digest forward and
    // run an honest permutation of zeros, which every marker there ignores.
    for row in slots * ROWS_PER_EXIT..height {
        let start = row * WIDTH_COLS;
        let cells = &mut values[start..start + WIDTH_COLS];
        cells[ACC..ACC + DIGEST].copy_from_slice(&acc);
        let _ = perm::fill(cells, PERM, [F::ZERO; WIDTH]);
    }

    (RowMajorMatrix::new(values, WIDTH_COLS), acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_exit_is_thirty_four_rows() {
        assert_eq!(ROWS_PER_EXIT, 34);
        assert_eq!(LAST_PATH_ROW, 32);
        assert_eq!(ACC_ROW, 33);
        assert_eq!(PKH_LIMBS, 9);
        assert_eq!(PKH_IN_FIRST, 5);
        assert_eq!(RECORD_ELEMS, 13);
        assert!(RECORD_ELEMS <= WIDTH, "the record must stay one compression");
    }

    /// The point of the preprocessed trace: a batch no longer has to be a power
    /// of two, so it can be chosen to fill one.
    #[test]
    fn a_batch_can_fill_the_trace() {
        assert_eq!(ExitAir::batch_filling(1 << 16), 1_927);
        assert_eq!(ExitAir::new(1_927).height(), 1 << 16);
    }
}
