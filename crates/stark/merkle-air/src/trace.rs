//! Witness generation: real Merkle paths from a real state tree into trace rows.
//!
//! The permutation's intermediate values are recomputed here the way the
//! constraints read them. Nothing is copied out of the hasher, so if the AIR
//! and the hasher ever disagree the tests catch it rather than a verifier.

use qbtc_l2_state::hash::{DIGEST_ELEMS, Digest, Hasher};
use qbtc_l2_state::state::StateTree;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_mersenne_31::Mersenne31 as F;

use crate::columns::*;
use crate::perm;

/// One account's path, as the trace needs it.
pub struct Opening {
    /// Index of the leaf, which supplies the side bit at each level.
    pub index: u64,
    /// The leaf digest.
    pub leaf: Digest,
    /// Sibling at each level, leaf first.
    pub siblings: Vec<Digest>,
}

impl Opening {
    /// Read an account's path out of a tree.
    pub fn from_tree(tree: &StateTree, h: &Hasher, id: u32) -> Self {
        Self {
            index: id as u64,
            leaf: tree.account(id).hash(h),
            siblings: tree.path(id),
        }
    }
}

/// Build a trace for a batch of exits, and return the digest over their
/// records.
///
/// The digest is the second public value: L1 recomputes it from the exit list
/// it was handed and checks the two agree.
///
/// # Panics
///
/// If any opening's depth is not [`PATH_LEVELS`], or if the number of exits is
/// not a power of two. Padding a short batch is the caller's job and cannot be
/// done by repeating an exit, which the accumulator would count twice.
pub fn generate_trace(openings: &[Opening]) -> (RowMajorMatrix<F>, Digest) {
    assert!(!openings.is_empty(), "no exits to prove");
    assert!(
        openings.iter().all(|o| o.siblings.len() == PATH_LEVELS),
        "an opening's depth is not {PATH_LEVELS}"
    );
    assert!(
        openings.len().is_power_of_two(),
        "{} exits is not a power of two",
        openings.len()
    );

    let h = Hasher::new();
    let rows = openings.len() * ROWS_PER_EXIT;
    let mut values = vec![F::ZERO; rows * WIDTH_COLS];
    let mut acc = [F::ZERO; DIGEST_ELEMS];

    for (exit, opening) in openings.iter().enumerate() {
        let base = exit * ROWS_PER_EXIT;
        let row = |n: usize| (base + n) * WIDTH_COLS;

        // The record row: the index hashed with the leaf.
        let mut index_block = [F::ZERO; DIGEST_ELEMS];
        index_block[0] = F::from_u64(opening.index);
        let record = h.compress(index_block, opening.leaf);
        {
            let cells = &mut values[row(RECORD_ROW)..row(RECORD_ROW) + WIDTH_COLS];
            cells[IDX] = F::from_u64(opening.index);
            cells[ACC..ACC + DIGEST].copy_from_slice(&acc);
            let mut state = [F::ZERO; WIDTH];
            state[..DIGEST_ELEMS].copy_from_slice(&index_block);
            state[DIGEST_ELEMS..].copy_from_slice(&opening.leaf);
            let produced = perm::fill(cells, PERM, state);
            assert_eq!(produced, record, "the record row disagrees with the hasher");
        }

        // The path, one level per row.
        let mut digest = opening.leaf;
        let mut remaining = opening.index;
        for level in 0..PATH_LEVELS {
            let n = 1 + level;
            let cells = &mut values[row(n)..row(n) + WIDTH_COLS];
            let bit = remaining & 1;
            cells[CUR..CUR + DIGEST].copy_from_slice(&digest);
            cells[BIT] = F::from_u64(bit);
            cells[IDX] = F::from_u64(remaining);
            cells[RECORD..RECORD + DIGEST].copy_from_slice(&record);
            cells[ACC..ACC + DIGEST].copy_from_slice(&acc);
            let sibling = opening.siblings[level];
            let (left, right) = if bit == 0 {
                (digest, sibling)
            } else {
                (sibling, digest)
            };
            let mut state = [F::ZERO; WIDTH];
            state[..DIGEST_ELEMS].copy_from_slice(&left);
            state[DIGEST_ELEMS..].copy_from_slice(&right);
            digest = perm::fill(cells, PERM, state);
            remaining >>= 1;
        }
        assert_eq!(remaining, 0, "index {} needs more than {PATH_LEVELS} levels", opening.index);

        // The accumulator row folds the record into the batch digest.
        {
            let cells = &mut values[row(ACC_ROW)..row(ACC_ROW) + WIDTH_COLS];
            cells[RECORD..RECORD + DIGEST].copy_from_slice(&record);
            cells[ACC..ACC + DIGEST].copy_from_slice(&acc);
            let mut state = [F::ZERO; WIDTH];
            state[..DIGEST_ELEMS].copy_from_slice(&acc);
            state[DIGEST_ELEMS..].copy_from_slice(&record);
            acc = perm::fill(cells, PERM, state);
        }
    }

    (RowMajorMatrix::new(values, WIDTH_COLS), acc)
}

/// The digest L1 computes from the exit list it was handed, to check against
/// the proof's public value.
///
/// Deliberately written against `(index, leaf)` pairs rather than against the
/// trace, so that a test comparing the two is comparing two implementations.
pub fn exit_digest(records: &[(u64, Digest)]) -> Digest {
    let h = Hasher::new();
    let mut acc = [F::ZERO; DIGEST_ELEMS];
    for &(index, leaf) in records {
        let mut index_block = [F::ZERO; DIGEST_ELEMS];
        index_block[0] = F::from_u64(index);
        acc = h.compress(acc, h.compress(index_block, leaf));
    }
    acc
}
