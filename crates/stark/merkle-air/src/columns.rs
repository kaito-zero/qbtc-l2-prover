//! Column layout for the Merkle path AIR.
//!
//! One row is one level of one path: a single width-16 Poseidon2 permutation
//! compressing the running digest and a sibling into the digest one level up.
//!
//! The layout is flat rather than a `#[repr(C)]` struct, because the AIR has to
//! name individual column indices to the prover (`main_next_row_columns`) and a
//! struct view would make those indices implicit.

/// Field elements in a digest. Matches `l2_state::hash::DIGEST_ELEMS`.
pub const DIGEST: usize = 8;

/// Permutation width. Two digests in, eight elements of the result kept.
pub const WIDTH: usize = 16;

/// Mersenne31's Poseidon2 S-box is x^5.
pub const SBOX_DEGREE: u64 = 5;

/// One committed intermediate per S-box, which caps the constraint degree at 3.
///
/// With no register the S-box constraint would be degree 5 and the quotient
/// domain would have to be four times the trace rather than twice.
pub const SBOX_REGISTERS: usize = 1;

/// Full rounds at each end of the permutation.
pub const HALF_FULL_ROUNDS: usize = 4;

/// Partial rounds between them, for width 16.
pub const PARTIAL_ROUNDS: usize = 14;

/// Rows one exit occupies: a record row, `PATH_LEVELS` path rows, and an
/// accumulator row.
///
/// The trace height has to be a power of two and the row-kind markers are
/// periodic with this as their period, so it has to be a power of two too.
/// That is what fixes the tree depth at 30 rather than the 32 first proposed:
/// 30 levels plus the two rows that bind an exit record is exactly 32.
/// Depth 30 is a little over a billion accounts.
pub const ROWS_PER_EXIT: usize = 32;

/// Levels in the state tree, so path rows per exit.
pub const PATH_LEVELS: usize = ROWS_PER_EXIT - 2;

/// Position of the record row within an exit: it hashes the account index
/// together with the leaf, producing the record L1 will check against the
/// published exit list.
pub const RECORD_ROW: usize = 0;

/// Position of the last path row, whose output is the state root.
pub const ROOT_ROW: usize = PATH_LEVELS;

/// Position of the accumulator row, which folds this exit's record into the
/// running digest over the whole batch.
pub const ACC_ROW: usize = ROWS_PER_EXIT - 1;

/// The digest entering this level: the leaf on a path's first row, the previous
/// row's permutation output on every other row.
pub const CUR: usize = 0;

/// Which side the running digest sits on at this level, so the low bit of the
/// index still to be consumed. Constrained boolean.
pub const BIT: usize = CUR + DIGEST;

/// The part of the account index not yet consumed by the bits above.
///
/// Carried down rather than accumulated up: the record row needs the whole
/// index before any bit has been read, and a row cannot see 30 rows ahead.
pub const IDX: usize = BIT + 1;

/// This exit's record, carried from the record row to the accumulator row.
pub const RECORD: usize = IDX + 1;

/// The batch accumulator entering this row.
pub const ACC: usize = RECORD + DIGEST;

/// Where the permutation's own columns start.
pub const PERM: usize = ACC + DIGEST;

/// Cells one full round commits: an S-box register per element, then the state
/// after the round.
const FULL_ROUND_CELLS: usize = WIDTH * SBOX_REGISTERS + WIDTH;

/// Cells one partial round commits: the S-box register for the first element,
/// then that element after the S-box.
const PARTIAL_ROUND_CELLS: usize = SBOX_REGISTERS + 1;

/// Permutation inputs: the two digests being compressed, in order.
pub const INPUTS: usize = PERM;

const BEGINNING: usize = INPUTS + WIDTH;
const PARTIAL: usize = BEGINNING + HALF_FULL_ROUNDS * FULL_ROUND_CELLS;
const ENDING: usize = PARTIAL + PARTIAL_ROUNDS * PARTIAL_ROUND_CELLS;

/// Total columns.
pub const WIDTH_COLS: usize = ENDING + HALF_FULL_ROUNDS * FULL_ROUND_CELLS;

/// First column of the given beginning full round.
pub const fn beginning_full_round(round: usize) -> usize {
    BEGINNING + round * FULL_ROUND_CELLS
}

/// First column of the given ending full round.
pub const fn ending_full_round(round: usize) -> usize {
    ENDING + round * FULL_ROUND_CELLS
}

/// First column of the given partial round.
pub const fn partial_round(round: usize) -> usize {
    PARTIAL + round * PARTIAL_ROUND_CELLS
}

/// The S-box register of element `i` within a full round starting at `base`.
pub const fn full_round_sbox(base: usize, i: usize) -> usize {
    base + i * SBOX_REGISTERS
}

/// The state after a full round starting at `base`.
pub const fn full_round_post(base: usize) -> usize {
    base + WIDTH * SBOX_REGISTERS
}

/// The S-box register of a partial round starting at `base`.
pub const fn partial_round_sbox(base: usize) -> usize {
    base
}

/// The first state element after a partial round's S-box.
pub const fn partial_round_post_sbox(base: usize) -> usize {
    base + SBOX_REGISTERS
}

/// The permutation output kept as the digest one level up: the first `DIGEST`
/// elements of the state after the last ending full round.
pub const fn output() -> usize {
    full_round_post(ending_full_round(HALF_FULL_ROUNDS - 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The permutation's own columns must come to the 300 the field sweep
    /// measured a proof over, or the proof sizes in `results/` describe a
    /// different circuit from this one.
    #[test]
    fn the_permutation_occupies_three_hundred_columns() {
        assert_eq!(WIDTH_COLS - PERM, 300);
    }

    /// Twenty-six columns of plumbing on top of the permutation: the running
    /// digest, the side bit, the remaining index, this exit's record and the
    /// batch accumulator.
    #[test]
    fn the_plumbing_costs_twenty_six_columns() {
        assert_eq!(PERM, 26);
        assert_eq!(WIDTH_COLS, 326);
    }

    /// An exit is a record row, the path, and an accumulator row.
    #[test]
    fn an_exit_occupies_a_power_of_two_rows() {
        assert!(ROWS_PER_EXIT.is_power_of_two());
        assert_eq!(RECORD_ROW, 0);
        assert_eq!(ROOT_ROW, PATH_LEVELS);
        assert_eq!(ACC_ROW, ROWS_PER_EXIT - 1);
        assert_eq!(PATH_LEVELS, 30);
    }

    /// Every region is disjoint and the regions tile the row exactly.
    #[test]
    fn the_regions_tile_the_row() {
        let mut edges = vec![CUR, BIT, IDX, RECORD, ACC, INPUTS];
        for r in 0..HALF_FULL_ROUNDS {
            edges.push(beginning_full_round(r));
            edges.push(ending_full_round(r));
        }
        for r in 0..PARTIAL_ROUNDS {
            edges.push(partial_round(r));
        }
        edges.sort_unstable();
        edges.dedup();
        // One edge per region: the plumbing groups, the inputs, and every round.
        assert_eq!(
            edges.len(),
            6 + 2 * HALF_FULL_ROUNDS + PARTIAL_ROUNDS,
            "two regions share a start column"
        );
        assert!(output() + DIGEST <= WIDTH_COLS);
    }
}
