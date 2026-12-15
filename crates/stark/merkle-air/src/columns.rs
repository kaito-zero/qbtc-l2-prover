//! Column layout for the exit circuit.
//!
//! One row is one width-16 Poseidon2 permutation plus the plumbing around it.
//! The layout is flat rather than a `#[repr(C)]` struct, because the AIR has to
//! name individual column indices to the prover (`main_next_row_columns`) and a
//! struct view would make those indices implicit.

pub use crate::perm::{DIGEST, WIDTH};

/// Rows one exit occupies: a record row, [`PATH_LEVELS`] path rows, and an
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

/// The permutation's inputs.
pub const INPUTS: usize = PERM;

/// Total columns.
pub const WIDTH_COLS: usize = PERM + crate::perm::COLUMNS;

/// The digest this row's permutation produced.
pub const fn output() -> usize {
    crate::perm::output(PERM)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// The output sits inside the row.
    #[test]
    fn the_output_is_within_the_row() {
        assert!(output() + DIGEST <= WIDTH_COLS);
    }
}
