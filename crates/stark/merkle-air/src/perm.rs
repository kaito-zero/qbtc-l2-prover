//! Geometry and constraints for one width-16 Poseidon2 permutation inside a
//! wider row.
//!
//! Shared by every AIR here, each of which spends one permutation per row and
//! differs only in the columns around it. Everything is parameterised by the
//! column the permutation's own cells start at, so an AIR can put its plumbing
//! wherever it likes.
//!
//! The constraints are written out rather than reused from `p3-poseidon2-air`,
//! whose `eval` is `pub(crate)`: its only entry point is its own `Air::eval`,
//! which assumes the permutation owns the whole row. That crate is also
//! deprecated as of 0.9.0.

use p3_air::AirBuilder;
use p3_field::{Dup, PrimeCharacteristicRing};
use p3_mersenne_31::{
    GenericPoseidon2LinearLayersMersenne31 as LinearLayers,
    MERSENNE31_POSEIDON2_RC_16_EXTERNAL_FINAL, MERSENNE31_POSEIDON2_RC_16_EXTERNAL_INITIAL,
    MERSENNE31_POSEIDON2_RC_16_INTERNAL, Mersenne31 as F,
};
use p3_poseidon2::GenericPoseidon2LinearLayers;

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

/// Cells one full round commits: an S-box register per element, then the state
/// after the round.
const FULL_ROUND_CELLS: usize = WIDTH * SBOX_REGISTERS + WIDTH;

/// Cells one partial round commits: the S-box register for the first element,
/// then that element after the S-box.
const PARTIAL_ROUND_CELLS: usize = SBOX_REGISTERS + 1;

/// Columns one permutation occupies.
pub const COLUMNS: usize =
    WIDTH + 2 * HALF_FULL_ROUNDS * FULL_ROUND_CELLS + PARTIAL_ROUNDS * PARTIAL_ROUND_CELLS;

const BEGINNING: usize = WIDTH;
const PARTIAL: usize = BEGINNING + HALF_FULL_ROUNDS * FULL_ROUND_CELLS;
const ENDING: usize = PARTIAL + PARTIAL_ROUNDS * PARTIAL_ROUND_CELLS;

/// The permutation's inputs, relative to `base`: the two digests it compresses.
pub const fn inputs(base: usize) -> usize {
    base
}

const fn beginning_full_round(base: usize, round: usize) -> usize {
    base + BEGINNING + round * FULL_ROUND_CELLS
}

const fn ending_full_round(base: usize, round: usize) -> usize {
    base + ENDING + round * FULL_ROUND_CELLS
}

const fn partial_round(base: usize, round: usize) -> usize {
    base + PARTIAL + round * PARTIAL_ROUND_CELLS
}

const fn full_round_sbox(round_base: usize, i: usize) -> usize {
    round_base + i * SBOX_REGISTERS
}

const fn full_round_post(round_base: usize) -> usize {
    round_base + WIDTH * SBOX_REGISTERS
}

/// The digest the permutation keeps: the first [`DIGEST`] elements of the state
/// after the last ending full round.
pub const fn output(base: usize) -> usize {
    full_round_post(ending_full_round(base, HALF_FULL_ROUNDS - 1))
}

/// Constrain the permutation columns at `base` to be an honest width-16
/// Poseidon2 permutation of the inputs there.
pub fn eval<AB: AirBuilder<F = F>>(builder: &mut AB, row: &[AB::Var], base: usize) {
    let mut state: [AB::Expr; WIDTH] = core::array::from_fn(|i| row[inputs(base) + i].into());

    LinearLayers::external_linear_layer(&mut state);

    for round in 0..HALF_FULL_ROUNDS {
        eval_full_round(
            builder,
            row,
            &mut state,
            beginning_full_round(base, round),
            &MERSENNE31_POSEIDON2_RC_16_EXTERNAL_INITIAL[round],
        );
    }
    for round in 0..PARTIAL_ROUNDS {
        eval_partial_round(
            builder,
            row,
            &mut state,
            partial_round(base, round),
            MERSENNE31_POSEIDON2_RC_16_INTERNAL[round],
        );
    }
    for round in 0..HALF_FULL_ROUNDS {
        eval_full_round(
            builder,
            row,
            &mut state,
            ending_full_round(base, round),
            &MERSENNE31_POSEIDON2_RC_16_EXTERNAL_FINAL[round],
        );
    }
}

/// A full round: add the round constant to every element, apply the S-box to
/// every element, mix with the external matrix, and commit the result.
fn eval_full_round<AB: AirBuilder<F = F>>(
    builder: &mut AB,
    row: &[AB::Var],
    state: &mut [AB::Expr; WIDTH],
    round_base: usize,
    constants: &[F; WIDTH],
) {
    for (i, s) in state.iter_mut().enumerate() {
        *s += constants[i].dup();
        eval_sbox(builder, row[full_round_sbox(round_base, i)], s);
    }
    LinearLayers::external_linear_layer(state);
    // Committing the post row keeps the next round's constraints degree 3
    // rather than compounding across rounds.
    for (i, s) in state.iter_mut().enumerate() {
        let post: AB::Expr = row[full_round_post(round_base) + i].into();
        builder.assert_eq(s.clone(), post.clone());
        *s = post;
    }
}

/// A partial round: the S-box applies to the first element only, then the
/// internal matrix mixes the state.
fn eval_partial_round<AB: AirBuilder<F = F>>(
    builder: &mut AB,
    row: &[AB::Var],
    state: &mut [AB::Expr; WIDTH],
    round_base: usize,
    constant: F,
) {
    state[0] += constant.dup();
    eval_sbox(builder, row[round_base], &mut state[0]);
    let post: AB::Expr = row[round_base + SBOX_REGISTERS].into();
    builder.assert_eq(state[0].clone(), post.clone());
    state[0] = post;
    LinearLayers::internal_linear_layer(state);
}

/// `x^5`, as `x^3 * x^2` with `x^3` committed.
///
/// Written directly for `(5, 1)` rather than matching over every supported
/// `(degree, registers)` pair, since Mersenne31 has one S-box degree and these
/// AIRs fix the register count.
fn eval_sbox<AB: AirBuilder<F = F>>(builder: &mut AB, register: AB::Var, x: &mut AB::Expr) {
    let committed_cube: AB::Expr = register.into();
    let square = x.square();
    builder.assert_eq(committed_cube.clone(), square.clone() * x.clone());
    *x = committed_cube * square;
}

/// Run the permutation over `state`, writing every committed intermediate into
/// the row at `base`, and return the digest it keeps.
pub fn fill(row: &mut [F], base: usize, mut state: [F; WIDTH]) -> [F; DIGEST] {
    row[inputs(base)..inputs(base) + WIDTH].copy_from_slice(&state);
    LinearLayers::external_linear_layer(&mut state);
    for round in 0..HALF_FULL_ROUNDS {
        fill_full_round(
            row,
            &mut state,
            beginning_full_round(base, round),
            &MERSENNE31_POSEIDON2_RC_16_EXTERNAL_INITIAL[round],
        );
    }
    for round in 0..PARTIAL_ROUNDS {
        fill_partial_round(
            row,
            &mut state,
            partial_round(base, round),
            MERSENNE31_POSEIDON2_RC_16_INTERNAL[round],
        );
    }
    for round in 0..HALF_FULL_ROUNDS {
        fill_full_round(
            row,
            &mut state,
            ending_full_round(base, round),
            &MERSENNE31_POSEIDON2_RC_16_EXTERNAL_FINAL[round],
        );
    }
    state[..DIGEST].try_into().expect("digest fits")
}

fn fill_full_round(row: &mut [F], state: &mut [F; WIDTH], round_base: usize, constants: &[F; WIDTH]) {
    for (i, s) in state.iter_mut().enumerate() {
        *s += constants[i];
        // The register holds x^3; the constraint finishes the fifth power as
        // x^3 * x^2.
        row[full_round_sbox(round_base, i)] = s.cube();
        *s = s.exp_const_u64::<SBOX_DEGREE>();
    }
    LinearLayers::external_linear_layer(state);
    row[full_round_post(round_base)..full_round_post(round_base) + WIDTH].copy_from_slice(state);
}

fn fill_partial_round(row: &mut [F], state: &mut [F; WIDTH], round_base: usize, constant: F) {
    state[0] += constant;
    row[round_base] = state[0].cube();
    state[0] = state[0].exp_const_u64::<SBOX_DEGREE>();
    row[round_base + SBOX_REGISTERS] = state[0];
    LinearLayers::internal_linear_layer(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The permutation's own columns must come to the 300 the field sweep
    /// measured a proof over, or the proof sizes in `results/` describe a
    /// different circuit.
    #[test]
    fn the_permutation_occupies_three_hundred_columns() {
        assert_eq!(COLUMNS, 300);
    }
}
