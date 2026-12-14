//! The Merkle path AIR.
//!
//! What it proves, given a public root: every row holds an honest width-16
//! Poseidon2 permutation, the running digest enters each permutation on the
//! side its index bit says, each level's output is the next level's input, and
//! the output at the end of every path is the public root.
//!
//! What it does not prove: that a path's leaf is any particular account. The
//! leaf is witness data here. Binding it is the next circuit, and it needs
//! per-exit public data this one has no way to carry.
//!
//! The permutation constraints are written out rather than reused from
//! `p3-poseidon2-air`, whose `eval` is `pub(crate)`: the only entry point is its
//! own `Air::eval`, which assumes the permutation owns the whole row. That
//! crate is also deprecated as of 0.9.0.

use alloc_free::*;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Dup, PrimeCharacteristicRing};
use p3_mersenne_31::{
    GenericPoseidon2LinearLayersMersenne31 as LinearLayers, MERSENNE31_POSEIDON2_RC_16_EXTERNAL_FINAL,
    MERSENNE31_POSEIDON2_RC_16_EXTERNAL_INITIAL, MERSENNE31_POSEIDON2_RC_16_INTERNAL,
    Mersenne31 as F,
};
use p3_poseidon2::GenericPoseidon2LinearLayers;

use crate::columns::*;

mod alloc_free {
    pub use std::vec;
    pub use std::vec::Vec;
}

/// Proves `paths` Merkle paths of `depth` levels each against one public root.
///
/// Both are fixed at construction because the periodic column that marks the
/// last level of a path has `depth` as its period.
#[derive(Clone, Debug)]
pub struct MerklePathAir {
    depth: usize,
}

impl MerklePathAir {
    /// # Panics
    ///
    /// If `depth` is not a power of two. The last-level marker is a periodic
    /// column, whose period must divide the trace height, and both have to be
    /// powers of two.
    pub fn new(depth: usize) -> Self {
        assert!(
            depth.is_power_of_two(),
            "depth {depth} is not a power of two, so the level marker cannot be periodic"
        );
        Self { depth }
    }

    pub const fn depth(&self) -> usize {
        self.depth
    }
}

impl BaseAir<F> for MerklePathAir {
    fn width(&self) -> usize {
        WIDTH_COLS
    }

    /// Only the running digest is read from the next row, by the constraint
    /// chaining one level's output to the next level's input.
    fn main_next_row_columns(&self) -> Vec<usize> {
        (CUR..CUR + DIGEST).collect()
    }

    /// One column, zero everywhere but the last level of a path.
    fn num_periodic_columns(&self) -> usize {
        1
    }

    fn periodic_columns(&self) -> std::borrow::Cow<'_, [Vec<F>]> {
        let mut column = vec![F::ZERO; self.depth];
        column[self.depth - 1] = F::ONE;
        std::borrow::Cow::Owned(vec![column])
    }

    /// The root, as `DIGEST` field elements.
    fn num_public_values(&self) -> usize {
        DIGEST
    }

    /// The S-box commits one intermediate, so `x^5` is checked as two
    /// multiplications and nothing exceeds degree 3.
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for MerklePathAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice().to_vec();
        let next = main.next_slice().to_vec();

        let is_last_level: AB::Expr = builder.periodic_values()[0].into();
        let root: Vec<AB::Expr> = builder.public_values()[..DIGEST]
            .iter()
            .map(|&v| v.into())
            .collect();

        // The side bit has to be a bit, or the two selection constraints below
        // could both be satisfied by a value that is neither side.
        let bit: AB::Expr = local[BIT].into();
        builder.assert_bool(bit.clone());

        // The running digest enters on the left when the bit is zero and on the
        // right when it is one. The other half of the input is the sibling,
        // which nothing constrains: it is the witness.
        for i in 0..DIGEST {
            let cur: AB::Expr = local[CUR + i].into();
            let left: AB::Expr = local[INPUTS + i].into();
            let right: AB::Expr = local[INPUTS + DIGEST + i].into();
            builder.assert_zero((AB::Expr::ONE - bit.clone()) * (left - cur.clone()));
            builder.assert_zero(bit.clone() * (right - cur));
        }

        eval_permutation(builder, &local);

        // Within a path, this level's output is the next level's input. Across
        // a path boundary nothing is asserted, so the next path starts from a
        // fresh leaf.
        let mut transition = builder.when_transition();
        for i in 0..DIGEST {
            let out: AB::Expr = local[output() + i].into();
            let next_cur: AB::Expr = next[CUR + i].into();
            transition.assert_zero(
                (AB::Expr::ONE - is_last_level.clone()) * (next_cur - out),
            );
        }

        // Every path ends at the root.
        for i in 0..DIGEST {
            let out: AB::Expr = local[output() + i].into();
            builder.assert_zero(is_last_level.clone() * (out - root[i].clone()));
        }
    }
}

/// Constrain the row's permutation columns to be an honest Poseidon2 width-16
/// permutation of its `INPUTS`.
fn eval_permutation<AB: AirBuilder<F = F>>(builder: &mut AB, local: &[AB::Var]) {
    let mut state: [AB::Expr; WIDTH] =
        core::array::from_fn(|i| local[INPUTS + i].into());

    LinearLayers::external_linear_layer(&mut state);

    for round in 0..HALF_FULL_ROUNDS {
        eval_full_round(
            builder,
            local,
            &mut state,
            beginning_full_round(round),
            &MERSENNE31_POSEIDON2_RC_16_EXTERNAL_INITIAL[round],
        );
    }
    for round in 0..PARTIAL_ROUNDS {
        eval_partial_round(
            builder,
            local,
            &mut state,
            partial_round(round),
            MERSENNE31_POSEIDON2_RC_16_INTERNAL[round],
        );
    }
    for round in 0..HALF_FULL_ROUNDS {
        eval_full_round(
            builder,
            local,
            &mut state,
            ending_full_round(round),
            &MERSENNE31_POSEIDON2_RC_16_EXTERNAL_FINAL[round],
        );
    }
}

/// A full round: add the round constant to every element, apply the S-box to
/// every element, mix with the external matrix, and commit the result.
fn eval_full_round<AB: AirBuilder<F = F>>(
    builder: &mut AB,
    local: &[AB::Var],
    state: &mut [AB::Expr; WIDTH],
    base: usize,
    constants: &[F; WIDTH],
) {
    for (i, s) in state.iter_mut().enumerate() {
        *s += constants[i].dup();
        eval_sbox(builder, local[full_round_sbox(base, i)], s);
    }
    LinearLayers::external_linear_layer(state);
    // Committing the post row keeps the next round's constraints degree 3
    // rather than compounding across rounds.
    for (i, s) in state.iter_mut().enumerate() {
        let post: AB::Expr = local[full_round_post(base) + i].into();
        builder.assert_eq(s.clone(), post.clone());
        *s = post;
    }
}

/// A partial round: the S-box applies to the first element only, then the
/// internal matrix mixes the state.
fn eval_partial_round<AB: AirBuilder<F = F>>(
    builder: &mut AB,
    local: &[AB::Var],
    state: &mut [AB::Expr; WIDTH],
    base: usize,
    constant: F,
) {
    state[0] += constant.dup();
    eval_sbox(builder, local[partial_round_sbox(base)], &mut state[0]);
    let post: AB::Expr = local[partial_round_post_sbox(base)].into();
    builder.assert_eq(state[0].clone(), post.clone());
    state[0] = post;
    LinearLayers::internal_linear_layer(state);
}

/// `x^5`, as `x^3 * x^2` with `x^3` committed.
///
/// Written directly for `(5, 1)` rather than matching over every supported
/// `(degree, registers)` pair, since Mersenne31 has one S-box degree and this
/// AIR fixes the register count.
fn eval_sbox<AB: AirBuilder<F = F>>(builder: &mut AB, register: AB::Var, x: &mut AB::Expr) {
    let committed_cube: AB::Expr = register.into();
    let square = x.square();
    builder.assert_eq(committed_cube.clone(), square.clone() * x.clone());
    *x = committed_cube * square;
}
