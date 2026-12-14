//! The Merkle path AIR.
//!
//! Given a public state root and a public digest over the exit list, it proves:
//! every row holds an honest width-16 Poseidon2 permutation; the running digest
//! enters each permutation on the side its index bit says; each level's output
//! is the next level's input; every path ends at the public root; each exit's
//! account index and leaf are hashed into a record; and those records fold into
//! the public digest.
//!
//! The exit list itself goes on L1 as data, which it has to anyway — L1 needs to
//! know who is being paid. L1 recomputes the digest from that list and checks it
//! against this proof's public value. Two permutations per exit buy that
//! binding, against thirty for the path.
//!
//! An exit is thirty-two rows: one record row, thirty path rows, one
//! accumulator row. The trace height must be a power of two and the row-kind
//! markers are periodic with the exit as their period, so the exit has to be a
//! power of two rows. That is what sets the tree depth at thirty.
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

/// Proves a batch of forced exits against one public state root, binding each
/// to a public digest over the exit list.
///
/// The shape is fixed: [`PATH_LEVELS`] path rows between a record row and an
/// accumulator row, [`ROWS_PER_EXIT`] in all.
#[derive(Clone, Copy, Debug, Default)]
pub struct MerklePathAir;

impl MerklePathAir {
    pub const fn new() -> Self {
        Self
    }

    /// Levels in the state tree this AIR proves paths through.
    pub const fn depth(&self) -> usize {
        PATH_LEVELS
    }
}

/// Which kind of row this is, as periodic columns. One per kind rather than an
/// encoded value, because a constraint gated on a kind then costs one
/// multiplication instead of an equality test.
struct Marks<E> {
    /// The record row, which hashes the index together with the leaf.
    record: E,
    /// Any path row.
    path: E,
    /// The last path row, whose output is the state root.
    root: E,
    /// The accumulator row.
    acc: E,
}

impl<E: Clone> Marks<E> {
    fn read(values: &[E]) -> Self {
        Self {
            record: values[0].clone(),
            path: values[1].clone(),
            root: values[2].clone(),
            acc: values[3].clone(),
        }
    }
}

impl BaseAir<F> for MerklePathAir {
    fn width(&self) -> usize {
        WIDTH_COLS
    }

    /// The running digest, the remaining index, the record and the accumulator
    /// are all read one row ahead; the permutation's own columns are not.
    fn main_next_row_columns(&self) -> Vec<usize> {
        (CUR..CUR + DIGEST)
            .chain(core::iter::once(IDX))
            .chain(RECORD..RECORD + DIGEST)
            .chain(ACC..ACC + DIGEST)
            .collect()
    }

    /// One marker per row kind, in the order [`Marks::read`] expects.
    fn num_periodic_columns(&self) -> usize {
        4
    }

    fn periodic_columns(&self) -> std::borrow::Cow<'_, [Vec<F>]> {
        let mark = |f: &dyn Fn(usize) -> bool| {
            (0..ROWS_PER_EXIT)
                .map(|row| if f(row) { F::ONE } else { F::ZERO })
                .collect::<Vec<F>>()
        };
        std::borrow::Cow::Owned(vec![
            mark(&|row| row == RECORD_ROW),
            mark(&|row| (1..=ROOT_ROW).contains(&row)),
            mark(&|row| row == ROOT_ROW),
            mark(&|row| row == ACC_ROW),
        ])
    }

    /// The state root, then the digest over the exit list.
    fn num_public_values(&self) -> usize {
        2 * DIGEST
    }

    /// The S-box commits one intermediate, so `x^5` costs two multiplications.
    /// The gated path constraints are a marker times two trace terms, which is
    /// the same degree. Hinted one higher than that, since overestimating only
    /// widens the quotient domain while an underestimate is not used at all.
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for MerklePathAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice().to_vec();
        let next = main.next_slice().to_vec();

        let mark = Marks::<AB::Expr>::read(
            &builder
                .periodic_values()
                .iter()
                .map(|&v| v.into())
                .collect::<Vec<_>>(),
        );
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();
        let (root, exit_digest) = public.split_at(DIGEST);

        let at = |row: &[AB::Var], col: usize, i: usize| -> AB::Expr { row[col + i].into() };
        let out = |row: &[AB::Var], i: usize| -> AB::Expr { row[output() + i].into() };

        // Every row runs an honest permutation, whatever kind of row it is.
        eval_permutation(builder, &local);

        let bit: AB::Expr = local[BIT].into();
        builder.assert_bool(bit.clone());

        // --- path rows -----------------------------------------------------
        //
        // The running digest enters on the left when the bit is zero and on the
        // right when it is one. The other half of the input is the sibling,
        // which nothing constrains: it is the witness.
        for i in 0..DIGEST {
            let cur = at(&local, CUR, i);
            let left = at(&local, INPUTS, i);
            let right = at(&local, INPUTS + DIGEST, i);
            builder.assert_zero(
                mark.path.clone() * (AB::Expr::ONE - bit.clone()) * (left - cur.clone()),
            );
            builder.assert_zero(mark.path.clone() * bit.clone() * (right - cur));
        }

        // Every path ends at the state root.
        for i in 0..DIGEST {
            builder.assert_zero(mark.root.clone() * (out(&local, i) - root[i].clone()));
        }

        // --- record row ----------------------------------------------------
        //
        // The record is the index hashed with the leaf. The leaf is the next
        // row's running digest, which is where the path starts.
        builder.assert_zero(
            mark.record.clone() * (at(&local, INPUTS, 0) - at(&local, IDX, 0)),
        );
        for i in 1..DIGEST {
            builder.assert_zero(mark.record.clone() * at(&local, INPUTS, i));
        }
        for i in 0..DIGEST {
            builder.assert_zero(
                mark.record.clone() * (at(&local, INPUTS + DIGEST, i) - at(&next, CUR, i)),
            );
        }

        // --- accumulator row -----------------------------------------------
        //
        // Fold this exit's record into the running digest over the batch.
        for i in 0..DIGEST {
            builder.assert_zero(
                mark.acc.clone() * (at(&local, INPUTS, i) - at(&local, ACC, i)),
            );
            builder.assert_zero(
                mark.acc.clone() * (at(&local, INPUTS + DIGEST, i) - at(&local, RECORD, i)),
            );
        }

        // The index is carried down and consumed a bit at a time, rather than
        // accumulated upward, because the record row needs the whole of it
        // before any bit has been read.
        let idx: AB::Expr = local[IDX].into();
        let next_idx: AB::Expr = next[IDX].into();

        // By the accumulator row every bit has been consumed. Without this an
        // index could carry a high part no bit ever accounted for.
        builder.assert_zero(mark.acc.clone() * idx.clone());

        // --- what carries between rows ---------------------------------------
        let mut transition = builder.when_transition();

        // Within a path, this level's output is the next level's input. Not
        // across the root row, where the next path starts from a fresh leaf.
        let chain = mark.path.clone() - mark.root.clone();
        for i in 0..DIGEST {
            transition.assert_zero(chain.clone() * (at(&next, CUR, i) - out(&local, i)));
        }

        transition.assert_zero(
            mark.path.clone() * (idx.clone() - bit - next_idx.clone() - next_idx.clone()),
        );
        // The record row holds the same index as the path that follows it.
        transition.assert_zero(mark.record.clone() * (next_idx - idx));
        // The record is written on the record row and read on the accumulator
        // row, thirty rows later.
        for i in 0..DIGEST {
            let here = at(&local, RECORD, i);
            let there = at(&next, RECORD, i);
            transition
                .assert_zero(mark.record.clone() * (there.clone() - out(&local, i)));
            transition.assert_zero(
                (AB::Expr::ONE - mark.record.clone() - mark.acc.clone())
                    * (there - here),
            );
        }

        // The accumulator stands still except on accumulator rows.
        for i in 0..DIGEST {
            let here = at(&local, ACC, i);
            let there = at(&next, ACC, i);
            transition
                .assert_zero(mark.acc.clone() * (there.clone() - out(&local, i)));
            transition
                .assert_zero((AB::Expr::ONE - mark.acc.clone()) * (there - here));
        }

        // --- the ends of the trace -------------------------------------------
        //
        // The batch starts from an empty accumulator and ends at the public
        // digest. The last row is an accumulator row, so its output is the
        // digest over every exit in the batch.
        let mut first = builder.when_first_row();
        for i in 0..DIGEST {
            first.assert_zero(at(&local, ACC, i));
        }
        let mut last = builder.when_last_row();
        for i in 0..DIGEST {
            last.assert_zero(out(&local, i) - exit_digest[i].clone());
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
