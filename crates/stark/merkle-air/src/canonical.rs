//! Splitting a field element into the thirty bits the WOTS+ message uses and
//! the bit above them.
//!
//! The signed message is the low [`LIMB_BITS`] bits of each digest element, so
//! a circuit that computes the transaction digest itself has to state the
//! relationship between the element and the message: `x = low + 2^30 * top`.
//!
//! That statement is not quite enough. Mersenne31's modulus is `2^31 - 1`, so a
//! canonical element runs to `2^31 - 2`, while `low + 2^30 * top` runs to
//! `2^31 - 1`, which is zero. Exactly one pair is therefore a second name for
//! an element the prover does not hold:
//!
//! ```text
//!   low = 2^30 - 1, top = 1   ->   2^31 - 1   ==   0   (mod 2^31 - 1)
//! ```
//!
//! Left alone, a prover holding a digest element of zero could claim its
//! message limb is `2^30 - 1`, which is a different message under the same
//! digest. One pair, so one constraint: when the top bit is set, the low part
//! must have an inverse after `2^30 - 1` is taken off it, which says it is not
//! that value. The inverse is a witness column; nothing constrains it when the
//! top bit is clear.
//!
//! The low part still needs its own thirty-bit range check. The update AIR
//! shows the cheap way to get one: a bit a row, accumulated against a periodic
//! column of powers of two, in rows the hashing needs anyway.

use p3_air::AirBuilder;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_mersenne_31::Mersenne31 as F;
use qbtc_l2_state::limbs::LIMB_BITS;

/// The one low value that aliases when the top bit is set.
pub const ALIASING_LOW: u32 = (1 << LIMB_BITS) - 1;

/// Split a canonical element the way the constraints read it.
///
/// Returns the low [`LIMB_BITS`] bits and the bit above them.
pub fn split(x: F) -> (F, F) {
    let value = x.as_canonical_u32();
    (
        F::from_u32(value & ALIASING_LOW),
        F::from_u32(value >> LIMB_BITS),
    )
}

/// The witness the aliasing constraint needs: the inverse of
/// `low - (2^30 - 1)`, or zero when the top bit is clear and nothing is asked
/// of it.
///
/// # Panics
///
/// On the aliasing pair itself, which has no inverse. A prover reaching this
/// has a digest element of `2^31 - 1`, which is not canonical, so the state it
/// is working from is already wrong.
pub fn alias_witness(low: F, top: F) -> F {
    if top == F::ZERO {
        return F::ZERO;
    }
    (low - F::from_u32(ALIASING_LOW))
        .try_inverse()
        .expect("the aliasing pair cannot be decomposed")
}

/// Constrain `x == low + 2^30 * top`, with `top` a bit and the aliasing pair
/// ruled out.
///
/// `gate` selects the rows this applies to. The caller still has to range-check
/// `low` to thirty bits; without that a prover can put anything in it and set
/// `top` to match.
pub fn eval_split<AB: AirBuilder<F = F>>(
    builder: &mut AB,
    gate: AB::Expr,
    x: AB::Expr,
    low: AB::Expr,
    top: AB::Expr,
    alias_inverse: AB::Expr,
) {
    builder.assert_zero(gate.clone() * top.clone() * (AB::Expr::ONE - top.clone()));
    builder.assert_zero(
        gate.clone() * (x - low.clone() - top.clone() * AB::Expr::from_u64(1 << LIMB_BITS)),
    );
    // When the top bit is set the low part has to differ from 2^30 - 1, which
    // is what having an inverse after subtracting it says.
    builder.assert_zero(
        gate * top
            * ((low - AB::Expr::from_u32(ALIASING_LOW)) * alias_inverse - AB::Expr::ONE),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_air::{Air, BaseAir, WindowAccess, check_constraints};
    use p3_matrix::dense::RowMajorMatrix;

    /// The reason the constraint exists, stated as arithmetic.
    #[test]
    fn the_aliasing_pair_is_a_second_name_for_zero() {
        let low = F::from_u32(ALIASING_LOW);
        let top = F::ONE;
        assert_eq!(low + top * F::from_u64(1 << LIMB_BITS), F::ZERO);
        // And it is the only one: anything smaller stays below the modulus.
        let next_lowest = F::from_u32(ALIASING_LOW - 1) + F::from_u64(1 << LIMB_BITS);
        assert_ne!(next_lowest, F::ZERO);
        assert_eq!(next_lowest.as_canonical_u32(), (1 << 31) - 2);
    }

    #[test]
    fn splitting_round_trips() {
        for value in [0u32, 1, ALIASING_LOW - 1, ALIASING_LOW, 1 << LIMB_BITS, (1 << 31) - 2] {
            let x = F::from_u32(value);
            let (low, top) = split(x);
            assert_eq!(low + top * F::from_u64(1 << LIMB_BITS), x, "value {value}");
            assert!(low.as_canonical_u32() <= ALIASING_LOW);
            assert!(top == F::ZERO || top == F::ONE);
        }
    }

    /// An element of zero splits with the top bit clear, never as the aliasing
    /// pair, so an honest prover never needs the witness that does not exist.
    #[test]
    fn zero_splits_with_the_top_bit_clear() {
        let (low, top) = split(F::ZERO);
        assert_eq!(low, F::ZERO);
        assert_eq!(top, F::ZERO);
    }

    /// A one-row AIR holding nothing but the split, to exercise the
    /// constraints rather than the helpers.
    struct SplitAir;

    const X: usize = 0;
    const LOW: usize = 1;
    const TOP: usize = 2;
    const INV: usize = 3;
    const COLS: usize = 4;

    impl BaseAir<F> for SplitAir {
        fn width(&self) -> usize {
            COLS
        }
        fn main_next_row_columns(&self) -> Vec<usize> {
            Vec::new()
        }
        fn max_constraint_degree(&self) -> Option<usize> {
            Some(3)
        }
    }

    impl<AB: AirBuilder<F = F>> Air<AB> for SplitAir {
        fn eval(&self, builder: &mut AB) {
            let main = builder.main();
            let row = main.current_slice().to_vec();
            eval_split(
                builder,
                AB::Expr::ONE,
                row[X].into(),
                row[LOW].into(),
                row[TOP].into(),
                row[INV].into(),
            );
        }
    }

    fn trace(x: F, low: F, top: F, inv: F) -> RowMajorMatrix<F> {
        // Two rows, since a trace has to have more than one.
        let mut values = Vec::new();
        for _ in 0..2 {
            values.extend_from_slice(&[x, low, top, inv]);
        }
        RowMajorMatrix::new(values, COLS)
    }

    #[test]
    fn an_honest_split_satisfies_the_constraints() {
        for value in [0u32, 7, ALIASING_LOW, 1 << LIMB_BITS, (1 << 31) - 2] {
            let x = F::from_u32(value);
            let (low, top) = split(x);
            let inv = alias_witness(low, top);
            check_constraints(&SplitAir, &trace(x, low, top, inv), &[]);
        }
    }

    /// The forgery the constraint exists to stop: a digest element of zero
    /// claimed as a message limb of 2^30 - 1.
    #[test]
    fn the_aliasing_pair_is_refused() {
        let low = F::from_u32(ALIASING_LOW);
        let top = F::ONE;
        // The prover may put anything in the witness column; none of it works.
        for inv in [F::ZERO, F::ONE, F::from_u32(12_345), -F::ONE] {
            let result = std::panic::catch_unwind(move || {
                check_constraints(&SplitAir, &trace(F::ZERO, low, top, inv), &[])
            });
            assert!(result.is_err(), "the aliasing pair was accepted with witness {inv:?}");
        }
    }

    /// A top bit that is not a bit, and a split that does not add up.
    #[test]
    fn a_dishonest_split_is_refused() {
        let cases = [
            (F::from_u32(5), F::from_u32(5), F::from_u32(2)),
            (F::from_u32(5), F::from_u32(4), F::ZERO),
        ];
        for (x, low, top) in cases {
            let result = std::panic::catch_unwind(move || {
                check_constraints(&SplitAir, &trace(x, low, top, F::ZERO), &[])
            });
            assert!(result.is_err(), "a dishonest split was accepted");
        }
    }
}
