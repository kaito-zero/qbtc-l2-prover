//! The WOTS+ chain AIR: the bulk of a transfer.
//!
//! A transfer spends 500 of its ~590 permutations inside one signature
//! verification, and 375 of those are hash-chain steps. This AIR proves them.
//!
//! One chain is four rows: three steps, then a row that folds the chain's end
//! into a running digest over all the ends. With the chain count rounded up to
//! 128 that is 512 rows holding 500 permutations, so the trace is a power of
//! two with nothing wasted but the twelve rows of the three padding chains.
//!
//! ## What a step row does
//!
//! Verification walks each chain from the position its message digit names to
//! the end of the chain, so the number of steps varies with the digit while the
//! trace's shape cannot. Every chain therefore gets all `w - 1` step rows, and
//! a per-row flag says whether that step is applied:
//!
//! ```text
//! v_{j+1} = active_j ? step(v_j, tweak) : v_j
//! ```
//!
//! The flags are constrained to rise once and not fall, so a chain's applied
//! steps are the contiguous tail `digit..w-1` that the scheme defines, rather
//! than any subset. The digit is `(w - 1) - sum(active)`.
//!
//! ## Two modes, and what each proves
//!
//! [`ChainAir::new`] leaves the digits as witness data, so it proves that
//! *some* digits walk the signature to the public key. That is the chain
//! machinery, not a signature check, and it is the mode the batching
//! measurements use because it takes any number of signatures in one proof.
//!
//! [`ChainAir::binding`] ties the digits to a public message, which makes it a
//! verification, at the cost of one public message per signature and so one
//! signature per proof.
//!
//! The transfer circuit does neither: it binds the digits to a digest it
//! computes in the same trace, so there is no public message to pay for and a
//! batch can hold as many transfers as the trace has room for. This AIR stays
//! as the place the chain machinery is measured on its own.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_mersenne_31::Mersenne31 as F;

use crate::perm::{self, DIGEST, WIDTH};

/// Winternitz chain length for w = 4: three steps from position 0 to the end.
pub const STEPS: usize = 3;

/// Rows one chain occupies: its steps, then the row folding its end into the
/// public key digest.
pub const ROWS_PER_CHAIN: usize = STEPS + 1;

/// Chains per signature, rounded up from the scheme's 125 to a power of two.
///
/// The three extra chains carry no message digit and are always walked their
/// full length. They cost nine permutations and 96 signature bytes, and buy a
/// trace whose height is a power of two without a preprocessed column marking
/// where the real chains stop.
pub const CHAINS: usize = 128;

/// Chains that carry message or checksum digits.
pub const REAL_CHAINS: usize = 125;

/// The value entering this row: the signature element on a chain's first row,
/// and the chain's end on its fold row.
pub const V: usize = 0;

/// Whether this row's step is applied. Boolean, and non-decreasing within a
/// chain.
pub const ACTIVE: usize = V + DIGEST;

/// Which chain this row belongs to. Supplies the tweak together with the step
/// index, so neither has to be a preprocessed column.
pub const CHAIN: usize = ACTIVE + 1;

/// The running digest over the chain ends.
pub const ACC: usize = CHAIN + 1;

/// Flags applied so far in this chain. On a fold row this is the whole count,
/// and the chain's digit is `STEPS - APPLIED`.
pub const APPLIED: usize = ACC + DIGEST;

/// This element's digits accumulated back into the element, to be checked
/// against the public message.
pub const BITACC: usize = APPLIED + 1;

/// The checksum as the message digits define it: the sum of `w - 1 - digit`.
pub const CSUM: usize = BITACC + 1;

/// The checksum as the checksum digits spell it, so the two can be compared.
pub const CSDIG: usize = CSUM + 1;

/// Where the permutation's own columns start.
pub const PERM: usize = CSDIG + 1;

/// Message elements, so elements in a digest.
pub const ELEMENTS: usize = DIGEST;

/// Digits an element's bits make at w = 4: thirty bits, two to a digit.
pub const DIGITS_PER_ELEMENT: usize = 15;

/// Chain slots an element gets: its digits, plus one that closes it.
pub const SLOTS_PER_ELEMENT: usize = 16;

/// Chains carrying checksum digits, in the closing slots of the last elements.
pub const CHECKSUM_CHAINS: usize = 5;

/// Closing slots before the checksum ones, which carry no digit at all.
pub const SPARE_ELEMENTS: usize = ELEMENTS - CHECKSUM_CHAINS;

/// The permutation's inputs.
pub const INPUTS: usize = PERM;

/// Total columns.
pub const WIDTH_COLS: usize = PERM + perm::COLUMNS;

/// The digest this row's permutation produced.
pub const fn output() -> usize {
    perm::output(PERM)
}

/// How a chain index and a step index combine into a tweak, so that no two
/// hash calls in the scheme share an input. Mirrors `Wots::walk`.
pub const fn tweak(chain: usize, step: usize) -> u32 {
    ((chain as u32) << 8) | step as u32
}

/// Proves WOTS+ chains against a public key digest, and optionally ties the
/// digits those chains used back to a public message.
///
/// Without the tie this proves that *some* digits walk the signature to the
/// key, which is the chain machinery but not a signature check. With it the
/// digits have to be the ones the message defines, checksum included, and the
/// statement is a verification.
///
/// The tie costs a public message per signature, so a bound AIR proves one
/// signature at a time. That is not a limitation of the binding but of where
/// the message comes from: in the transfer circuit the message is the
/// transaction digest, computed in the same trace, and the digits tie to that
/// row's output rather than to a public value.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChainAir {
    bind: bool,
}

impl ChainAir {
    /// Chains only, for any number of signatures.
    pub const fn new() -> Self {
        Self { bind: false }
    }

    /// Chains with the digits tied to a public message. One signature.
    pub const fn binding() -> Self {
        Self { bind: true }
    }
}

/// Which kind of row this is, and which step it holds.
struct Marks<E> {
    /// A step row.
    step: E,
    /// The last step row of a chain, where the rising flags stop being checked.
    last_step: E,
    /// The fold row.
    fold: E,
    /// The step index, for the tweak.
    index: E,
    /// The last fold row of a signature, where the chain counter restarts
    /// rather than advancing.
    signature_end: E,
    /// A chain's first step row, where the applied-flag count starts over.
    first_step: E,
    /// On a fold row, the weight this chain's digit carries in its element:
    /// `4^slot`, and zero in a closing slot.
    weight: E,
    /// One per element, marking the fold row of its closing slot.
    closing: Vec<E>,
}

impl<E: Clone + Default> Marks<E> {
    /// The binding markers are only there when the AIR binds the message, so
    /// the tail is read as empty rather than indexed.
    fn read(values: &[E]) -> Self {
        if values.len() < 7 + ELEMENTS {
            return Self {
                step: values[0].clone(),
                last_step: values[1].clone(),
                fold: values[2].clone(),
                index: values[3].clone(),
                signature_end: values[4].clone(),
                first_step: E::default(),
                weight: E::default(),
                closing: Vec::new(),
            };
        }
        Self {
            step: values[0].clone(),
            last_step: values[1].clone(),
            fold: values[2].clone(),
            index: values[3].clone(),
            signature_end: values[4].clone(),
            first_step: values[5].clone(),
            weight: values[6].clone(),
            closing: values[7..7 + ELEMENTS].to_vec(),
        }
    }
}

impl BaseAir<F> for ChainAir {
    fn width(&self) -> usize {
        WIDTH_COLS
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (V..V + DIGEST)
            .chain(core::iter::once(ACTIVE))
            .chain(core::iter::once(CHAIN))
            .chain(ACC..ACC + DIGEST)
            .chain(APPLIED..=CSDIG)
            .collect()
    }

    fn num_periodic_columns(&self) -> usize {
        if self.bind { 7 + ELEMENTS } else { 5 }
    }

    fn periodic_columns(&self) -> std::borrow::Cow<'_, [Vec<F>]> {
        let mark = |f: &dyn Fn(usize) -> bool| {
            (0..ROWS_PER_CHAIN)
                .map(|row| if f(row) { F::ONE } else { F::ZERO })
                .collect::<Vec<F>>()
        };
        let mut columns = vec![
            mark(&|row| row < STEPS),
            mark(&|row| row == STEPS - 1),
            mark(&|row| row == STEPS),
            (0..ROWS_PER_CHAIN).map(|row| F::from_usize(row.min(STEPS))).collect(),
            // Period one signature rather than one chain, so several
            // signatures can share a proof: the chain counter restarts at each
            // boundary, which keeps every signature's tweaks the ones the
            // reference implementation uses.
            (0..CHAINS * ROWS_PER_CHAIN)
                .map(|row| {
                    if row == CHAINS * ROWS_PER_CHAIN - 1 { F::ONE } else { F::ZERO }
                })
                .collect(),
        ];
        if self.bind {
            // Period one chain: the row a chain's flag count starts from.
            columns.push(
                (0..ROWS_PER_CHAIN)
                    .map(|row| if row == 0 { F::ONE } else { F::ZERO })
                    .collect(),
            );
            // Period one element: the weight a slot's digit carries, on that
            // slot's fold row. Zero in the closing slot, which carries a
            // checksum digit rather than part of the element.
            columns.push(
                (0..SLOTS_PER_ELEMENT * ROWS_PER_CHAIN)
                    .map(|row| {
                        let (slot, within) = (row / ROWS_PER_CHAIN, row % ROWS_PER_CHAIN);
                        if within == STEPS && slot < DIGITS_PER_ELEMENT {
                            F::from_u64(1 << (2 * slot))
                        } else {
                            F::ZERO
                        }
                    })
                    .collect(),
            );
            // Period one signature: the fold row closing each element.
            for element in 0..ELEMENTS {
                let closing = (element * SLOTS_PER_ELEMENT + DIGITS_PER_ELEMENT)
                    * ROWS_PER_CHAIN
                    + STEPS;
                columns.push(
                    (0..CHAINS * ROWS_PER_CHAIN)
                        .map(|row| if row == closing { F::ONE } else { F::ZERO })
                        .collect(),
                );
            }
        }
        std::borrow::Cow::Owned(columns)
    }

    /// The public key digest over every chain end, then the message the digits
    /// must come from when the AIR binds them.
    fn num_public_values(&self) -> usize {
        if self.bind { DIGEST + ELEMENTS } else { DIGEST }
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for ChainAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice().to_vec();
        let next = main.next_slice().to_vec();

        let mark = Marks::<AB::Expr>::read(
            &builder.periodic_values().iter().map(|&v| v.into()).collect::<Vec<_>>(),
        );
        let pk: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();

        let at = |row: &[AB::Var], col: usize, i: usize| -> AB::Expr { row[col + i].into() };
        let out = |row: &[AB::Var], i: usize| -> AB::Expr { row[output() + i].into() };

        perm::eval(builder, &local, PERM);

        let active: AB::Expr = local[ACTIVE].into();
        builder.assert_bool(active.clone());

        // --- step rows -----------------------------------------------------
        //
        // The permutation compresses the running value against a block holding
        // only the tweak, which is where `Hasher::chain_step` puts it.
        for i in 0..DIGEST {
            builder.assert_zero(
                mark.step.clone() * (at(&local, INPUTS, i) - at(&local, V, i)),
            );
        }
        let chain: AB::Expr = local[CHAIN].into();
        let tweak = chain.clone() * AB::Expr::from_u32(256) + mark.index.clone();
        builder.assert_zero(mark.step.clone() * (at(&local, INPUTS + DIGEST, 0) - tweak));
        for i in 1..DIGEST {
            builder.assert_zero(mark.step.clone() * at(&local, INPUTS + DIGEST, i));
        }

        // --- fold row ------------------------------------------------------
        //
        // The chain's end is whatever the running value reached; fold it into
        // the digest over all the ends.
        for i in 0..DIGEST {
            builder.assert_zero(mark.fold.clone() * (at(&local, INPUTS, i) - at(&local, ACC, i)));
            builder.assert_zero(
                mark.fold.clone() * (at(&local, INPUTS + DIGEST, i) - at(&local, V, i)),
            );
        }

        let mut transition = builder.when_transition();

        // The running value advances only where the step is applied. A chain
        // whose digit is already the end of the chain carries its signature
        // through untouched.
        for i in 0..DIGEST {
            let carried = (AB::Expr::ONE - active.clone()) * at(&local, V, i)
                + active.clone() * out(&local, i);
            transition.assert_zero(mark.step.clone() * (at(&next, V, i) - carried));
        }

        // The flags rise once and never fall, so the applied steps are the
        // contiguous tail the scheme defines rather than any subset of three.
        let next_active: AB::Expr = next[ACTIVE].into();
        transition.assert_zero(
            (mark.step.clone() - mark.last_step.clone())
                * active.clone()
                * (AB::Expr::ONE - next_active),
        );

        // The chain index holds for a chain's rows and advances on the fold,
        // except at a signature boundary where it restarts at zero.
        let next_chain: AB::Expr = next[CHAIN].into();
        transition.assert_zero(mark.step.clone() * (next_chain.clone() - chain.clone()));
        transition.assert_zero(
            (mark.fold.clone() - mark.signature_end.clone())
                * (next_chain.clone() - chain.clone() - AB::Expr::ONE),
        );
        transition.assert_zero(mark.signature_end.clone() * next_chain);

        // The accumulator stands still except on fold rows.
        for i in 0..DIGEST {
            let here = at(&local, ACC, i);
            let there = at(&next, ACC, i);
            transition.assert_zero(mark.fold.clone() * (there.clone() - out(&local, i)));
            transition.assert_zero((AB::Expr::ONE - mark.fold.clone()) * (there - here));
        }

        // --- tying the digits to the message ---------------------------------
        if self.bind {
            let message = &pk[DIGEST..];
            let applied: AB::Expr = local[APPLIED].into();
            // Valid on a fold row, where every flag of the chain has been
            // counted. A sum of three booleans, so the digit is in range with
            // nothing further to constrain.
            let digit = AB::Expr::from_usize(STEPS) - applied.clone();
            let closing: AB::Expr = mark
                .closing
                .iter()
                .fold(AB::Expr::ZERO, |acc, m| acc + m.clone());
            // The weight a checksum digit carries: the closing slots of the
            // last elements spell the checksum in base w.
            let checksum_weight = mark.closing[SPARE_ELEMENTS..]
                .iter()
                .enumerate()
                .fold(AB::Expr::ZERO, |acc, (k, m)| {
                    acc + m.clone() * AB::Expr::from_u64(1 << (2 * k))
                });

            // A chain's flag count starts from zero.
            builder.assert_zero(mark.first_step.clone() * applied.clone());

            // The closing slots before the checksum ones carry no digit, so
            // their chains are walked their full length.
            let unused: AB::Expr = mark.closing[..SPARE_ELEMENTS]
                .iter()
                .fold(AB::Expr::ZERO, |acc, m| acc + m.clone());
            builder.assert_zero(unused * digit.clone());

            // An element's digits have to rebuild the element.
            for (e, closing_e) in mark.closing.iter().enumerate() {
                builder.assert_zero(
                    closing_e.clone() * (at(&local, BITACC, 0) - message[e].clone()),
                );
            }

            let mut t = builder.when_transition();
            let step_on = mark.step.clone();
            let fold_on = mark.fold.clone();

            // The flag count rises across a chain's step rows.
            let next_applied: AB::Expr = next[APPLIED].into();
            t.assert_zero(
                step_on.clone() * (next_applied - applied.clone() - active.clone()),
            );

            // The element accumulator takes each slot's digit at its weight,
            // and empties on the row that closes the element.
            let bitacc: AB::Expr = at(&local, BITACC, 0);
            let next_bitacc: AB::Expr = at(&next, BITACC, 0);
            t.assert_zero(
                fold_on.clone()
                    * (next_bitacc.clone()
                        - (AB::Expr::ONE - closing.clone())
                            * (bitacc.clone() + digit.clone() * mark.weight.clone())),
            );
            t.assert_zero((AB::Expr::ONE - fold_on.clone()) * (next_bitacc - bitacc));

            // The checksum the message digits imply, which is the sum of
            // `w - 1 - digit` and so the sum of the flag counts.
            let csum: AB::Expr = at(&local, CSUM, 0);
            let next_csum: AB::Expr = at(&next, CSUM, 0);
            t.assert_zero(
                fold_on.clone()
                    * (next_csum.clone()
                        - csum.clone()
                        - applied * (AB::Expr::ONE - closing.clone())),
            );
            t.assert_zero((AB::Expr::ONE - fold_on.clone()) * (next_csum - csum.clone()));

            // The checksum the checksum digits spell.
            let csdig: AB::Expr = at(&local, CSDIG, 0);
            let next_csdig: AB::Expr = at(&next, CSDIG, 0);
            t.assert_zero(
                fold_on.clone()
                    * (next_csdig.clone()
                        - csdig.clone()
                        - digit.clone() * checksum_weight.clone()),
            );
            t.assert_zero((AB::Expr::ONE - fold_on) * (next_csdig - csdig.clone()));

            let mut first = builder.when_first_row();
            first.assert_zero(at(&local, BITACC, 0));
            first.assert_zero(at(&local, CSUM, 0));
            first.assert_zero(at(&local, CSDIG, 0));

            // The last row closes the final element, so both checksums are
            // complete there and have to agree. Without this an attacker could
            // walk every digit forward and claim a message of larger digits.
            let mut last = builder.when_last_row();
            last.assert_zero(csdig + digit * checksum_weight - csum);
        }

        // --- the ends of the trace -------------------------------------------
        let mut first = builder.when_first_row();
        first.assert_zero(local[CHAIN].into());
        for i in 0..DIGEST {
            first.assert_zero(at(&local, ACC, i));
        }
        let mut last = builder.when_last_row();
        for i in 0..DIGEST {
            last.assert_zero(out(&local, i) - pk[i].clone());
        }
    }
}

/// Build a trace for one signature, and return the public key digest it
/// produces.
///
/// `signature` holds [`CHAINS`] elements and `digits` the matching digits; the
/// padding chains past [`REAL_CHAINS`] take digit zero, so they are walked
/// their full length.
///
/// # Panics
///
/// If the lengths are wrong or a digit exceeds `STEPS`.
pub fn generate_trace(
    signature: &[[F; DIGEST]],
    digits: &[u8],
) -> (p3_matrix::dense::RowMajorMatrix<F>, [F; DIGEST]) {
    generate_batch_trace(&[(signature, digits)])
}

/// Build a trace for several signatures in one proof, and return the digest
/// over all their public keys.
///
/// The chain counter restarts at each signature, so every signature's tweaks
/// are the ones the reference implementation uses.
///
/// # Panics
///
/// If the lengths are wrong, a digit exceeds [`STEPS`], or the number of
/// signatures is not a power of two.
pub fn generate_batch_trace(
    signatures: &[(&[[F; DIGEST]], &[u8])],
) -> (p3_matrix::dense::RowMajorMatrix<F>, [F; DIGEST]) {
    assert!(!signatures.is_empty(), "no signatures to prove");
    assert!(
        signatures.len().is_power_of_two(),
        "{} signatures is not a power of two",
        signatures.len()
    );
    for (signature, digits) in signatures {
        assert_eq!(signature.len(), CHAINS, "signature must hold {CHAINS} chains");
        assert_eq!(digits.len(), CHAINS, "digits must hold {CHAINS} entries");
        assert!(digits.iter().all(|&d| d as usize <= STEPS), "a digit exceeds {STEPS}");
    }

    let rows = signatures.len() * CHAINS * ROWS_PER_CHAIN;
    let mut values = vec![F::ZERO; rows * WIDTH_COLS];
    let mut acc = [F::ZERO; DIGEST];
    let mut bitacc = F::ZERO;
    let mut csum = F::ZERO;
    let mut csdig = F::ZERO;

    for (n, (signature, digits)) in signatures.iter().enumerate() {
    let base_chain = n * CHAINS;
    for chain in 0..CHAINS {
        let digit = digits[chain] as usize;
        let mut v = signature[chain];
        for step in 0..STEPS {
            let row = ((base_chain + chain) * ROWS_PER_CHAIN + step) * WIDTH_COLS;
            let cells = &mut values[row..row + WIDTH_COLS];
            cells[V..V + DIGEST].copy_from_slice(&v);
            cells[CHAIN] = F::from_usize(chain);
            cells[ACC..ACC + DIGEST].copy_from_slice(&acc);
            cells[APPLIED] = F::from_usize(step.saturating_sub(digit));
            cells[BITACC] = bitacc;
            cells[CSUM] = csum;
            cells[CSDIG] = csdig;
            // The step is applied from the digit's position onward.
            let applied = step >= digit;
            cells[ACTIVE] = if applied { F::ONE } else { F::ZERO };
            let mut state = [F::ZERO; WIDTH];
            state[..DIGEST].copy_from_slice(&v);
            state[DIGEST] = F::from_u32(tweak(chain, step));
            let stepped = perm::fill(cells, PERM, state);
            if applied {
                v = stepped;
            }
        }
        let row = ((base_chain + chain) * ROWS_PER_CHAIN + STEPS) * WIDTH_COLS;
        let cells = &mut values[row..row + WIDTH_COLS];
        cells[V..V + DIGEST].copy_from_slice(&v);
        cells[CHAIN] = F::from_usize(chain);
        cells[ACC..ACC + DIGEST].copy_from_slice(&acc);
        cells[APPLIED] = F::from_usize(STEPS - digit);
        cells[BITACC] = bitacc;
        cells[CSUM] = csum;
        cells[CSDIG] = csdig;
        let mut state = [F::ZERO; WIDTH];
        state[..DIGEST].copy_from_slice(&acc);
        state[DIGEST..].copy_from_slice(&v);
        acc = perm::fill(cells, PERM, state);

        // What the fold row hands the next chain.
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

    (p3_matrix::dense::RowMajorMatrix::new(values, WIDTH_COLS), acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_hundred_permutations_fit_in_five_hundred_and_twelve_rows() {
        assert_eq!(CHAINS * ROWS_PER_CHAIN, 512);
        assert_eq!(REAL_CHAINS * STEPS + REAL_CHAINS, 500);
        assert!((CHAINS * ROWS_PER_CHAIN).is_power_of_two());
    }

    /// The tweak has to match the reference implementation's, or a circuit
    /// proof would not correspond to any signature the signer can produce.
    #[test]
    fn the_tweak_matches_the_reference() {
        assert_eq!(tweak(0, 0), 0);
        assert_eq!(tweak(1, 2), 258);
        assert_eq!(tweak(125, 1), (125 << 8) | 1);
    }
}
