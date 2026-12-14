//! Witness generation: real Merkle paths from a real state tree into trace rows.
//!
//! The permutation's intermediate values are recomputed here the way the
//! constraints read them. Nothing is copied out of the hasher, so if the AIR
//! and the hasher ever disagree the tests catch it rather than a verifier.

use qbtc_l2_state::hash::{DIGEST_ELEMS, Digest, Hasher};
use qbtc_l2_state::state::StateTree;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_mersenne_31::{
    GenericPoseidon2LinearLayersMersenne31 as LinearLayers,
    MERSENNE31_POSEIDON2_RC_16_EXTERNAL_FINAL, MERSENNE31_POSEIDON2_RC_16_EXTERNAL_INITIAL,
    MERSENNE31_POSEIDON2_RC_16_INTERNAL, Mersenne31 as F,
};
use p3_poseidon2::GenericPoseidon2LinearLayers;

use crate::columns::*;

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

/// Build a trace for `openings`, each of which must have the same depth.
///
/// # Panics
///
/// If the openings disagree on depth, or if the row count is not a power of
/// two. The latter is the caller's job: pad with repeats of an opening, which
/// costs rows but no soundness, since every path is checked against the same
/// root independently.
pub fn generate_trace(openings: &[Opening]) -> RowMajorMatrix<F> {
    assert!(!openings.is_empty(), "no openings to prove");
    let depth = openings[0].siblings.len();
    assert!(
        openings.iter().all(|o| o.siblings.len() == depth),
        "openings disagree on depth"
    );
    let rows = openings.len() * depth;
    assert!(
        rows.is_power_of_two(),
        "{} openings of depth {depth} is {rows} rows, not a power of two",
        openings.len()
    );

    let mut values = vec![F::ZERO; rows * WIDTH_COLS];
    let mut row = 0;
    for opening in openings {
        let mut digest = opening.leaf;
        let mut index = opening.index;
        for sibling in &opening.siblings {
            let cells = &mut values[row * WIDTH_COLS..(row + 1) * WIDTH_COLS];
            let bit = index & 1;
            cells[CUR..CUR + DIGEST].copy_from_slice(&digest);
            cells[BIT] = F::from_u64(bit);
            let (left, right) = if bit == 0 {
                (digest, *sibling)
            } else {
                (*sibling, digest)
            };
            let mut state = [F::ZERO; WIDTH];
            state[..DIGEST_ELEMS].copy_from_slice(&left);
            state[DIGEST_ELEMS..].copy_from_slice(&right);
            cells[INPUTS..INPUTS + WIDTH].copy_from_slice(&state);

            digest = fill_permutation(cells, state);
            index >>= 1;
            row += 1;
        }
    }
    RowMajorMatrix::new(values, WIDTH_COLS)
}

/// Run the permutation over `state`, writing every committed intermediate into
/// `cells`, and return the digest the Merkle node keeps.
fn fill_permutation(cells: &mut [F], mut state: [F; WIDTH]) -> Digest {
    LinearLayers::external_linear_layer(&mut state);
    for round in 0..HALF_FULL_ROUNDS {
        fill_full_round(
            cells,
            &mut state,
            beginning_full_round(round),
            &MERSENNE31_POSEIDON2_RC_16_EXTERNAL_INITIAL[round],
        );
    }
    for round in 0..PARTIAL_ROUNDS {
        fill_partial_round(
            cells,
            &mut state,
            partial_round(round),
            MERSENNE31_POSEIDON2_RC_16_INTERNAL[round],
        );
    }
    for round in 0..HALF_FULL_ROUNDS {
        fill_full_round(
            cells,
            &mut state,
            ending_full_round(round),
            &MERSENNE31_POSEIDON2_RC_16_EXTERNAL_FINAL[round],
        );
    }
    state[..DIGEST_ELEMS].try_into().expect("digest fits")
}

fn fill_full_round(cells: &mut [F], state: &mut [F; WIDTH], base: usize, constants: &[F; WIDTH]) {
    for (i, s) in state.iter_mut().enumerate() {
        *s += constants[i];
        // The register holds x^3; the constraint finishes the fifth power as
        // x^3 * x^2.
        cells[full_round_sbox(base, i)] = s.cube();
        *s = s.exp_const_u64::<SBOX_DEGREE>();
    }
    LinearLayers::external_linear_layer(state);
    cells[full_round_post(base)..full_round_post(base) + WIDTH].copy_from_slice(state);
}

fn fill_partial_round(cells: &mut [F], state: &mut [F; WIDTH], base: usize, constant: F) {
    state[0] += constant;
    cells[partial_round_sbox(base)] = state[0].cube();
    state[0] = state[0].exp_const_u64::<SBOX_DEGREE>();
    cells[partial_round_post_sbox(base)] = state[0];
    LinearLayers::internal_linear_layer(state);
}
