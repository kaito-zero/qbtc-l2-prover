//! The AIR against the state implementation it is supposed to agree with.
//!
//! The first test is the one that matters: a trace built from a real tree's
//! paths must end at that tree's real root. The AIR and the hasher compute the
//! same permutation in two different places, and nothing but a test like this
//! would catch them drifting apart — a mismatch would otherwise surface as a
//! proof that fails to verify against a root from production.

use p3_air::check_constraints;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_mersenne_31::Mersenne31 as F;
use p3_uni_stark::{prove, verify};
use qbtc_l2_merkle_air::columns::{BIT, CUR, DIGEST, INPUTS, WIDTH_COLS, output};
use qbtc_l2_merkle_air::config::{Fri, config};
use qbtc_l2_merkle_air::{MerklePathAir, Opening, generate_trace};
use qbtc_l2_state::hash::{Digest, Hasher};
use qbtc_l2_state::state::{Account, StateTree};

/// A tree of the given depth with a few accounts written into it.
///
/// Balances and counters differ per account so that no two leaves collide and
/// a test cannot pass by hashing the wrong one.
fn populated_tree(depth: u32, ids: &[u32]) -> (Hasher, StateTree) {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, depth);
    for (n, &id) in ids.iter().enumerate() {
        let mut account = Account::empty();
        account.balance = 1_000 + n as u64;
        account.leaf_counter = n as u32;
        tree.set(&h, id, account);
    }
    (h, tree)
}

fn openings(tree: &StateTree, h: &Hasher, ids: &[u32]) -> Vec<Opening> {
    ids.iter().map(|&id| Opening::from_tree(tree, h, id)).collect()
}

/// The digest a row's permutation produced.
fn row_output(trace: &RowMajorMatrix<F>, row: usize) -> Digest {
    let base = row * WIDTH_COLS + output();
    trace.values[base..base + DIGEST].try_into().unwrap()
}

#[test]
fn the_trace_ends_at_the_tree_root() {
    let depth = 8;
    let ids = [0u32, 1, 5, 200];
    let (h, tree) = populated_tree(depth, &ids);
    let trace = generate_trace(&openings(&tree, &h, &ids));

    assert_eq!(trace.height(), ids.len() * depth as usize);
    for path in 0..ids.len() {
        let last = (path + 1) * depth as usize - 1;
        assert_eq!(
            row_output(&trace, last),
            tree.root(),
            "path {path} did not reach the tree's root"
        );
    }
}

/// Depth 32, the proposal on the table, for one path.
#[test]
fn a_depth_thirty_two_path_reaches_the_root() {
    let ids = [12_345u32];
    let (h, tree) = populated_tree(32, &ids);
    let trace = generate_trace(&openings(&tree, &h, &ids));
    assert_eq!(trace.height(), 32);
    assert_eq!(row_output(&trace, 31), tree.root());
}

/// Each level's output must be the next level's input, within a path.
#[test]
fn the_running_digest_chains_level_to_level() {
    let depth = 8usize;
    let ids = [3u32, 9];
    let (h, tree) = populated_tree(depth as u32, &ids);
    let trace = generate_trace(&openings(&tree, &h, &ids));

    for path in 0..ids.len() {
        for level in 0..depth - 1 {
            let row = path * depth + level;
            let next = row + 1;
            let cur: Digest = trace.values[next * WIDTH_COLS + CUR..next * WIDTH_COLS + CUR + DIGEST]
                .try_into()
                .unwrap();
            assert_eq!(row_output(&trace, row), cur, "row {row} does not feed row {next}");
        }
    }
}

#[test]
fn an_honest_trace_satisfies_every_constraint() {
    let ids = [0u32, 1, 5, 200];
    let (h, tree) = populated_tree(8, &ids);
    let air = MerklePathAir::new(8);
    let trace = generate_trace(&openings(&tree, &h, &ids));
    check_constraints(&air, &trace, &tree.root());
}

#[test]
fn a_proof_verifies_against_the_real_root() {
    let ids = [7u32, 11];
    let (h, tree) = populated_tree(8, &ids);
    let air = MerklePathAir::new(8);
    let trace = generate_trace(&openings(&tree, &h, &ids));
    let cfg = config(Fri::default());
    let root = tree.root();
    let proof = prove(&cfg, &air, trace, &root).expect("proving failed");
    verify(&cfg, &air, &proof, &root).expect("an honest proof did not verify");
}

/// The root is what the proof is about. A proof of these paths must not verify
/// against any other root, or the public value is not binding anything.
#[test]
fn a_proof_does_not_verify_against_another_root() {
    let ids = [7u32, 11];
    let (h, tree) = populated_tree(8, &ids);
    let air = MerklePathAir::new(8);
    let trace = generate_trace(&openings(&tree, &h, &ids));
    let cfg = config(Fri::default());
    let honest = tree.root();
    let proof = prove(&cfg, &air, trace, &honest).expect("proving failed");

    let mut forged = honest;
    forged[0] += F::ONE;
    assert!(
        verify(&cfg, &air, &proof, &forged).is_err(),
        "a proof verified against a root it was not made for"
    );
}

/// Corrupt one cell of an honest trace and require a constraint to catch it.
fn assert_rejected(what: &str, column: usize, row: usize) {
    let ids = [0u32, 1, 5, 200];
    let (h, tree) = populated_tree(8, &ids);
    let air = MerklePathAir::new(8);
    let mut trace = generate_trace(&openings(&tree, &h, &ids));
    trace.values[row * WIDTH_COLS + column] += F::ONE;
    let root = tree.root();
    let result = std::panic::catch_unwind(move || check_constraints(&air, &trace, &root));
    assert!(result.is_err(), "{what}: the corrupted trace satisfied every constraint");
}

#[test]
fn a_corrupted_sibling_is_rejected() {
    // Row 0's bit is 0, so the sibling sits in the right half of the inputs.
    assert_rejected("sibling", INPUTS + DIGEST, 0);
}

#[test]
fn a_corrupted_leaf_is_rejected() {
    assert_rejected("leaf", CUR, 0);
}

#[test]
fn a_corrupted_side_bit_is_rejected() {
    assert_rejected("side bit", BIT, 0);
}

#[test]
fn a_corrupted_permutation_output_is_rejected() {
    assert_rejected("permutation output", output(), 2);
}

/// A tree hashed under one set of round constants and an AIR constrained under
/// another would each be self-consistent. Pin the constants by checking the
/// AIR's own trace generation against the hasher's compression.
#[test]
fn the_air_and_the_hasher_compress_alike() {
    let h = Hasher::new();
    let left: Digest = core::array::from_fn(|i| F::from_u32(i as u32 + 1));
    let right: Digest = core::array::from_fn(|i| F::from_u32(i as u32 + 100));

    // A one-level tree is a single compression, which the trace must reproduce.
    let opening = Opening {
        index: 0,
        leaf: left,
        siblings: vec![right],
    };
    let mut openings = Vec::new();
    for _ in 0..2 {
        openings.push(Opening {
            index: opening.index,
            leaf: opening.leaf,
            siblings: opening.siblings.clone(),
        });
    }
    let trace = generate_trace(&openings);
    assert_eq!(row_output(&trace, 0), h.compress(left, right));
}

/// Proving honest paths under the wrong public root must not yield anything a
/// verifier accepts. This is the binding property the root constraint exists
/// for, and it is stronger than the transcript test above: there the proof was
/// made honestly and then checked against another root, which Fiat-Shamir alone
/// would reject. Here the prover knows the root it is aiming at from the start.
#[test]
fn proving_under_the_wrong_root_yields_nothing_that_verifies() {
    let ids = [7u32, 11];
    let (h, tree) = populated_tree(8, &ids);
    let air = MerklePathAir::new(8);
    let trace = generate_trace(&openings(&tree, &h, &ids));
    let cfg = config(Fri::default());

    let mut forged = tree.root();
    forged[0] += F::ONE;

    // In release the prover does not check constraints, so it returns a proof;
    // in debug it panics on the violated constraint. Either way nothing
    // verifies.
    let verified = std::panic::catch_unwind(|| {
        prove(&cfg, &air, trace, &forged)
            .ok()
            .is_some_and(|proof| verify(&cfg, &air, &proof, &forged).is_ok())
    })
    .unwrap_or(false);
    assert!(!verified, "a proof under a forged root verified");
}

/// Every path in a batch has to reach the same root. A prover holding accounts
/// in two different trees must not be able to prove them together, or a batch
/// could mix a real state root with a fabricated one.
#[test]
fn paths_from_two_different_trees_cannot_be_batched() {
    let (h_a, tree_a) = populated_tree(8, &[7u32]);
    let (h_b, tree_b) = populated_tree(8, &[7u32, 9]);
    assert_ne!(tree_a.root(), tree_b.root(), "the two trees must differ");

    let mut mixed = openings(&tree_a, &h_a, &[7]);
    mixed.extend(openings(&tree_b, &h_b, &[9]));
    let trace = generate_trace(&mixed);
    let air = MerklePathAir::new(8);
    let root = tree_a.root();

    let result = std::panic::catch_unwind(move || check_constraints(&air, &trace, &root));
    assert!(
        result.is_err(),
        "a batch mixing two trees' roots satisfied every constraint"
    );
}
