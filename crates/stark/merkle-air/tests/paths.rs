//! The AIR against the state implementation it is supposed to agree with.
//!
//! The tests that matter are the ones comparing two implementations rather than
//! one against itself: a trace built from a real tree's paths must end at that
//! tree's real root, and the digest the trace produces over the exit list must
//! equal the one L1 would compute from the published records. The AIR and the
//! hasher compute the same permutation in two different places, and nothing
//! else would catch them drifting apart — a mismatch would otherwise surface as
//! a proof that fails against a root from production.

use p3_air::check_constraints;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_mersenne_31::Mersenne31 as F;
use p3_uni_stark::{prove, verify};
use qbtc_l2_merkle_air::columns::{
    ACC, ACC_ROW, BIT, CUR, DIGEST, IDX, INPUTS, PATH_LEVELS, RECORD, RECORD_ROW, ROOT_ROW,
    ROWS_PER_EXIT, WIDTH_COLS, output,
};
use qbtc_l2_merkle_air::config::{Fri, config};
use qbtc_l2_merkle_air::{MerklePathAir, Opening, exit_digest, generate_trace};
use qbtc_l2_state::hash::{Digest, Hasher};
use qbtc_l2_state::state::{Account, StateTree};

/// A tree at the depth the AIR proves, with the given accounts written in.
///
/// Balances and counters differ per account so that no two leaves collide and
/// a test cannot pass by hashing the wrong one.
fn populated_tree(ids: &[u32]) -> (Hasher, StateTree) {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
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

fn row_group(trace: &RowMajorMatrix<F>, row: usize, col: usize) -> Digest {
    let base = row * WIDTH_COLS + col;
    trace.values[base..base + DIGEST].try_into().unwrap()
}

/// Two exits, which is the smallest batch that exercises the accumulator
/// chaining from one exit to the next.
const IDS: [u32; 2] = [7, 1_000_003];

#[test]
fn every_path_ends_at_the_tree_root() {
    let (h, tree) = populated_tree(&IDS);
    let (trace, _) = generate_trace(&openings(&tree, &h, &IDS));

    assert_eq!(trace.height(), IDS.len() * ROWS_PER_EXIT);
    for exit in 0..IDS.len() {
        assert_eq!(
            row_output(&trace, exit * ROWS_PER_EXIT + ROOT_ROW),
            tree.root(),
            "exit {exit} did not reach the tree's root"
        );
    }
}

/// The binding the whole exit circuit exists for: what the trace commits to has
/// to be what L1 can recompute from the records it was handed.
#[test]
fn the_trace_digest_is_what_l1_would_compute() {
    let (h, tree) = populated_tree(&IDS);
    let openings = openings(&tree, &h, &IDS);
    let records: Vec<(u64, Digest)> = openings.iter().map(|o| (o.index, o.leaf)).collect();
    let (_, digest) = generate_trace(&openings);
    assert_eq!(digest, exit_digest(&records));
}

/// Changing which account is claimed has to change the digest, or the record
/// does not bind the index at all.
#[test]
fn the_digest_depends_on_the_index() {
    let (h, tree) = populated_tree(&IDS);
    let openings = openings(&tree, &h, &IDS);
    let records: Vec<(u64, Digest)> = openings.iter().map(|o| (o.index, o.leaf)).collect();
    let mut relabelled = records.clone();
    relabelled[0].0 += 1;
    assert_ne!(exit_digest(&records), exit_digest(&relabelled));
}

/// And so does the order, since the accumulator is a chain rather than a set.
#[test]
fn the_digest_depends_on_the_order() {
    let (h, tree) = populated_tree(&IDS);
    let openings = openings(&tree, &h, &IDS);
    let records: Vec<(u64, Digest)> = openings.iter().map(|o| (o.index, o.leaf)).collect();
    let reversed: Vec<_> = records.iter().rev().copied().collect();
    assert_ne!(exit_digest(&records), exit_digest(&reversed));
}

#[test]
fn the_record_row_sees_the_leaf_the_path_starts_from() {
    let (h, tree) = populated_tree(&IDS);
    let openings = openings(&tree, &h, &IDS);
    let (trace, _) = generate_trace(&openings);
    for (exit, opening) in openings.iter().enumerate() {
        let base = exit * ROWS_PER_EXIT;
        assert_eq!(
            row_group(&trace, base + RECORD_ROW, INPUTS + DIGEST),
            opening.leaf
        );
        assert_eq!(row_group(&trace, base + RECORD_ROW + 1, CUR), opening.leaf);
    }
}

/// The accumulator stands still inside an exit and advances across exits.
#[test]
fn the_accumulator_advances_once_per_exit() {
    let (h, tree) = populated_tree(&IDS);
    let (trace, digest) = generate_trace(&openings(&tree, &h, &IDS));

    assert_eq!(row_group(&trace, 0, ACC), [F::ZERO; DIGEST]);
    for exit in 0..IDS.len() {
        let base = exit * ROWS_PER_EXIT;
        let entering = row_group(&trace, base, ACC);
        for n in 0..ROWS_PER_EXIT {
            assert_eq!(row_group(&trace, base + n, ACC), entering, "acc moved mid-exit");
        }
    }
    let last = IDS.len() * ROWS_PER_EXIT - 1;
    assert_eq!(row_output(&trace, last), digest, "the last row is not the digest");
}

/// Every bit of the index has to be consumed by the path.
#[test]
fn the_index_is_fully_decomposed() {
    let (h, tree) = populated_tree(&IDS);
    let (trace, _) = generate_trace(&openings(&tree, &h, &IDS));
    for (exit, &id) in IDS.iter().enumerate() {
        let base = exit * ROWS_PER_EXIT;
        assert_eq!(trace.values[(base + RECORD_ROW) * WIDTH_COLS + IDX], F::from_u32(id));
        assert_eq!(
            trace.values[(base + ACC_ROW) * WIDTH_COLS + IDX],
            F::ZERO,
            "the index still has a remainder after the path"
        );
    }
}

#[test]
fn an_honest_trace_satisfies_every_constraint() {
    let (h, tree) = populated_tree(&IDS);
    let air = MerklePathAir::new();
    let (trace, digest) = generate_trace(&openings(&tree, &h, &IDS));
    let mut public = tree.root().to_vec();
    public.extend_from_slice(&digest);
    check_constraints(&air, &trace, &public);
}

#[test]
fn a_proof_verifies_against_the_real_root_and_digest() {
    let (h, tree) = populated_tree(&IDS);
    let air = MerklePathAir::new();
    let (trace, digest) = generate_trace(&openings(&tree, &h, &IDS));
    let mut public = tree.root().to_vec();
    public.extend_from_slice(&digest);
    let cfg = config(Fri::default());
    let proof = prove(&cfg, &air, trace, &public).expect("proving failed");
    verify(&cfg, &air, &proof, &public).expect("an honest proof did not verify");
}

/// A batch of eight, to check nothing in the chaining depends on there being
/// exactly two exits.
#[test]
fn a_batch_of_eight_verifies() {
    let ids: Vec<u32> = (0..8).map(|i| i * 137 + 11).collect();
    let (h, tree) = populated_tree(&ids);
    let air = MerklePathAir::new();
    let (trace, digest) = generate_trace(&openings(&tree, &h, &ids));
    let mut public = tree.root().to_vec();
    public.extend_from_slice(&digest);
    let cfg = config(Fri::default());
    let proof = prove(&cfg, &air, trace, &public).expect("proving failed");
    verify(&cfg, &air, &proof, &public).expect("an honest batch did not verify");
}

/// Proving honest paths under a public value the trace does not produce must
/// not yield anything a verifier accepts.
fn assert_forged_public_fails(what: &str, corrupt: impl Fn(&mut Vec<F>)) {
    let (h, tree) = populated_tree(&IDS);
    let air = MerklePathAir::new();
    let (trace, digest) = generate_trace(&openings(&tree, &h, &IDS));
    let mut public = tree.root().to_vec();
    public.extend_from_slice(&digest);
    corrupt(&mut public);
    let cfg = config(Fri::default());

    let verified = std::panic::catch_unwind(|| {
        prove(&cfg, &air, trace, &public)
            .ok()
            .is_some_and(|proof| verify(&cfg, &air, &proof, &public).is_ok())
    })
    .unwrap_or(false);
    assert!(!verified, "{what}: a proof under a forged public value verified");
}

#[test]
fn proving_under_the_wrong_root_yields_nothing_that_verifies() {
    assert_forged_public_fails("root", |p| p[0] += F::ONE);
}

#[test]
fn proving_under_the_wrong_exit_digest_yields_nothing_that_verifies() {
    assert_forged_public_fails("exit digest", |p| p[DIGEST] += F::ONE);
}

/// Corrupt one cell of an honest trace and require a constraint to catch it.
fn assert_rejected(what: &str, column: usize, row: usize) {
    let (h, tree) = populated_tree(&IDS);
    let air = MerklePathAir::new();
    let (mut trace, digest) = generate_trace(&openings(&tree, &h, &IDS));
    let mut public = tree.root().to_vec();
    public.extend_from_slice(&digest);
    trace.values[row * WIDTH_COLS + column] += F::ONE;
    let result = std::panic::catch_unwind(move || check_constraints(&air, &trace, &public));
    assert!(result.is_err(), "{what}: the corrupted trace satisfied every constraint");
}

#[test]
fn a_corrupted_sibling_is_rejected() {
    // Account 7's low bit is 1, so at level 0 the sibling sits on the left.
    assert_rejected("sibling", INPUTS, RECORD_ROW + 1);
}

#[test]
fn a_corrupted_leaf_is_rejected() {
    assert_rejected("leaf", CUR, RECORD_ROW + 1);
}

#[test]
fn a_corrupted_side_bit_is_rejected() {
    assert_rejected("side bit", BIT, RECORD_ROW + 1);
}

#[test]
fn a_corrupted_permutation_output_is_rejected() {
    assert_rejected("permutation output", output(), RECORD_ROW + 3);
}

#[test]
fn a_corrupted_index_is_rejected() {
    assert_rejected("index", IDX, RECORD_ROW);
}

#[test]
fn a_corrupted_record_is_rejected() {
    assert_rejected("record", RECORD, ACC_ROW);
}

#[test]
fn a_corrupted_accumulator_is_rejected() {
    assert_rejected("accumulator", ACC, ACC_ROW);
}

/// Every path in a batch has to reach the same root. A prover holding accounts
/// in two different trees must not be able to prove them together, or a batch
/// could mix a real state root with a fabricated one.
#[test]
fn paths_from_two_different_trees_cannot_be_batched() {
    let (h_a, tree_a) = populated_tree(&[7u32]);
    let (h_b, tree_b) = populated_tree(&[7u32, 9]);
    assert_ne!(tree_a.root(), tree_b.root(), "the two trees must differ");

    let mut mixed = openings(&tree_a, &h_a, &[7]);
    mixed.extend(openings(&tree_b, &h_b, &[9]));
    let (trace, digest) = generate_trace(&mixed);
    let air = MerklePathAir::new();
    let mut public = tree_a.root().to_vec();
    public.extend_from_slice(&digest);

    let result = std::panic::catch_unwind(move || check_constraints(&air, &trace, &public));
    assert!(
        result.is_err(),
        "a batch mixing two trees' roots satisfied every constraint"
    );
}

/// A tree hashed under one set of round constants and an AIR constrained under
/// another would each be self-consistent. Pin the constants by checking the
/// AIR's own trace generation against the hasher's compression.
#[test]
fn the_air_and_the_hasher_compress_alike() {
    let h = Hasher::new();
    let (_, tree) = populated_tree(&IDS);
    let openings = openings(&tree, &h, &IDS);
    let (trace, _) = generate_trace(&openings);

    // The record row is one compression with inputs the test can state itself.
    let mut index_block = [F::ZERO; DIGEST];
    index_block[0] = F::from_u32(IDS[0]);
    assert_eq!(
        row_output(&trace, RECORD_ROW),
        h.compress(index_block, openings[0].leaf)
    );
}
