//! The exit circuit against the state implementation.

use p3_air::check_constraints;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use p3_mersenne_31::Mersenne31 as F;
use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
use qbtc_l2_merkle_air::config::{Fri, config};
use qbtc_l2_merkle_air::exit::{
    ACC, ACC_ROW, BIT, CUR, Exit, ExitAir, IDX, INPUTS, LAST_PATH_ROW, PATH_LEVELS, RECORD,
    RECORD_ROW, ROWS_PER_EXIT, WIDTH_COLS, exit_digest, generate_trace, generate_trace_with,
    output,
};
use qbtc_l2_state::hash::{Digest, Hasher};
use qbtc_l2_state::state::{Account, StateTree};

const IDS: [u32; 2] = [7, 1_000_003];

fn populated(ids: &[u32]) -> (Hasher, StateTree) {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    for (n, &id) in ids.iter().enumerate() {
        let mut account = Account::empty();
        account.balance = 100_000 + n as u64;
        account.leaf_counter = n as u32;
        account.l2_auth_root = core::array::from_fn(|i| F::from_u32((i + n) as u32 + 3));
        account.l1_owner_pkh = [(n as u8).wrapping_add(31); 32];
        tree.set(&h, id, account);
    }
    (h, tree)
}

fn exits(tree: &StateTree, ids: &[u32]) -> Vec<Exit> {
    ids.iter().map(|&id| Exit::read(tree, id)).collect()
}

fn row_digest(trace: &p3_matrix::dense::RowMajorMatrix<F>, row: usize, col: usize) -> Digest {
    let base = row * WIDTH_COLS + col;
    trace.values[base..base + 8].try_into().unwrap()
}

#[test]
fn every_path_ends_at_the_tree_root() {
    let (_, tree) = populated(&IDS);
    let (trace, _) = generate_trace(&exits(&tree, &IDS));
    assert_eq!(trace.height(), (IDS.len() * ROWS_PER_EXIT).next_power_of_two());
    for n in 0..IDS.len() {
        assert_eq!(
            row_digest(&trace, n * ROWS_PER_EXIT + LAST_PATH_ROW, output()),
            tree.root(),
            "exit {n} did not reach the root"
        );
    }
}

/// The binding L1 relies on: what the trace commits to has to be what L1 can
/// recompute from the records it was handed.
#[test]
fn the_trace_digest_is_what_l1_would_compute() {
    let (_, tree) = populated(&IDS);
    let list = exits(&tree, &IDS);
    let (_, digest) = generate_trace(&list);
    assert_eq!(digest, exit_digest(&list));
}

/// The record commits to the index, the balance, the counter and the owner,
/// and to nothing else: the auth root stays inside the circuit.
#[test]
fn the_record_commits_to_what_l1_reads() {
    let (_, tree) = populated(&IDS);
    let list = exits(&tree, &IDS);
    for exit in &list {
        let elements = exit.record_elements();
        assert_eq!(elements.len(), 13, "index, two balance limbs, counter, nine owner limbs");
        assert_eq!(elements[0], F::from_u32(exit.index));
        let leaf = exit.account.to_elements();
        assert_eq!(elements[1..3], leaf[..2], "the balance limbs");
        assert_eq!(elements[3], F::from_u32(exit.account.leaf_counter), "the counter");
        assert_eq!(elements[4..], leaf[11..], "the owner limbs");
    }
}

/// L1 cancels a stale request by the counter, so the digest has to bind it.
#[test]
fn the_digest_depends_on_the_counter() {
    let (_, tree) = populated(&IDS);
    let mut list = exits(&tree, &IDS);
    let honest = exit_digest(&list);
    list[0].account.leaf_counter += 1;
    assert_ne!(honest, exit_digest(&list));
}

/// A prover claiming an older counter than the leaf holds, with everything
/// else in the trace made consistent with that claim. Only the link between
/// the record and the leaf stands in the way.
#[test]
fn a_record_cannot_claim_a_counter_the_leaf_does_not_hold() {
    let (_, tree) = populated(&IDS);
    let list = exits(&tree, &IDS);
    let forge = |exit: &Exit| {
        let mut r = exit.record_elements();
        if exit.index == IDS[1] {
            r[3] -= F::ONE;
        }
        r
    };
    let (trace, digest) = generate_trace_with(&list, forge);
    let forged: Vec<Exit> = list
        .iter()
        .map(|e| {
            let mut a = e.account.clone();
            if e.index == IDS[1] {
                a.leaf_counter -= 1;
            }
            Exit { index: e.index, account: a, siblings: e.siblings.clone() }
        })
        .collect();
    assert_eq!(digest, exit_digest(&forged), "the forgery is the digest L1 would accept");
    let mut public = tree.root().to_vec();
    public.extend_from_slice(&digest);
    let air = ExitAir::new(list.len());
    let result = std::panic::catch_unwind(move || check_constraints(&air, &trace, &public));
    assert!(result.is_err(), "a stale counter passed");
}

/// The same forgery left honest proves, so the test above fails for the
/// counter and not for the way the trace was built.
#[test]
fn the_forging_hook_builds_honest_traces() {
    let (_, tree) = populated(&IDS);
    let list = exits(&tree, &IDS);
    let (trace, digest) = generate_trace_with(&list, Exit::record_elements);
    let mut public = tree.root().to_vec();
    public.extend_from_slice(&digest);
    check_constraints(&ExitAir::new(list.len()), &trace, &public);
}

/// Changing the claimed balance has to change the digest, or the record binds
/// nothing L1 cares about.
#[test]
fn the_digest_depends_on_the_balance() {
    let (_, tree) = populated(&IDS);
    let mut list = exits(&tree, &IDS);
    let honest = exit_digest(&list);
    list[0].account.balance += 1;
    assert_ne!(honest, exit_digest(&list));
}

#[test]
fn an_honest_batch_satisfies_every_constraint() {
    let (_, tree) = populated(&IDS);
    let list = exits(&tree, &IDS);
    let (trace, digest) = generate_trace(&list);
    let mut public = tree.root().to_vec();
    public.extend_from_slice(&digest);
    check_constraints(&ExitAir::new(list.len()), &trace, &public);
}

#[test]
fn a_proof_verifies() {
    let (_, tree) = populated(&IDS);
    let list = exits(&tree, &IDS);
    let (trace, digest) = generate_trace(&list);
    let mut public = tree.root().to_vec();
    public.extend_from_slice(&digest);

    let air = ExitAir::new(list.len());
    let cfg = config(Fri::default());
    let degree_bits = air.height().trailing_zeros() as usize;
    let (prover_data, vk) = setup_preprocessed(&cfg, &air, degree_bits)
        .expect("preprocessing failed")
        .expect("the AIR has preprocessed columns");

    let proof = prove_with_preprocessed(&cfg, &air, trace, &public, Some(&prover_data))
        .expect("proving failed");
    verify_with_preprocessed(&cfg, &air, &proof, &public, Some(&vk))
        .expect("an honest proof did not verify");
}

/// Padding rows past the last exit must not disturb the digest.
#[test]
fn a_batch_that_does_not_fill_the_trace_still_verifies() {
    let ids: Vec<u32> = (0..3).map(|i| i * 977 + 5).collect();
    let (_, tree) = populated(&ids);
    let list = exits(&tree, &ids);
    let (trace, digest) = generate_trace(&list);
    // Three exits is 102 rows, padded to 128, so 26 rows of padding.
    assert_eq!(trace.height(), 128);
    let mut public = tree.root().to_vec();
    public.extend_from_slice(&digest);
    check_constraints(&ExitAir::new(list.len()), &trace, &public);
    assert_eq!(digest, exit_digest(&list));
}

fn assert_rejected(what: &str, column: usize, row: usize) {
    let (_, tree) = populated(&IDS);
    let list = exits(&tree, &IDS);
    let (mut trace, digest) = generate_trace(&list);
    let mut public = tree.root().to_vec();
    public.extend_from_slice(&digest);
    trace.values[row * WIDTH_COLS + column] += F::ONE;
    let air = ExitAir::new(list.len());
    let result = std::panic::catch_unwind(move || check_constraints(&air, &trace, &public));
    assert!(result.is_err(), "{what}: the corrupted trace satisfied every constraint");
}

#[test]
fn a_corrupted_leaf_field_is_rejected() {
    assert_rejected("leaf field", INPUTS, 0);
}

#[test]
fn a_corrupted_record_balance_is_rejected() {
    assert_rejected("record balance", INPUTS + 1, RECORD_ROW);
}

#[test]
fn a_corrupted_record_owner_is_rejected() {
    assert_rejected("record owner", INPUTS + 4, RECORD_ROW);
}

#[test]
fn a_corrupted_record_counter_is_rejected() {
    assert_rejected("record counter", INPUTS + 3, RECORD_ROW);
}

#[test]
fn a_corrupted_sibling_is_rejected() {
    // Account 7's low bit is set, so at level 0 the sibling is on the left.
    assert_rejected("sibling", INPUTS, 3);
}

#[test]
fn a_corrupted_index_is_rejected() {
    assert_rejected("index", IDX, RECORD_ROW);
}

#[test]
fn a_corrupted_bit_is_rejected() {
    assert_rejected("side bit", BIT, 3);
}

#[test]
fn a_corrupted_record_carry_is_rejected() {
    assert_rejected("record carry", RECORD, ACC_ROW);
}

#[test]
fn a_corrupted_accumulator_is_rejected() {
    assert_rejected("accumulator", ACC, ACC_ROW);
}

#[test]
fn a_corrupted_running_digest_is_rejected() {
    assert_rejected("running digest", CUR, 4);
}

/// Accounts from two different trees must not batch together.
#[test]
fn paths_from_two_trees_cannot_be_batched() {
    let (_, tree_a) = populated(&[7u32]);
    let (_, tree_b) = populated(&[7u32, 9]);
    assert_ne!(tree_a.root(), tree_b.root());
    let mut mixed = exits(&tree_a, &[7]);
    mixed.extend(exits(&tree_b, &[9]));
    let (trace, digest) = generate_trace(&mixed);
    let mut public = tree_a.root().to_vec();
    public.extend_from_slice(&digest);
    let air = ExitAir::new(mixed.len());
    let result = std::panic::catch_unwind(move || check_constraints(&air, &trace, &public));
    assert!(result.is_err(), "a batch mixing two roots was accepted");
}
