//! The transfer circuit against the state implementation.
//!
//! The test that matters: a trace built from a real tree and a real transfer
//! has to carry the tree from the root it had before to the root it has after,
//! with neither root given to the circuit as anything but a public value it has
//! to reach on its own.

use p3_air::check_constraints;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use p3_mersenne_31::Mersenne31 as F;
use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
use qbtc_l2_merkle_air::config::{Fri, config};
use qbtc_l2_merkle_air::transfer::{
    NONCE, PATH_LEVELS, ROWS_PER_TRANSFER, SENDER_BORROW, SENDER_NEW, TOTAL, TransferAir,
    WIDTH_COLS, Witness, generate_trace, prepare,
};
use qbtc_l2_state::hash::Hasher;
use qbtc_l2_state::state::{Account, StateTree, Transfer};

const SENDER: u32 = 12_345;
const RECIPIENT: u32 = 999_001;
const AMOUNT: u64 = 7_500;
const FEE: u64 = 13;

/// A tree with a funded sender and a recipient, and the transfer applied.
///
/// The sender's balance straddles the limb boundary so the borrow is exercised
/// rather than always zero.
fn fixture() -> (Hasher, StateTree, Vec<Witness>, [F; 8], [F; 8]) {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    let mut sender = Account::empty();
    sender.balance = (1 << 30) + 1_000;
    sender.leaf_counter = 4;
    sender.l2_auth_root = core::array::from_fn(|i| F::from_u32(i as u32 + 11));
    sender.l1_owner_pkh = [7u8; 32];
    tree.set(&h, SENDER, sender);
    let mut recipient = Account::empty();
    recipient.balance = 500;
    recipient.l1_owner_pkh = [9u8; 32];
    tree.set(&h, RECIPIENT, recipient);

    let old_root = tree.root();
    let tx = Transfer {
        sender_id: SENDER,
        recipient_id: RECIPIENT,
        amount: AMOUNT,
        fee: FEE,
        nonce: 4,
    };
    let witness = prepare(&mut tree, &h, &tx);
    let new_root = tree.root();
    (h, tree, vec![witness], old_root, new_root)
}

fn public(old_root: [F; 8], new_root: [F; 8]) -> Vec<F> {
    let mut out = old_root.to_vec();
    out.extend_from_slice(&new_root);
    out
}

#[test]
fn the_transfer_moves_the_tree_from_one_root_to_the_other() {
    let (h, tree, batch, old_root, new_root) = fixture();
    assert_ne!(old_root, new_root, "the transfer has to change the root");

    // The balances the state implementation ended up with.
    assert_eq!(tree.account(SENDER).balance, (1 << 30) + 1_000 - AMOUNT - FEE);
    assert_eq!(tree.account(RECIPIENT).balance, 500 + AMOUNT);
    assert_eq!(tree.account(SENDER).leaf_counter, 5);
    let _ = h;

    let trace = generate_trace(&batch);
    assert_eq!(trace.height(), ROWS_PER_TRANSFER.next_power_of_two());
    check_constraints(&TransferAir::new(batch.len()), &trace, &public(old_root, new_root));
}

#[test]
fn a_proof_verifies() {
    let (_, _, batch, old_root, new_root) = fixture();
    let trace = generate_trace(&batch);
    let air = TransferAir::new(batch.len());
    let cfg = config(Fri::default());
    let degree_bits = air.height().trailing_zeros() as usize;
    let (prover_data, vk) = setup_preprocessed(&cfg, &air, degree_bits)
        .expect("preprocessing failed")
        .expect("the AIR has preprocessed columns");
    let pv = public(old_root, new_root);
    let proof = prove_with_preprocessed(&cfg, &air, trace, &pv, Some(&prover_data))
        .expect("proving failed");
    verify_with_preprocessed(&cfg, &air, &proof, &pv, Some(&vk))
        .expect("an honest proof did not verify");
}

/// Several transfers in a row, so the middle root and the carried fields have
/// to be let go of at each boundary.
#[test]
fn a_batch_of_four_verifies() {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    for id in 0..8u32 {
        let mut account = Account::empty();
        account.balance = 1_000_000 + id as u64 * 7;
        account.l1_owner_pkh = [id as u8; 32];
        tree.set(&h, id * 1_000 + 3, account);
    }
    let old_root = tree.root();
    let mut batch = Vec::new();
    for n in 0..4u32 {
        let tx = Transfer {
            sender_id: n * 1_000 + 3,
            recipient_id: (n + 4) * 1_000 + 3,
            amount: 100 + n as u64,
            fee: 1,
            nonce: 0,
        };
        batch.push(prepare(&mut tree, &h, &tx));
    }
    let new_root = tree.root();
    let trace = generate_trace(&batch);
    assert_eq!(trace.height(), (4 * ROWS_PER_TRANSFER).next_power_of_two());
    check_constraints(&TransferAir::new(batch.len()), &trace, &public(old_root, new_root));
}

/// Corrupt a cell and require a constraint to catch it.
fn assert_rejected(what: &str, column: usize, row: usize) {
    let (_, _, batch, old_root, new_root) = fixture();
    let mut trace = generate_trace(&batch);
    trace.values[row * WIDTH_COLS + column] += F::ONE;
    let air = TransferAir::new(batch.len());
    let pv = public(old_root, new_root);
    let result = std::panic::catch_unwind(move || check_constraints(&air, &trace, &pv));
    assert!(result.is_err(), "{what}: the corrupted trace satisfied every constraint");
}

#[test]
fn a_corrupted_nonce_is_rejected() {
    assert_rejected("nonce", NONCE, 0);
}

#[test]
fn a_corrupted_total_is_rejected() {
    assert_rejected("total", TOTAL, 0);
}

#[test]
fn a_corrupted_borrow_is_rejected() {
    assert_rejected("borrow", SENDER_BORROW, 1);
}

#[test]
fn a_corrupted_new_balance_is_rejected() {
    assert_rejected("new balance", SENDER_NEW, 0);
}

/// Paying the recipient more than the sender gave up has to fail, which is the
/// mint the balance equations exist to stop.
#[test]
fn minting_on_the_way_across_is_refused() {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    let mut sender = Account::empty();
    sender.balance = 10_000;
    tree.set(&h, SENDER, sender);
    tree.set(&h, RECIPIENT, Account::empty());
    let old_root = tree.root();

    let tx = Transfer {
        sender_id: SENDER,
        recipient_id: RECIPIENT,
        amount: 100,
        fee: 1,
        nonce: 0,
    };
    // Apply an honest transfer, then rewrite the recipient as if it had been
    // paid ten times over and rebuild the witness around that.
    let mut forged = prepare(&mut tree, &h, &tx);
    forged.recipient_after.balance = 1_000;
    tree.set(&h, RECIPIENT, forged.recipient_after);
    let new_root = tree.root();

    let batch = vec![forged];
    let trace = generate_trace(&batch);
    let air = TransferAir::new(batch.len());
    let pv = public(old_root, new_root);
    let result = std::panic::catch_unwind(move || check_constraints(&air, &trace, &pv));
    assert!(result.is_err(), "the recipient was paid more than the sender gave up");
}
