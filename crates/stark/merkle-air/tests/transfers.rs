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
    ACTIVE, AUTH_ROOT, DIGITS_PER_ELEMENT, NONCE, PATH_LEVELS, ROWS_PER_TRANSFER,
    ROWS_PER_CHAIN, SENDER_BORROW, SENDER_NEW, SIGNATURE_BASE, SIGNATURE_ROWS,
    SLOTS_PER_ELEMENT, SPARE_ELEMENTS, STEPS, TOTAL, TransferAir, WIDTH_COLS, Witness,
    MAX_MONEY, RANGE_BITS, generate_trace, prepare, tweak,
};
use qbtc_l2_state::hash::Hasher;
use qbtc_l2_state::keytree::Signer;
use qbtc_l2_state::state::{Account, StateTree, Transfer};
use qbtc_l2_state::wots::Wots;

const SENDER: u32 = 12_345;
const RECIPIENT: u32 = 999_001;
const AMOUNT: u64 = 7_500;
const FEE: u64 = 13;

/// A tree with a funded sender and a recipient, and the transfer applied.
///
/// The sender's balance straddles the limb boundary so the borrow is exercised
/// rather than always zero.
fn signer(seed: u32, keys: u32) -> Signer {
    let seed = core::array::from_fn(|i| F::from_u32(i as u32 + seed + 1));
    Signer::new(&Hasher::new(), Wots::W4, seed, keys)
}

fn fixture() -> (Hasher, StateTree, Vec<Witness>, [F; 8], [F; 8]) {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    // The sender has spent four one-time keys, so the fifth signs this
    // transfer and the nonce has to be four.
    let sk = signer(0, 5);
    let mut sender = Account::empty();
    sender.balance = (1 << 30) + 1_000;
    sender.leaf_counter = 4;
    sender.l2_auth_root = sk.root();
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
    let witness = prepare(&mut tree, &h, &sk, &tx);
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
    let signers: Vec<Signer> = (0..4u32).map(|n| signer(n, 1)).collect();
    for id in 0..8u32 {
        let mut account = Account::empty();
        account.balance = 1_000_000 + id as u64 * 7;
        account.l1_owner_pkh = [id as u8; 32];
        if (id as usize) < signers.len() {
            account.l2_auth_root = signers[id as usize].root();
        }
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
        batch.push(prepare(&mut tree, &h, &signers[n as usize], &tx));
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
    let sk = signer(0, 1);
    let mut sender = Account::empty();
    sender.balance = 10_000;
    sender.l2_auth_root = sk.root();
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
    let mut forged = prepare(&mut tree, &h, &sk, &tx);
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

// --- the authorisation ------------------------------------------------------
//
// The tests above all build honest traces, which says nothing about whether a
// forged one is caught. These are the ones that matter: each builds a trace a
// forger would want and requires a constraint to refuse it. Every one of them
// passed before the signature was constrained.

/// Build the fixture's trace with the witness altered, and require rejection.
///
/// The trace is built outside the catch, so a test that passes here passes
/// because a constraint refused the trace and not because generating it
/// panicked. Returns what the failure said, so a test can check *which* row
/// caught the forgery rather than only that something did.
fn forgery_refused(what: &str, alter: impl FnOnce(&mut Witness)) -> String {
    let (_, _, mut batch, old_root, new_root) = fixture();
    alter(&mut batch[0]);
    let trace = generate_trace(&batch);
    let air = TransferAir::new(batch.len());
    let pv = public(old_root, new_root);
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::panic::catch_unwind(move || check_constraints(&air, &trace, &pv));
    std::panic::set_hook(hook);
    let payload = result.expect_err(&format!(
        "{what}: the forged trace satisfied every constraint"
    ));
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
        .unwrap_or_default()
}

fn assert_forgery_refused(what: &str, alter: impl FnOnce(&mut Witness)) {
    let _ = forgery_refused(what, alter);
}

/// A signature over a different transfer, carried across to this one.
///
/// The state transition is untouched and honest; only the authorisation is
/// another transaction's. This is the attack the region exists to stop.
#[test]
fn a_signature_over_another_transfer_is_refused() {
    let h = Hasher::new();
    let sk = signer(0, 5);
    let other = Transfer {
        sender_id: SENDER,
        recipient_id: RECIPIENT,
        amount: AMOUNT + 1,
        fee: FEE,
        nonce: 4,
    };
    let signed = sk.sign(&h, &other.digest(&h), 4);
    assert_forgery_refused("another transfer's signature", |w| {
        w.signature = signed.signature;
        w.digits = signed.digits;
        w.signature_public_key = signed.public_key;
    });
}

/// A signature from an account that is not the sender.
///
/// The forger holds a key tree of their own and a valid signature under it,
/// but not the one the sender's leaf names.
#[test]
fn a_signature_from_another_account_is_refused() {
    let h = Hasher::new();
    let theirs = signer(77, 5);
    assert_forgery_refused("another account's key", |w| {
        let signed = theirs.sign(&h, &w.tx.digest(&h), 4);
        w.signature = signed.signature;
        w.digits = signed.digits;
        w.key_siblings = signed.key_siblings;
        w.signature_public_key = signed.public_key;
    });
}

/// A one-time key used a second time.
///
/// The nonce names the leaf, so signing with any other leaf is a mismatch the
/// key path catches. Together with the counter stepping, this is what stops a
/// key from signing twice.
#[test]
fn a_key_other_than_the_nonce_is_refused() {
    let h = Hasher::new();
    let sk = signer(0, 5);
    assert_forgery_refused("the wrong leaf of the right tree", |w| {
        let signed = sk.sign(&h, &w.tx.digest(&h), 3);
        w.signature = signed.signature;
        w.digits = signed.digits;
        w.key_siblings = signed.key_siblings;
        w.signature_public_key = signed.public_key;
    });
}

/// Raising one message digit, with the chain walked forward so the public key
/// does not move.
///
/// The attacker can walk a chain forward, which is what makes this the
/// interesting direction: the chain still ends where it did, the folded public
/// key is unchanged, and the key path still reaches the account's root. What
/// catches it is the element binding, one row earlier than the checksum: the
/// fifteen digits of an element have to add back up to that element of the
/// transaction digest, and a raised digit does not.
#[test]
fn raising_a_message_digit_is_refused() {
    let h = Hasher::new();
    let reason = forgery_refused("a raised message digit", |w| {
        let chain = (0..DIGITS_PER_ELEMENT)
            .find(|&c| (w.digits[c] as usize) < STEPS)
            .expect("no message chain left to raise");
        let digit = w.digits[chain];
        // Exactly what an honest signer would have produced for the higher
        // digit, so the chain's end and the public key do not move.
        w.signature[chain] = h.chain_step(w.signature[chain], tweak(chain, digit as usize));
        w.digits[chain] = digit + 1;
    });
    // The row that closes the element whose digit moved: chain fifteen's fold.
    let closing = SIGNATURE_BASE + (DIGITS_PER_ELEMENT * ROWS_PER_CHAIN) + STEPS;
    assert!(
        reason.contains(&format!("row {closing}")),
        "expected the element binding at row {closing} to catch it, got: {reason}"
    );
}

/// Raising a checksum digit, again with the chain walked forward so the public
/// key does not move.
///
/// A checksum digit sits in a closing slot and carries no weight in any
/// element, so the binding above has nothing to say about it. This is the one
/// the checksum comparison itself has to catch, on the last row of the region
/// where the sum the message implies and the sum the checksum digits spell are
/// both complete.
///
/// The forgery that matters runs the other way: a different message whose
/// digits all dominate this one's needs a *smaller* checksum, which means
/// walking a checksum chain backwards. That is the direction the scheme makes
/// hard, and this test exercises the constraint that would notice it.
#[test]
fn tampering_with_a_checksum_digit_is_refused() {
    let h = Hasher::new();
    let reason = forgery_refused("a tampered checksum digit", |w| {
        // The closing slot of the first element that carries a checksum digit.
        let chain = SPARE_ELEMENTS * SLOTS_PER_ELEMENT + DIGITS_PER_ELEMENT;
        let digit = w.digits[chain];
        assert!((digit as usize) < STEPS, "the checksum digit is already at the end");
        w.signature[chain] = h.chain_step(w.signature[chain], tweak(chain, digit as usize));
        w.digits[chain] = digit + 1;
    });
    let last = SIGNATURE_BASE + SIGNATURE_ROWS - 1;
    assert!(
        reason.contains(&format!("row {last}")),
        "expected the checksum row {last} to catch it, got: {reason}"
    );
}

/// The same forgery in the other direction: a digit claimed lower than the
/// message says, with the chain walked back from a value the forger holds.
///
/// He cannot walk the chain backwards, so he has to leave the element where it
/// is, which moves the chain's end and so the public key. Caught twice over,
/// but the checksum catches it even where the key is not checked.
#[test]
fn lowering_a_message_digit_is_refused() {
    assert_forgery_refused("a lowered message digit", |w| {
        let chain = (0..DIGITS_PER_ELEMENT)
            .find(|&c| w.digits[c] > 0)
            .expect("no message chain left to lower");
        w.digits[chain] -= 1;
    });
}

/// A signature element replaced with something the signer never produced.
#[test]
fn a_tampered_signature_element_is_refused() {
    assert_forgery_refused("a tampered chain", |w| {
        w.signature[0][0] += F::ONE;
    });
}

/// A key path sibling replaced, which is the forger claiming their key sits
/// somewhere it does not.
#[test]
fn a_tampered_key_path_is_refused() {
    assert_forgery_refused("a tampered key path", |w| {
        w.key_siblings[7][0] += F::ONE;
    });
}

/// The public key the chains fold up to, claimed as something else so the key
/// path reaches the account's root from a key the signature never produced.
#[test]
fn a_substituted_public_key_is_refused() {
    assert_forgery_refused("a substituted public key", |w| {
        w.signature_public_key[0] += F::ONE;
    });
}

/// Flipping an applied flag directly in the trace, which is the forger
/// skipping a step in the middle of a chain rather than at its end.
#[test]
fn a_gap_in_a_chain_is_refused() {
    assert_rejected("a gap in a chain", ACTIVE, SIGNATURE_BASE);
}

/// The one-time key is the leaf the nonce names, so the key tree root in the
/// sender's leaf is what the whole authorisation hangs from.
#[test]
fn a_corrupted_key_tree_root_is_refused() {
    assert_rejected("the key tree root", AUTH_ROOT, 1);
}

// --- the supply -------------------------------------------------------------

/// A state whose recipient sits one hundred short of the whole supply, so a
/// payment of exactly a hundred reaches it and anything more passes it.
fn at_the_supply() -> (Hasher, Signer, StateTree, [F; 8]) {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    let sk = signer(0, 1);
    let mut sender = Account::empty();
    sender.balance = 1_000_000;
    sender.l2_auth_root = sk.root();
    tree.set(&h, SENDER, sender);
    let mut recipient = Account::empty();
    recipient.balance = MAX_MONEY - 100;
    tree.set(&h, RECIPIENT, recipient);
    let old_root = tree.root();
    (h, sk, tree, old_root)
}

/// Paid to exactly MAX_MONEY, which has to be allowed, or the bound would be
/// off by one and would reject honest transfers.
#[test]
fn paying_a_recipient_to_exactly_the_supply_is_allowed() {
    let (h, sk, mut tree, old_root) = at_the_supply();
    let tx = Transfer {
        sender_id: SENDER,
        recipient_id: RECIPIENT,
        amount: 100,
        fee: FEE,
        nonce: 0,
    };
    let witness = prepare(&mut tree, &h, &sk, &tx);
    assert_eq!(witness.recipient_after.balance, MAX_MONEY);
    let new_root = tree.root();
    let trace = generate_trace(&[witness]);
    check_constraints(&TransferAir::new(1), &trace, &public(old_root, new_root));
}

/// One unit past it, and the circuit has to refuse.
///
/// Nothing else about the transfer is wrong: the sender covers it, the
/// arithmetic balances, the roots follow from the leaves, and the signature is
/// the sender's. The state implementation refuses this at `StateTree::set`,
/// which is why the test climbs the paths itself rather than ask the tree to
/// hold a balance it will not hold. Until the supply bound was in the circuit,
/// a batch could prove a transition the state would then refuse to apply.
#[test]
fn paying_a_recipient_past_the_supply_is_refused() {
    let (h, sk, mut tree, old_root) = at_the_supply();
    let tx = Transfer {
        sender_id: SENDER,
        recipient_id: RECIPIENT,
        amount: 100,
        fee: FEE,
        nonce: 0,
    };
    let mut w = prepare(&mut tree, &h, &sk, &tx);
    // One more unit to the recipient, taken out of the fee rather than paid
    // by the sender. The sender's total is unchanged, so its leaf, its path
    // and the root between the two updates all stay exactly as they were:
    // the recipient's balance is the only thing in the transfer that moves,
    // and the supply is the only rule it breaks.
    w.tx.amount += 1;
    w.tx.fee -= 1;
    w.recipient_after.balance += 1;
    assert_eq!(w.recipient_after.balance, MAX_MONEY + 1);
    // The transaction digest covers the amount, so the signature has to be
    // over the amount the forger is actually claiming.
    let signed = sk.sign(&h, &w.tx.digest(&h), 0);
    w.signature = signed.signature;
    w.digits = signed.digits;
    w.signature_public_key = signed.public_key;
    let new_root = climb(&h, RECIPIENT, w.recipient_after.hash(&h), &w.recipient_siblings);

    let trace = generate_trace(&[w]);
    let air = TransferAir::new(1);
    let pv = public(old_root, new_root);
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::panic::catch_unwind(move || check_constraints(&air, &trace, &pv));
    std::panic::set_hook(hook);
    let payload = result.expect_err("the circuit accepted a balance past the supply");
    let reason = payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
        .unwrap_or_default();
    // The low limb of what is left of the supply wraps to a legal thirty-bit
    // value, so it is the high limb that has to catch this, on the row where
    // its bits are all in. If this ever reports another row, the bound is
    // being enforced by accident.
    let checked = 1 + RANGE_BITS - 1;
    assert!(
        reason.contains(&format!("row {checked}")),
        "expected the supply's high limb at row {checked} to catch it, got: {reason}"
    );
}

/// Rebuild a root from a leaf and its siblings, which is what the tree does
/// internally and what this file needs when the tree will not hold the leaf.
fn climb(h: &Hasher, id: u32, leaf: [F; 8], siblings: &[[F; 8]]) -> [F; 8] {
    let mut digest = leaf;
    let mut index = u64::from(id);
    for sibling in siblings {
        digest = if index & 1 == 0 {
            h.compress(digest, *sibling)
        } else {
            h.compress(*sibling, digest)
        };
        index >>= 1;
    }
    digest
}
