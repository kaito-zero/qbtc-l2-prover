//! The account-update AIR against the state implementation.
//!
//! The test that matters: a trace built from a real tree and a real account
//! change has to reach the tree's root before the change and the root it has
//! after. Nothing in the AIR is told either root; both come out of its own
//! permutations.

use p3_air::check_constraints;
use p3_field::PrimeCharacteristicRing;
use p3_mersenne_31::Mersenne31 as F;
use p3_uni_stark::{prove, verify};
use qbtc_l2_merkle_air::config::{Fri, config};
use qbtc_l2_merkle_air::update::{
    BORROW, Delta, NEW_LIMB, PATH_LEVELS, ROWS, Update, UpdateAir, WIDTH_COLS, generate_trace,
    public_values,
};
use qbtc_l2_state::hash::Hasher;
use qbtc_l2_state::state::{Account, StateTree};

const SENDER: u32 = 12_345;
const AMOUNT: u64 = 7_500;
const FEE: u64 = 13;

/// A tree with a funded sender, and the sender's update applied to a copy.
fn fixture() -> (Hasher, StateTree, Update) {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    let mut funded = Account::empty();
    // A balance that straddles the limb boundary, so the borrow is exercised
    // rather than always zero.
    funded.balance = (1 << 30) + 1_000;
    funded.leaf_counter = 4;
    funded.l2_auth_root = core::array::from_fn(|i| F::from_u32(i as u32 + 11));
    funded.l1_owner_pkh = [7u8; 32];
    tree.set(&h, SENDER, funded);

    let mut after = funded;
    after.balance -= AMOUNT + FEE;
    after.leaf_counter += 1;

    let delta = Delta { credit: 0, debit: AMOUNT + FEE, counter_step: 1 };
    let update = Update::read(&tree, SENDER, after, delta);
    (h, tree, update)
}

#[test]
fn the_trace_reaches_both_real_roots() {
    let (h, mut tree, update) = fixture();
    let old_root = tree.root();
    let (trace, reached_old, reached_new) = generate_trace(&update);

    tree.set(&h, SENDER, update.new);
    let new_root = tree.root();

    assert_eq!(reached_old, old_root, "the old path did not reach the old root");
    assert_eq!(reached_new, new_root, "the new path did not reach the new root");
    assert_ne!(old_root, new_root, "the update has to change the root");
    assert_eq!(trace.values.len() / WIDTH_COLS, ROWS);
}

#[test]
fn an_honest_update_satisfies_every_constraint() {
    let (h, mut tree, update) = fixture();
    let old_root = tree.root();
    let (trace, _, _) = generate_trace(&update);
    tree.set(&h, SENDER, update.new);
    let public = public_values(old_root, tree.root(), &update.delta, SENDER);
    check_constraints(&UpdateAir::new(), &trace, &public);
}

#[test]
fn a_proof_verifies() {
    let (h, mut tree, update) = fixture();
    let old_root = tree.root();
    let (trace, _, _) = generate_trace(&update);
    tree.set(&h, SENDER, update.new);
    let public = public_values(old_root, tree.root(), &update.delta, SENDER);
    let cfg = config(Fri::default());
    let air = UpdateAir::new();
    let proof = prove(&cfg, &air, trace, &public).expect("proving failed");
    verify(&cfg, &air, &proof, &public).expect("an honest proof did not verify");
}

/// A credit rather than a debit, which is the recipient's side of a transfer.
#[test]
fn a_credit_works_the_same_way() {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    let recipient = 999u32;
    let before = Account::empty();
    tree.set(&h, recipient, before);
    let old_root = tree.root();

    let mut after = before;
    after.balance += AMOUNT;
    let delta = Delta { credit: AMOUNT, debit: 0, counter_step: 0 };
    let update = Update::read(&tree, recipient, after, delta);
    let (trace, reached_old, reached_new) = generate_trace(&update);

    tree.set(&h, recipient, after);
    assert_eq!(reached_old, old_root);
    assert_eq!(reached_new, tree.root());
    let public = public_values(old_root, tree.root(), &delta, recipient);
    check_constraints(&UpdateAir::new(), &trace, &public);
}

/// Corrupt a cell and require a constraint to catch it.
fn assert_rejected(what: &str, column: usize, row: usize) {
    let (h, mut tree, update) = fixture();
    let old_root = tree.root();
    let (mut trace, _, _) = generate_trace(&update);
    tree.set(&h, SENDER, update.new);
    let public = public_values(old_root, tree.root(), &update.delta, SENDER);
    trace.values[row * WIDTH_COLS + column] += F::ONE;
    let air = UpdateAir::new();
    let result = std::panic::catch_unwind(move || check_constraints(&air, &trace, &public));
    assert!(result.is_err(), "{what}: the corrupted trace satisfied every constraint");
}

#[test]
fn a_corrupted_borrow_is_rejected() {
    assert_rejected("borrow", BORROW, 0);
}

#[test]
fn a_corrupted_new_limb_is_rejected() {
    assert_rejected("new limb", NEW_LIMB, 0);
}

/// Claiming a larger new balance than the arithmetic allows has to fail. This
/// is the mint the range check exists to stop: without it a prover could add a
/// scale to the low limb and take a borrow for it.
#[test]
fn minting_by_a_limb_scale_is_refused() {
    let (h, mut tree, update) = fixture();
    let old_root = tree.root();
    let mut minted = update.new;
    minted.balance += 1 << 30;
    let forged = Update {
        index: update.index,
        old: update.old,
        new: minted,
        siblings: update.siblings.clone(),
        delta: update.delta,
    };
    let (trace, _, _) = generate_trace(&forged);
    tree.set(&h, SENDER, minted);
    let public = public_values(old_root, tree.root(), &update.delta, SENDER);
    let air = UpdateAir::new();
    let result = std::panic::catch_unwind(move || check_constraints(&air, &trace, &public));
    assert!(result.is_err(), "a balance inflated by a limb scale was accepted");
}

/// The two paths have to climb through the same siblings, or the leaf could be
/// moved between the old tree and the new one.
#[test]
fn diverging_siblings_are_refused() {
    use qbtc_l2_merkle_air::update::SIB;
    let (h, mut tree, update) = fixture();
    let old_root = tree.root();
    let (mut trace, _, _) = generate_trace(&update);
    tree.set(&h, SENDER, update.new);
    let public = public_values(old_root, tree.root(), &update.delta, SENDER);
    // Change the sibling the new side reads, leaving the old side's alone.
    trace.values[(ROWS - 1) * WIDTH_COLS + SIB] += F::ONE;
    let air = UpdateAir::new();
    let result = std::panic::catch_unwind(move || check_constraints(&air, &trace, &public));
    assert!(result.is_err(), "the two paths used different siblings");
}


/// The owner's key hash is twenty-element leaf data split across two blocks;
/// its last four limbs are in the second. Changing them is refused.
#[test]
fn the_owner_tail_cannot_change() {
    for byte in [31usize, 20, 18] {
        let (h, mut tree, mut update) = fixture();
        let old_root = tree.root();
        update.new.l1_owner_pkh[byte] ^= 0x5a;
        let (trace, _, _) = generate_trace(&update);
        tree.set(&h, SENDER, update.new);
        let public = public_values(old_root, tree.root(), &update.delta, SENDER);
        let result = std::panic::catch_unwind(move || check_constraints(&UpdateAir::new(), &trace, &public));
        assert!(result.is_err(), "byte {byte} of the owner changed and was accepted");
    }
}

/// Each input of a path compression has to be pinned on its own. Pinning only
/// the sum of the two lets a prover hash the tree's real pair while the
/// running digest is a leaf that was never in the tree, and absorb the
/// difference in the sibling.
#[test]
fn an_old_leaf_that_is_not_in_the_tree_is_refused() {
    use p3_matrix::dense::RowMajorMatrix;
    use qbtc_l2_merkle_air::perm;
    use qbtc_l2_merkle_air::update::{FIRST_PATH_ROW, INPUTS, OLD, SIB};

    for index in [SENDER, SENDER - 1] {
        let (h, tree, honest) = {
            let (h, mut tree, u) = fixture();
            let account = tree.account(SENDER);
            tree.set(&h, index, account);
            (h, tree, u)
        };
        let old_root = tree.root();
        let siblings = tree.path(index);
        let real_leaf = tree.account(index).hash(&h);

        // The account claims a balance it never had.
        let mut fake_old = tree.account(index);
        fake_old.balance = 1_000_000 * 100_000_000;
        let mut fake_new = fake_old;
        fake_new.balance -= AMOUNT + FEE;
        fake_new.leaf_counter += 1;
        let fake_leaf = fake_old.hash(&h);

        let mut bent = siblings.clone();
        for i in 0..8 {
            bent[0][i] = real_leaf[i] + siblings[0][i] - fake_leaf[i];
        }
        let forged =
            Update { index, old: fake_old, new: fake_new, siblings: bent.clone(), delta: honest.delta };
        let (trace, _, new_root) = generate_trace(&forged);
        let mut values = trace.values;

        // The old side hashes the real pair at level 0 and climbs from there.
        let mut running = real_leaf;
        for level in 0..PATH_LEVELS {
            let row = FIRST_PATH_ROW + 2 * level;
            let right_side = (index >> level) & 1 == 1;
            let (l, r) = if right_side { (siblings[level], running) } else { (running, siblings[level]) };
            let mut state = [F::ZERO; 16];
            state[..8].copy_from_slice(&l);
            state[8..].copy_from_slice(&r);
            let cells = &mut values[row * WIDTH_COLS..(row + 1) * WIDTH_COLS];
            assert_eq!(cells[SIB], bent[level][0]);
            running = perm::fill(cells, INPUTS, state);
            for later in [row + 1, row + 2] {
                if later < ROWS {
                    values[later * WIDTH_COLS + OLD..later * WIDTH_COLS + OLD + 8]
                        .copy_from_slice(&running);
                }
            }
        }
        assert_eq!(running, old_root, "the forgery has to reach the real old root");

        let trace = RowMajorMatrix::new(values, WIDTH_COLS);
        let public = public_values(old_root, new_root, &forged.delta, index);
        let result =
            std::panic::catch_unwind(move || check_constraints(&UpdateAir::new(), &trace, &public));
        assert!(result.is_err(), "index {index}: spent a balance the tree never held");
    }
}
