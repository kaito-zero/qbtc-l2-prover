//! Section 25.8: a batch as a chain of roots.
//!
//! One honest batch with every kind of segment, checked the way L1 would, and
//! then each way of cheating: in the circuits (a live exit that leaves money
//! behind, a stale counter, an opening over an occupied leaf, an owner that is
//! not the one the ticket named) and in the chain (a gap, the wrong order, the
//! wrong end, another batch's payouts, a proof presented as another kind).

use p3_air::check_constraints;
use p3_field::PrimeCharacteristicRing;
use p3_mersenne_31::Mersenne31 as F;
use qbtc_l2_merkle_air::batch::{
    Reject, Segment, Step, Summary, prove_create, prove_deposit, prove_live_exit, prove_transfers,
    verify_batch,
};
use qbtc_l2_merkle_air::update::{
    self, Delta, Kind, PATH_LEVELS, Update, UpdateAir, create_public_values,
    live_exit_public_values,
};
use qbtc_l2_state::hash::Hasher;
use qbtc_l2_state::keytree::Signer;
use qbtc_l2_state::state::{Account, StateTree, Transfer};
use qbtc_l2_state::wots::Wots;

const A: u32 = 5;
const B: u32 = 9;
const C: u32 = 12;
const PAYOUTS: [u8; 32] = [0x42; 32];

fn signer(seed: u32) -> Signer {
    let seed = core::array::from_fn(|i| F::from_u32(i as u32 + seed + 1));
    Signer::new(&Hasher::new(), Wots::W4, seed, 4)
}

struct World {
    h: Hasher,
    tree: StateTree,
    sk_a: Signer,
    sk_c: Signer,
}

fn world() -> World {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    let sk_a = signer(0);
    let sk_c = signer(100);
    tree.set(&h, A, Account { balance: 100_000, leaf_counter: 0, l2_auth_root: sk_a.root(), l1_owner_pkh: [1; 32] });
    // B has signed twice, so its FORCE snapshot counter is 2.
    tree.set(&h, B, Account {
        balance: 3_000,
        leaf_counter: 2,
        l2_auth_root: core::array::from_fn(|i| F::from_u32(i as u32 + 7)),
        l1_owner_pkh: [2; 32],
    });
    World { h, tree, sk_a, sk_c }
}

fn total(tree: &StateTree) -> u64 {
    [A, B, C].iter().map(|&i| tree.account(i).balance).sum()
}

/// Deposit into B, open C, transfer A to C, pay B out.
fn honest(w: &mut World) -> Vec<Segment> {
    let (h, tree) = (&w.h, &mut w.tree);
    vec![
        prove_deposit(tree, h, B, 40_000, &PAYOUTS),
        prove_create(tree, h, C, 25_000, w.sk_c.root(), [3; 32], &PAYOUTS),
        prove_transfers(
            tree,
            h,
            &[(&w.sk_a, Transfer { sender_id: A, recipient_id: C, amount: 10_000, fee: 50, nonce: 0 })],
            &PAYOUTS,
        ),
        prove_live_exit(tree, h, B, &PAYOUTS),
    ]
}

#[test]
fn an_honest_batch_chains_and_balances() {
    let mut w = world();
    let committed = w.tree.root();
    let before = total(&w.tree);
    let segs = honest(&mut w);
    let after = total(&w.tree);
    let summary = verify_batch(committed, w.tree.root(), &PAYOUTS, &segs).expect("an honest batch was refused");
    for seg in &segs {
        println!("{:?}: {} bytes", seg.step, postcard::to_allocvec(&seg.proof).unwrap().len());
    }
    assert_eq!(summary, Summary { deposits: 65_000, exits: 43_000, fees: 50, paid: vec![(B, 43_000, 2)] });
    // pool_out = pool_in + deposits - exits - fees keeps the pool equal to the
    // sum of the L2 balances.
    assert_eq!(after + summary.exits + summary.fees, before + summary.deposits);
    let b = w.tree.account(B);
    assert_eq!((b.balance, b.leaf_counter, b.l1_owner_pkh), (0, 3, [2; 32]), "the exit steps the counter and keeps the owner");
    let c = w.tree.account(C);
    assert_eq!((c.balance, c.leaf_counter, c.l1_owner_pkh), (35_000, 0, [3; 32]));
}

#[test]
fn the_chain_cannot_be_cut_reordered_or_redirected() {
    let mut w = world();
    let committed = w.tree.root();
    let mut segs = honest(&mut w);
    let end = w.tree.root();

    assert_eq!(verify_batch(committed, end, &[0x43; 32], &segs).unwrap_err(), Reject::Proof(0), "another batch's payouts");
    assert_eq!(verify_batch(committed, committed, &PAYOUTS, &segs).unwrap_err(), Reject::WrongEnd);
    assert_eq!(verify_batch(committed, end, &PAYOUTS, &segs[1..]).unwrap_err(), Reject::Broken(0), "a skipped deposit");
    assert_eq!(verify_batch(committed, end, &PAYOUTS, &[]).unwrap_err(), Reject::Empty);

    // The live exit moved to the front breaks the chain at once.
    let exit = segs.pop().unwrap();
    let mut moved = vec![exit];
    moved.extend(segs.drain(..));
    assert_eq!(verify_batch(committed, end, &PAYOUTS, &moved).unwrap_err(), Reject::Broken(0));
}

#[test]
fn an_exit_before_a_deposit_is_refused_even_when_the_roots_chain() {
    // Proven in this order, so every root lines up; only the order is wrong.
    let mut w = world();
    let committed = w.tree.root();
    let segs = vec![
        prove_live_exit(&mut w.tree, &w.h, B, &PAYOUTS),
        prove_deposit(&mut w.tree, &w.h, A, 1_000, &PAYOUTS),
    ];
    assert_eq!(verify_batch(committed, w.tree.root(), &PAYOUTS, &segs).unwrap_err(), Reject::Order(1));
}

#[test]
fn a_proof_does_not_pass_as_another_kind() {
    let mut w = world();
    let committed = w.tree.root();
    let mut seg = prove_deposit(&mut w.tree, &w.h, B, 3_000, &PAYOUTS);
    // Same index, same amount, same roots, now claimed as an exit of it.
    seg.step = Step::LiveExit { index: B, amount: 3_000, old_counter: 2 };
    let end = seg.new_root;
    assert_eq!(verify_batch(committed, end, &PAYOUTS, &[seg]).unwrap_err(), Reject::Proof(0));
}

#[test]
fn an_opening_needs_a_real_owner() {
    let mut w = world();
    let committed = w.tree.root();
    let mut seg = prove_create(&mut w.tree, &w.h, C, 1, w.sk_c.root(), [3; 32], &PAYOUTS);
    if let Step::Create { owner, .. } = &mut seg.step {
        *owner = [0; 32];
    }
    let end = seg.new_root;
    assert_eq!(verify_batch(committed, end, &PAYOUTS, &[seg]).unwrap_err(), Reject::ZeroOwner(0));
}

// --- the circuits on their own ------------------------------------------------

fn refused(kind: Kind, update: &Update, public: Vec<F>) -> bool {
    let (trace, _, _) = update::generate_trace(update);
    let air = UpdateAir::of(kind);
    std::panic::catch_unwind(move || check_constraints(&air, &trace, &public)).is_err()
}

/// The roots before and after the update, leaving the tree as it was.
fn roots(w: &mut World, update: &Update) -> ([F; 8], [F; 8]) {
    let old = w.tree.root();
    w.tree.set(&w.h, update.index, update.new);
    let new = w.tree.root();
    w.tree.set(&w.h, update.index, update.old);
    assert_eq!(w.tree.root(), old);
    (old, new)
}

#[test]
fn honest_exit_and_opening_satisfy_their_circuits() {
    let mut w = world();
    let old = w.tree.account(B);
    let mut new = old;
    new.balance = 0;
    new.leaf_counter += 1;
    let u = Update::read(&w.tree, B, new, Delta { credit: 0, debit: old.balance, counter_step: 1 });
    let (r0, r1) = roots(&mut w, &u);
    assert!(!refused(Kind::LiveExit, &u, live_exit_public_values(r0, r1, old.balance, B, 2)));

    let owner = [3u8; 32];
    let new = Account { balance: 9, leaf_counter: 0, l2_auth_root: w.sk_c.root(), l1_owner_pkh: owner };
    let u = Update::read(&w.tree, C, new, Delta { credit: 9, debit: 0, counter_step: 0 });
    let (r0, r1) = roots(&mut w, &u);
    assert!(!refused(Kind::Create, &u, create_public_values(r0, r1, 9, C, &w.sk_c.root(), &owner)));
}

#[test]
fn a_live_exit_must_take_everything_and_name_the_right_counter() {
    let mut w = world();
    let old = w.tree.account(B);
    // Leaves one satoshi behind.
    let mut new = old;
    new.balance = 1;
    new.leaf_counter += 1;
    let u = Update::read(&w.tree, B, new, Delta { credit: 0, debit: old.balance - 1, counter_step: 1 });
    let (r0, r1) = roots(&mut w, &u);
    assert!(refused(Kind::LiveExit, &u, live_exit_public_values(r0, r1, old.balance - 1, B, 2)), "money left behind");

    // Honest leaf change, but the snapshot counter claimed is not the old one.
    let mut new = old;
    new.balance = 0;
    new.leaf_counter += 1;
    let u = Update::read(&w.tree, B, new, Delta { credit: 0, debit: old.balance, counter_step: 1 });
    let (r0, r1) = roots(&mut w, &u);
    assert!(refused(Kind::LiveExit, &u, live_exit_public_values(r0, r1, old.balance, B, 1)), "stale counter");

    // No counter step, which would let the same root be forced twice.
    let mut new = old;
    new.balance = 0;
    let u = Update::read(&w.tree, B, new, Delta { credit: 0, debit: old.balance, counter_step: 0 });
    let (r0, r1) = roots(&mut w, &u);
    let mut public = update::public_values(r0, r1, &u.delta, B);
    public.push(F::from_u32(2));
    assert!(refused(Kind::LiveExit, &u, public), "counter did not step");
}

#[test]
fn an_opening_cannot_take_over_a_leaf_or_change_the_owner() {
    let mut w = world();
    // An account emptied by an earlier exit: zero balance, but its owner and
    // counter are still set, so it is not the empty leaf.
    let mut spent = w.tree.account(B);
    spent.balance = 0;
    spent.leaf_counter = 3;
    w.tree.set(&w.h, B, spent);
    let owner = [3u8; 32];
    let new = Account { balance: 9, leaf_counter: 0, l2_auth_root: w.sk_c.root(), l1_owner_pkh: owner };
    let u = Update::read(&w.tree, B, new, Delta { credit: 9, debit: 0, counter_step: 0 });
    let (r0, r1) = roots(&mut w, &u);
    assert!(refused(Kind::Create, &u, create_public_values(r0, r1, 9, B, &w.sk_c.root(), &owner)), "took over a used leaf");

    // An empty leaf, but the owner written differs from the ticket's in the
    // last block, and then in the first.
    for byte in [31usize, 0] {
        let mut written = owner;
        written[byte] ^= 1;
        let new = Account { balance: 9, leaf_counter: 0, l2_auth_root: w.sk_c.root(), l1_owner_pkh: written };
        let u = Update::read(&w.tree, C, new, Delta { credit: 9, debit: 0, counter_step: 0 });
        let (r0, r1) = roots(&mut w, &u);
        assert!(refused(Kind::Create, &u, create_public_values(r0, r1, 9, C, &w.sk_c.root(), &owner)), "owner byte {byte}");
    }
}
