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
    Opening, Reject, Segment, Step, Summary, prove_deposits, prove_live_exits, prove_openings,
    prove_transfers, verify_batch,
};
use qbtc_l2_merkle_air::multi::{self, Record};
use qbtc_l2_merkle_air::transfer::Entry;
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
const D: u32 = 13;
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
    [A, B, C, D].iter().map(|&i| tree.account(i).balance).sum()
}

/// Deposit into B twice and A once, open C and D, transfer A to C, pay B and D
/// out.
fn honest(w: &mut World) -> Vec<Segment> {
    let (h, tree) = (&w.h, &mut w.tree);
    vec![
        prove_deposits(tree, h, &[(B, 15_000), (A, 1_000), (B, 25_000)], &PAYOUTS),
        prove_openings(
            tree,
            h,
            &[
                Opening { index: C, amount: 25_000, auth_root: w.sk_c.root(), owner: [3; 32] },
                Opening { index: D, amount: 700, auth_root: w.sk_c.root(), owner: [4; 32] },
            ],
            &PAYOUTS,
        ),
        prove_transfers(
            tree,
            h,
            &[(&w.sk_a, Transfer { sender_id: A, recipient_id: C, amount: 10_000, fee: 50, nonce: 0 })],
            &PAYOUTS,
        ),
        prove_live_exits(tree, h, &[B, D], &PAYOUTS),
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
    assert_eq!(summary, Summary { deposits: 66_700, exits: 43_700, fees: 50, paid: vec![(B, 43_000, 2), (D, 700, 0)] });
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

/// What a batch publishes is enough to follow the state, with nothing from the
/// sequencer besides.
#[test]
fn anyone_can_rebuild_the_state_from_the_records() {
    let mut w = world();
    let mut copy = world().tree;
    for seg in honest(&mut w) {
        let mut change = |index, f: &dyn Fn(&mut Account)| {
            let mut account = copy.account(index);
            f(&mut account);
            copy.set(&w.h, index, account);
        };
        match &seg.step {
            Step::Updates { kind, records, .. } => {
                for r in records {
                    change(r.index, &|a| match kind {
                        multi::Kind::Deposit => a.balance += r.amount,
                        multi::Kind::Opening => {
                            let (l2_auth_root, l1_owner_pkh) = r.opened.unwrap();
                            *a = Account { balance: r.amount, leaf_counter: 0, l2_auth_root, l1_owner_pkh };
                        }
                        multi::Kind::LiveExit => {
                            a.balance -= r.amount;
                            a.leaf_counter += 1;
                        }
                    });
                }
            }
            Step::Transfers { list, .. } => {
                for e in list {
                    change(e.sender, &|a| {
                        a.balance -= e.amount + e.fee;
                        a.leaf_counter += 1;
                    });
                    change(e.recipient, &|a| a.balance += e.amount);
                }
            }
        }
        assert_eq!(copy.root(), seg.new_root);
    }
    assert_eq!(copy.root(), w.tree.root());
}

/// The list L1 reads is the list that was proven. Without that a sequencer
/// could publish anything, and nobody else could rebuild the state.
#[test]
fn the_published_transfers_are_the_proven_ones() {
    let mut w = world();
    let old = w.tree.root();
    let t = |nonce, amount| Transfer { sender_id: A, recipient_id: B, amount, fee: 50, nonce };
    let mut seg = prove_transfers(&mut w.tree, &w.h, &[(&w.sk_a, t(0, 10)), (&w.sk_a, t(1, 20))], &PAYOUTS);
    let new = w.tree.root();
    let Step::Transfers { list: honest, .. } = &seg.step else { unreachable!() };
    let honest = honest.clone();
    let mut check = |change: &dyn Fn(&mut Vec<Entry>)| {
        let mut changed = honest.clone();
        change(&mut changed);
        let Step::Transfers { list, .. } = &mut seg.step else { unreachable!() };
        *list = changed;
        verify_batch(old, new, &PAYOUTS, std::slice::from_ref(&seg)).map(|s| s.fees)
    };
    assert_eq!(check(&|_| {}), Ok(100));
    let changes: [&dyn Fn(&mut Vec<Entry>); 7] = [
        &|l| l[0].sender = C,
        &|l| l[0].recipient = C,
        &|l| l[1].amount += 1,
        &|l| { l[0].fee += 1; l[1].fee -= 1 },
        &|l| l.swap(0, 1),
        &|l| { l[1].fee = 100; l.remove(0); },
        &|l| { l.pop(); },
    ];
    for (n, change) in changes.iter().enumerate() {
        assert_eq!(check(*change), Err(Reject::Proof(0)), "change {n}");
    }
    // Entries that would mean something else in the field, and lists of a
    // wrong length, are refused before they are hashed.
    let p = (1u64 << 31) - 1;
    let changes: [&dyn Fn(&mut Vec<Entry>); 6] = [
        &|l| l[0].sender += p as u32,
        &|l| l[0].recipient += p as u32,
        &|l| l[0].amount += p << 30,
        &|l| l[0].fee += p << 30,
        &|l| l.clear(),
        &|l| *l = vec![l[0]; 100],
    ];
    for (n, change) in changes.iter().enumerate() {
        assert_eq!(check(*change), Err(Reject::Record(0)), "change {n}");
    }
    let most = check(&|l| { l[0].fee = 2_100_000_000_000_000; l[1].fee = 1 });
    assert_eq!(most, Err(Reject::Overflow));
}

#[test]
fn an_exit_before_a_deposit_is_refused_even_when_the_roots_chain() {
    // Proven in this order, so every root lines up; only the order is wrong.
    let mut w = world();
    let committed = w.tree.root();
    let segs = vec![
        prove_live_exits(&mut w.tree, &w.h, &[B], &PAYOUTS),
        prove_deposits(&mut w.tree, &w.h, &[(A, 1_000)], &PAYOUTS),
    ];
    assert_eq!(verify_batch(committed, w.tree.root(), &PAYOUTS, &segs).unwrap_err(), Reject::Order(1));
}

#[test]
fn a_proof_does_not_pass_as_another_kind() {
    let mut w = world();
    let committed = w.tree.root();
    let mut seg = prove_deposits(&mut w.tree, &w.h, &[(B, 3_000)], &PAYOUTS);
    // Same index, same amount, same roots, now claimed as an exit of it.
    let record = Record { index: B, amount: 3_000, old_counter: 2, opened: None };
    seg.step = Step::Updates { kind: multi::Kind::LiveExit, height: 128, records: vec![record] };
    let end = seg.new_root;
    assert_eq!(verify_batch(committed, end, &PAYOUTS, &[seg]).unwrap_err(), Reject::Proof(0));
}

#[test]
fn an_opening_needs_a_real_owner() {
    let mut w = world();
    let committed = w.tree.root();
    let opening = Opening { index: C, amount: 1, auth_root: w.sk_c.root(), owner: [3; 32] };
    let mut seg = prove_openings(&mut w.tree, &w.h, &[opening], &PAYOUTS);
    if let Step::Updates { records, .. } = &mut seg.step {
        records[0].opened.as_mut().unwrap().1 = [0; 32];
    }
    let end = seg.new_root;
    assert_eq!(verify_batch(committed, end, &PAYOUTS, &[seg]).unwrap_err(), Reject::ZeroOwner(0));
}

/// The circuit sees field elements, so an index or a counter one field order
/// up folds to the same digest. L1 has to refuse the entry before the fold.
#[test]
fn an_entry_that_aliases_in_the_field_is_refused() {
    use qbtc_l2_merkle_air::multi::records_digest;
    const P: u32 = (1 << 31) - 1;
    let mut w = world();
    let committed = w.tree.root();
    let mut seg = prove_live_exits(&mut w.tree, &w.h, &[B], &PAYOUTS);
    let end = seg.new_root;
    let Step::Updates { records: honest, .. } = seg.step.clone() else { unreachable!() };
    let bends: [fn(&mut Record); 5] = [
        |r| r.index += P,
        |r| r.old_counter += P,
        |r| r.index = 1 << 30,
        |r| r.amount += 1 << 60,
        |r| r.opened = Some(([F::ZERO; 8], [1; 32])),
    ];
    for (i, bend) in bends.into_iter().enumerate() {
        let mut records = honest.clone();
        bend(&mut records[0]);
        if i < 2 {
            assert_eq!(records_digest(&w.h, &records), records_digest(&w.h, &honest), "no alias to refuse");
        }
        seg.step = Step::Updates { kind: multi::Kind::LiveExit, height: 128, records };
        let segs = [seg];
        assert_eq!(verify_batch(committed, end, &PAYOUTS, &segs).unwrap_err(), Reject::Record(0), "bend {i}");
        [seg] = segs;
    }
    for (height, records, why) in [
        (128, vec![], Reject::Record(0)),
        (128, vec![honest[0].clone(); 2], Reject::Record(0)),
        (64, honest.clone(), Reject::Height(0)),
        (200, honest.clone(), Reject::Height(0)),
        (1 << 17, honest.clone(), Reject::Height(0)),
    ] {
        seg.step = Step::Updates { kind: multi::Kind::LiveExit, height, records };
        let segs = [seg];
        assert_eq!(verify_batch(committed, end, &PAYOUTS, &segs).unwrap_err(), why);
        [seg] = segs;
    }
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
