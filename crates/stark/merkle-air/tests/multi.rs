//! The multi-slot update circuit: honest batches, and every way a prover could
//! gain from bending one.

use p3_air::{BaseAir, check_constraints};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_mersenne_31::Mersenne31 as F;
use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
use qbtc_l2_merkle_air::config::{Fri, config};
use qbtc_l2_merkle_air::multi::{
    ACC, AMOUNT, BIT, BORROW, IDX, INPUTS, Kind, LIVE, MultiAir, NEW, NEW_LIMB, OLD, OLD_COUNTER,
    PERM, RACC, RBIT, ROOT, Record, SIB, WIDTH_COLS,
    generate_trace, generate_trace_with, public_values, records_digest,
};
use qbtc_l2_merkle_air::perm;
use qbtc_l2_merkle_air::update::{Delta, PATH_LEVELS, Update};
use qbtc_l2_state::hash::{Digest, Hasher};
use qbtc_l2_state::state::{Account, StateTree};

const KINDS: [Kind; 3] = [Kind::Deposit, Kind::Opening, Kind::LiveExit];

fn account(k: u32) -> Account {
    Account {
        balance: (1 << 30) - 5 + (u64::from(k) << 31),
        leaf_counter: k + 2,
        l2_auth_root: core::array::from_fn(|i| F::from_u32(100 * k + i as u32 + 1)),
        l1_owner_pkh: core::array::from_fn(|i| (k as u8).wrapping_mul(7) + i as u8 + 1),
    }
}

fn index(k: u32) -> u32 {
    k * 977 + 5
}

struct Batch {
    old_root: Digest,
    new_root: Digest,
    updates: Vec<Update>,
    records: Vec<Record>,
}

/// What the kind does to account `k`, honestly.
fn step(kind: Kind, old: Account, k: u32) -> (Account, Delta, Record) {
    let mut new = old;
    let mut delta = Delta::default();
    let mut opened = None;
    let mut old_counter = 0;
    match kind {
        Kind::Deposit | Kind::Opening => {
            delta.credit = 12_345 + (3 << 30) + u64::from(k);
            if kind == Kind::Opening {
                new = account(k);
                new.leaf_counter = 0;
                new.balance = 0;
                opened = Some((new.l2_auth_root, new.l1_owner_pkh));
            }
            new.balance += delta.credit;
        }
        Kind::LiveExit => {
            delta.debit = old.balance;
            delta.counter_step = 1;
            old_counter = old.leaf_counter;
            new.balance = 0;
            new.leaf_counter += 1;
        }
    }
    let record = Record { index: index(k), amount: delta.credit + delta.debit, old_counter, opened };
    (new, delta, record)
}

fn batch(kind: Kind, n: u32) -> Batch {
    batch_with(kind, n, |_, _, _| {})
}

/// `bend` alters what the prover writes for an update before it is applied.
fn batch_with(
    kind: Kind,
    n: u32,
    bend: impl Fn(u32, &mut Account, &mut Delta),
) -> Batch {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    if kind != Kind::Opening {
        for k in 0..n {
            tree.set(&h, index(k), account(k));
        }
    }
    let old_root = tree.root();
    let (mut updates, mut records) = (vec![], vec![]);
    for k in 0..n {
        let (mut new, mut delta, record) = step(kind, tree.account(index(k)), k);
        bend(k, &mut new, &mut delta);
        updates.push(Update::read(&tree, index(k), new, delta));
        records.push(record);
        tree.set(&h, index(k), new);
    }
    Batch { old_root, new_root: tree.root(), updates, records }
}

fn holds(air: MultiAir, trace: RowMajorMatrix<F>, public: Vec<F>) -> bool {
    std::panic::catch_unwind(move || check_constraints(&air, &trace, &public)).is_ok()
}

/// Does the circuit accept this batch for the records L1 was shown?
fn accepts(kind: Kind, b: &Batch) -> bool {
    let air = MultiAir::new(kind, b.updates.len());
    let (trace, root, _) = generate_trace(&air, b.old_root, &b.updates);
    assert_eq!(root, b.new_root);
    holds(air, trace, public_values(b.old_root, b.new_root, records_digest(&Hasher::new(), &b.records)))
}

/// The same with the digest the prover's own trace produces, which isolates
/// the rules inside a slot from the comparison with L1's list.
fn consistent(kind: Kind, b: &Batch) -> bool {
    let air = MultiAir::new(kind, b.updates.len());
    let (trace, root, digest) = generate_trace(&air, b.old_root, &b.updates);
    holds(air, trace, public_values(b.old_root, root, digest))
}

#[test]
fn honest_batches_are_accepted_full_and_part_empty() {
    for kind in KINDS {
        for n in [1, 2, 3, 7] {
            assert!(accepts(kind, &batch(kind, n)), "{kind:?} x{n}");
        }
    }
}

#[test]
fn one_account_can_be_updated_twice() {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    tree.set(&h, 5, account(0));
    let old_root = tree.root();
    let (mut updates, mut records) = (vec![], vec![]);
    for k in 0..2 {
        let (new, delta, mut r) = step(Kind::Deposit, tree.account(5), k);
        r.index = 5;
        updates.push(Update::read(&tree, 5, new, delta));
        records.push(r);
        tree.set(&h, 5, new);
    }
    assert!(accepts(Kind::Deposit, &Batch { old_root, new_root: tree.root(), updates, records }));
}

#[test]
fn a_proof_verifies_against_the_height_key_and_nothing_else() {
    let cfg = config(Fri::default());
    for kind in KINDS {
        let b = batch(kind, 2);
        let air = MultiAir::with_height(kind, 256);
        let (trace, _, digest) = generate_trace(&air, b.old_root, &b.updates);
        let public = public_values(b.old_root, b.new_root, digest);
        let (pd, vk) = setup_preprocessed(&cfg, &air, 8).unwrap().unwrap();
        let proof = prove_with_preprocessed(&cfg, &air, trace, &public, Some(&pd)).unwrap();
        verify_with_preprocessed(&cfg, &air, &proof, &public, Some(&vk)).expect("honest proof");
        for i in [0, 8, 16] {
            let mut other = public.clone();
            other[i] += F::ONE;
            assert!(verify_with_preprocessed(&cfg, &air, &proof, &other, Some(&vk)).is_err());
        }
        for other in KINDS.into_iter().filter(|&k| k != kind) {
            let air = MultiAir::with_height(other, 256);
            let (_, vk) = setup_preprocessed(&cfg, &air, 8).unwrap().unwrap();
            assert!(verify_with_preprocessed(&cfg, &air, &proof, &public, Some(&vk)).is_err());
        }
    }
}

#[test]
fn the_markers_depend_on_kind_and_height_alone() {
    let p = |a: MultiAir| a.preprocessed_trace().unwrap().values;
    assert_eq!(p(MultiAir::new(Kind::Deposit, 2)), p(MultiAir::new(Kind::Deposit, 3)));
    assert_eq!(MultiAir::new(Kind::Deposit, 3).height(), 256);
}

/// Every field of every record is what L1 was shown.
#[test]
fn a_record_that_differs_anywhere_is_refused() {
    for kind in KINDS {
        for slot in 0..2 {
            let bends: Vec<Box<dyn Fn(&mut Record)>> = vec![
                Box::new(|r| r.index += 1),
                Box::new(|r| r.amount += 1),
                Box::new(|r| r.amount += 1 << 30),
                Box::new(|r| r.old_counter += 1),
                Box::new(|r| if let Some(o) = &mut r.opened { o.0[7] += F::ONE } else { r.index += 2 }),
                Box::new(|r| if let Some(o) = &mut r.opened { o.1[31] ^= 1 } else { r.index += 2 }),
            ];
            for (i, bend) in bends.iter().enumerate() {
                let mut b = batch(kind, 2);
                bend(&mut b.records[slot]);
                assert!(!accepts(kind, &b), "{kind:?} slot {slot} bend {i}");
            }
        }
        let mut b = batch(kind, 2);
        b.records.swap(0, 1);
        assert!(!accepts(kind, &b), "{kind:?} reordered");
        let mut b = batch(kind, 2);
        b.records.pop();
        assert!(!accepts(kind, &b), "{kind:?} short list");
    }
}

/// The rules inside a slot, in the first slot and in a later one, with the
/// digest left to agree with whatever the prover did.
#[test]
fn a_slot_may_change_only_what_its_kind_allows() {
    type Bend = fn(&mut Account, &mut Delta);
    let common: [(&str, Bend); 5] = [
        ("counter", |a, _| a.leaf_counter += 1),
        ("credit past the record", |a, _| a.balance += 1),
        ("credit in the high limb", |a, _| a.balance += 1 << 30),
        ("key tree root", |a, _| a.l2_auth_root[3] += F::ONE),
        ("owner tail", |a, _| a.l1_owner_pkh[31] ^= 1),
    ];
    for kind in KINDS {
        for (what, bend) in common {
            // An opening writes whatever identity its record names, so those
            // two are the record's business there.
            if kind == Kind::Opening && matches!(what, "key tree root" | "owner tail") {
                continue;
            }
            for slot in 0..3 {
                let b = batch_with(kind, 3, |k, a, d| if k == slot { bend(a, d) });
                assert!(!consistent(kind, &b), "{kind:?} slot {slot}: {what}");
            }
        }
    }
    for slot in 0..3 {
        let b = batch_with(Kind::LiveExit, 3, |k, _, d| if k == slot { d.debit += 1 });
        assert!(!consistent(Kind::LiveExit, &b), "an exit paid more than the balance");
        let b = batch_with(Kind::LiveExit, 3, |k, a, _| if k == slot { a.leaf_counter -= 1 });
        assert!(!consistent(Kind::LiveExit, &b), "an exit left the counter alone");
    }
}

/// An account with nothing in it is still somebody's.
#[test]
fn an_opening_cannot_take_an_account_that_exists() {
    let h = Hasher::new();
    let empty = Account::empty();
    let mut holders = vec![empty; 4];
    holders[0].leaf_counter = 1;
    holders[1].l1_owner_pkh = [9; 32];
    holders[2].l1_owner_pkh[31] = 1;
    holders[3].balance = 1;
    for (i, old) in holders.into_iter().enumerate() {
        let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
        tree.set(&h, index(0), old);
        let old_root = tree.root();
        let (new, delta, record) = step(Kind::Opening, empty, 0);
        let updates = vec![Update::read(&tree, index(0), new, delta)];
        tree.set(&h, index(0), new);
        let b = Batch { old_root, new_root: tree.root(), updates, records: vec![record] };
        assert!(!consistent(Kind::Opening, &b), "holder {i}");
    }
}

fn first_failure(kind: Kind, n: u32, height: usize, bend: impl Fn(&mut [F])) -> bool {
    let b = batch(kind, n);
    let air = MultiAir::with_height(kind, height);
    let (mut trace, _, digest) = generate_trace(&air, b.old_root, &b.updates);
    bend(&mut trace.values);
    !holds(air, trace, public_values(b.old_root, b.new_root, digest))
}

/// A slot cannot be switched off to hide it, or on to use it.
#[test]
fn liveness_is_whole_slots_first_ones_first() {
    for kind in KINDS {
        let s = kind.slot_rows();
        let set = |rows: core::ops::Range<usize>, v: F| {
            move |t: &mut [F]| rows.clone().for_each(|r| t[r * WIDTH_COLS + LIVE] = v)
        };
        assert!(!first_failure(kind, 2, 256, |_| {}));
        assert!(first_failure(kind, 2, 256, set(0..s, F::ZERO)), "{kind:?} first off");
        assert!(first_failure(kind, 2, 256, set(s..2 * s, F::ZERO)), "{kind:?} second off");
        assert!(first_failure(kind, 2, 256, set(2 * s..3 * s, F::ONE)), "{kind:?} dummy on");
        assert!(first_failure(kind, 2, 256, set(2 * s - 1..2 * s, F::ZERO)), "{kind:?} off before landing");
        assert!(first_failure(kind, 2, 256, set(s + 4..s + 5, F::ZERO)), "{kind:?} off at the fold");
    }
}

/// The root and the digest cannot be changed anywhere between slots.
#[test]
fn the_running_columns_cannot_jump() {
    for kind in KINDS {
        let s = kind.slot_rows();
        for row in [1, s - 1, s, 2 * s, 255] {
            for col in [ROOT, ACC, ROOT + 7, ACC + 7] {
                assert!(
                    first_failure(kind, 2, 256, |t| t[row * WIDTH_COLS + col] += F::ONE),
                    "{kind:?} row {row} column {col}"
                );
            }
        }
        for row in [1, 4] {
            assert!(first_failure(kind, 2, 256, |t| t[row * WIDTH_COLS + AMOUNT] += F::ONE));
        }
    }
}

/// The forgery that got past the first update circuit, in every slot: the old
/// path hashes the tree's real pair while the running digest is a leaf that
/// was never there, the difference hidden in the first sibling.
#[test]
fn a_leaf_that_is_not_in_the_tree_cannot_hide_in_the_sibling() {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    for id in [6, 7] {
        tree.set(&h, id, account(1));
    }
    for id in [6u32, 7] {
        let old_root = tree.root();
        let (real, siblings) = (tree.account(id).hash(&h), tree.path(id));
        let mut old = tree.account(id);
        old.balance = 1 << 50;
        let (new, delta, _) = step(Kind::LiveExit, old, 0);
        let fake = old.hash(&h);
        let mut bent = siblings.clone();
        bent[0] = core::array::from_fn(|i| real[i] + siblings[0][i] - fake[i]);
        let update = Update { index: id, old, new, siblings: bent, delta };
        let air = MultiAir::new(Kind::LiveExit, 1);
        let (mut trace, new_root, digest) = generate_trace(&air, old_root, &[update]);
        let base = Kind::LiveExit.path_base();
        let mut running = real;
        for (level, sib) in siblings.iter().enumerate() {
            let row = base + 2 * level;
            let (l, r) = if (id >> level) & 1 == 0 { (running, *sib) } else { (*sib, running) };
            let mut state = [F::ZERO; 16];
            state[..8].copy_from_slice(&l);
            state[8..].copy_from_slice(&r);
            running = perm::fill(&mut trace.values[row * WIDTH_COLS..(row + 1) * WIDTH_COLS], PERM, state);
            for later in row + 1..(row + 3).min(Kind::LiveExit.slot_rows()) {
                trace.values[later * WIDTH_COLS + OLD..][..8].copy_from_slice(&running);
            }
        }
        assert_eq!(running, old_root);
        assert!(!holds(air, trace, public_values(old_root, new_root, digest)), "index {id}");
    }
}

/// The row a changed trace first fails on, if any.
fn failing_row(kind: Kind, bend: impl Fn(&mut [F])) -> Option<usize> {
    let b = batch(kind, 2);
    let air = MultiAir::with_height(kind, 256);
    let (mut trace, _, digest) = generate_trace(&air, b.old_root, &b.updates);
    bend(&mut trace.values);
    let public = public_values(b.old_root, b.new_root, digest);
    let err = std::panic::catch_unwind(move || check_constraints(&air, &trace, &public)).err()?;
    let text = err.downcast_ref::<String>().expect("a message").clone();
    let tail = text.split("on row ").nth(1).expect("a row");
    Some(tail.split(':').next().unwrap().trim().parse().unwrap())
}

/// Every permutation input that is not free witness is pinned on its own row.
///
/// One input is changed and the permutation recomputed, and the new output is
/// handed to the columns that take it, so nothing about the row is
/// inconsistent except where the input came from. The failure has to be on
/// that row: later ones fail too, since the digest no longer climbs to the
/// root, and that would hide a missing constraint here.
#[test]
fn every_permutation_input_is_pinned_where_it_enters() {
    for kind in KINDS {
        let base = kind.path_base();
        let slot = kind.slot_rows();
        for within in 2..slot {
            // The bit is set on some levels of the index and not on others.
            if within >= base + 24 && within < slot - 2 {
                continue;
            }
            for i in 0..16 {
                // The leaf's last four elements are witness on the old side.
                if within == 2 && kind != Kind::Opening && (8..12).contains(&i) {
                    continue;
                }
                // An opening's new tail is pinned by the digest fold.
                if within == 3 && kind == Kind::Opening && (8..12).contains(&i) {
                    continue;
                }
                let row = slot + within;
                let failed = failing_row(kind, |t| {
                    let start = row * WIDTH_COLS;
                    let mut state: [F; 16] = core::array::from_fn(|k| t[start + INPUTS + k]);
                    state[i] += F::ONE;
                    let out = perm::fill(&mut t[start..start + WIDTH_COLS], PERM, state);
                    let column = match within {
                        2 => OLD,
                        3 => NEW,
                        _ if within < base => ACC,
                        _ if (within - base) % 2 == 0 => OLD,
                        _ if within == slot - 1 => ROOT,
                        _ => NEW,
                    };
                    t[start + WIDTH_COLS + column..][..8].copy_from_slice(&out);
                });
                // The new leaf's tail is held to the old one's from the row before.
                let expected = if within == 3 && (8..12).contains(&i) { row - 1 } else { row };
                assert_eq!(failed, Some(expected), "{kind:?} row {within} input {i}");
            }
        }
    }
}

/// No column a constraint reads can be moved alone, on any row where it is
/// read.
#[test]
fn no_cell_can_be_moved_alone() {
    for kind in KINDS {
        let (base, slot) = (kind.path_base(), kind.slot_rows());
        let mut cells: Vec<(usize, usize)> = vec![];
        for w in 0..slot {
            cells.push((w, LIVE));
            cells.push((w, BIT));
            cells.push((w, RBIT));
            if w < 60 {
                cells.push((w, NEW_LIMB));
                cells.push((w, NEW_LIMB + 1));
                cells.push((w, RACC));
            }
            if w <= 4 {
                cells.push((w, AMOUNT));
                cells.push((w, AMOUNT + 1));
                if kind == Kind::LiveExit {
                    cells.push((w, OLD_COUNTER));
                }
            }
            if w >= 4 {
                cells.push((w, IDX));
            }
            if w >= base {
                cells.push((w, SIB));
            }
            if (1..slot - 1).contains(&w) && w > 0 {
                cells.push((w, OLD));
            }
            if w >= 2 {
                cells.push((w, NEW));
            }
        }
        if kind != Kind::LiveExit {
            cells.push((0, BORROW));
        }
        for (w, col) in cells {
            // A bit no constraint uses on this row still has to be a bit.
            let free_bit = (col == BIT && w < base) || (col == RBIT && w >= 60);
            for by in [F::from_u32(5), F::ONE, -F::ONE] {
                if free_bit && by != F::from_u32(5) {
                    continue;
                }
                assert!(
                    failing_row(kind, |t| t[(slot + w) * WIDTH_COLS + col] += by).is_some(),
                    "{kind:?} row {w} column {col}"
                );
            }
        }
    }
}

// --- whole forgeries ----------------------------------------------------------
//
// Each is consistent everywhere except at the one rule it breaks, so it is that
// rule that has to refuse it.

/// A single update in the smallest trace, with what the prover claims.
struct Forgery {
    kind: Kind,
    trace: RowMajorMatrix<F>,
    old_root: Digest,
    new_root: Digest,
    digest: Digest,
}

impl Forgery {
    fn of(kind: Kind) -> Self {
        let b = batch(kind, 1);
        let (trace, new_root, digest) =
            generate_trace(&MultiAir::new(kind, 1), b.old_root, &b.updates);
        Self { kind, trace, old_root: b.old_root, new_root, digest }
    }

    fn cell(&mut self, row: usize, col: usize) -> &mut F {
        &mut self.trace.values[row * WIDTH_COLS + col]
    }

    /// Recompute the fold row from its inputs as altered, and carry the result.
    fn refold(&mut self, alter: impl Fn(&mut [F; 16])) {
        let start = 4 * WIDTH_COLS;
        let mut state = core::array::from_fn(|k| self.trace.values[start + INPUTS + k]);
        alter(&mut state);
        self.digest = perm::fill(&mut self.trace.values[start..start + WIDTH_COLS], PERM, state);
        for row in 5..128 {
            let digest = self.digest;
            self.trace.values[row * WIDTH_COLS + ACC..][..8].copy_from_slice(&digest);
        }
    }

    fn accepted(self) -> bool {
        holds(
            MultiAir::new(self.kind, 1),
            self.trace,
            public_values(self.old_root, self.new_root, self.digest),
        )
    }
}

#[test]
fn the_forgeries_start_from_something_honest() {
    for kind in [Kind::Deposit, Kind::LiveExit] {
        let mut f = Forgery::of(kind);
        f.refold(|_| {});
        assert!(f.accepted());
    }
}

/// A record that names an index, or a counter, the update did not use.
#[test]
fn the_record_cannot_lie_about_the_index_or_the_counter() {
    let mut f = Forgery::of(Kind::LiveExit);
    for row in 0..=4 {
        *f.cell(row, OLD_COUNTER) += F::ONE;
    }
    f.refold(|s| s[11] += F::ONE);
    assert!(!f.accepted(), "a stale counter");

    // The path halves the index it was given at the fold.
    let mut f = Forgery::of(Kind::Deposit);
    for row in 4..=6 {
        *f.cell(row, IDX) += F::TWO;
    }
    f.refold(|s| s[8] += F::TWO);
    assert!(!f.accepted(), "another account's index");

    // An index past the tree, which would have to leave something unconsumed.
    let mut f = Forgery::of(Kind::Deposit);
    let past = F::from_u32(1 << 30);
    *f.cell(4, IDX) += past;
    for level in 0..PATH_LEVELS {
        for row in [5 + 2 * level, 6 + 2 * level] {
            *f.cell(row, IDX) += F::from_u32(1 << (30 - level));
        }
    }
    f.refold(|s| s[8] += past);
    assert!(!f.accepted(), "an index past thirty bits");
}

/// The two ways a limb of thirty-one bits could enter the tree, and the mint
/// that a carry of anything but zero or one would be.
#[test]
fn the_balance_stays_in_its_limbs() {
    let b = batch(Kind::Deposit, 1);
    let air = MultiAir::new(Kind::Deposit, 1);
    let scale = F::from_u32(1 << 30);
    let wide = |leaves: &mut [[F; 20]; 2]| {
        leaves[1][0] += scale;
        leaves[1][1] -= F::ONE;
    };
    let build = || {
        let (mut trace, new_root, digest) = generate_trace_with(&air, b.old_root, &b.updates, wide);
        trace.values[BORROW] = F::ZERO;
        Forgery { kind: Kind::Deposit, trace, old_root: b.old_root, new_root, digest }
    };
    assert!(!build().accepted(), "a wide limb");
    // The range check run over a limb that is not the leaf's.
    let mut f = build();
    for row in 0..5 + 2 * PATH_LEVELS {
        *f.cell(row, NEW_LIMB) -= scale;
        *f.cell(row, NEW_LIMB + 1) += F::ONE;
    }
    // The high limb's bits are the honest ones for that value.
    let honest = Forgery::of(Kind::Deposit);
    for row in 0..5 + 2 * PATH_LEVELS {
        for col in [RBIT, RACC] {
            *f.cell(row, col) = honest.trace.values[row * WIDTH_COLS + col];
        }
    }
    assert!(!f.accepted(), "a range check of something else");
    // The missing bit put in the accumulator before it starts.
    let mut f = build();
    for row in 0..30 {
        *f.cell(row, RACC) += scale;
    }
    assert!(!f.accepted(), "an accumulator that does not start empty");

    // Any low limb at all, with a carry in the field to match.
    let inverse = {
        use p3_field::Field;
        scale.inverse()
    };
    let minted = (0..64u32).find_map(|low| {
        let old = b.updates[0].old.to_elements();
        let (a0, a1) = (b.records[0].amount & ((1 << 30) - 1), b.records[0].amount >> 30);
        let carry = (old[0] + F::from_u64(a0) - F::from_u32(low)) * inverse;
        let high = old[1] + F::from_u64(a1) + carry;
        use p3_field::PrimeField32;
        (high.as_canonical_u32() < 1 << 30).then_some((F::from_u32(low), high, carry))
    });
    let (low, high, carry) = minted.expect("half the choices land under 2^30");
    let (mut trace, new_root, digest) =
        generate_trace_with(&air, b.old_root, &b.updates, |leaves| {
            leaves[1][0] = low;
            leaves[1][1] = high;
        });
    trace.values[BORROW] = carry;
    let f = Forgery { kind: Kind::Deposit, trace, old_root: b.old_root, new_root, digest };
    assert!(!f.accepted(), "a mint through the carry");
}

/// The update has to be made to the committed tree, and only to its own leaf.
#[test]
fn the_paths_are_tied_to_the_tree_and_to_each_other() {
    let b = batch(Kind::Deposit, 1);
    let air = MultiAir::new(Kind::Deposit, 1);
    let mut elsewhere = b.old_root;
    elsewhere[0] += F::ONE;
    let (trace, new_root, digest) = generate_trace(&air, elsewhere, &b.updates);
    let f = Forgery { kind: Kind::Deposit, trace, old_root: elsewhere, new_root, digest };
    assert!(!f.accepted(), "an update of another tree");

    // The new path climbs past a different sibling, rewriting the neighbour.
    let mut f = Forgery::of(Kind::Deposit);
    let base = Kind::Deposit.path_base();
    let id = index(0);
    let mut running: [F; 8] = core::array::from_fn(|i| *f.cell(base + 1, NEW + i));
    for level in 0..PATH_LEVELS {
        let row = base + 1 + 2 * level;
        for r in row - 1..=row {
            if level > 0 {
                for i in 0..8 {
                    *f.cell(r, NEW + i) = running[i];
                }
            }
        }
        if level == 0 {
            *f.cell(row, SIB) += F::ONE;
        }
        let sib: [F; 8] = core::array::from_fn(|i| *f.cell(row, SIB + i));
        let (l, r) = if (id >> level) & 1 == 0 { (running, sib) } else { (sib, running) };
        let mut state = [F::ZERO; 16];
        state[..8].copy_from_slice(&l);
        state[8..].copy_from_slice(&r);
        running = perm::fill(&mut f.trace.values[row * WIDTH_COLS..(row + 1) * WIDTH_COLS], PERM, state);
    }
    for row in Kind::Deposit.slot_rows()..128 {
        for i in 0..8 {
            *f.cell(row, ROOT + i) = running[i];
        }
    }
    f.new_root = running;
    assert!(!f.accepted(), "the neighbour rewritten");
}

/// Each public value is the trace's own, not only something the transcript
/// absorbed.
#[test]
fn every_public_value_is_read() {
    let b = batch(Kind::Deposit, 1);
    let air = MultiAir::new(Kind::Deposit, 1);
    let (trace, new_root, digest) = generate_trace(&air, b.old_root, &b.updates);
    for i in 0..24 {
        let mut public = public_values(b.old_root, new_root, digest);
        public[i] += F::ONE;
        assert!(!holds(air, trace.clone(), public), "public value {i}");
    }
}

/// The running columns start where they should and liveness is a bit.
#[test]
fn the_batch_cannot_start_or_count_wrongly() {
    let mut f = Forgery::of(Kind::Deposit);
    for row in 0..=4 {
        *f.cell(row, ACC) = F::ONE;
    }
    f.refold(|s| s[0] = F::ONE);
    assert!(!f.accepted(), "a digest with a head start");

    let mut f = Forgery::of(Kind::Deposit);
    for row in 0..128 {
        *f.cell(row, LIVE) = F::ZERO;
        for i in 0..8 {
            *f.cell(row, ROOT + i) = f.old_root[i];
            *f.cell(row, ACC + i) = F::ZERO;
        }
    }
    (f.new_root, f.digest) = (f.old_root, [F::ZERO; 8]);
    assert!(!f.accepted(), "a batch of nothing");

    // A second slot that counts twice: its fold and its landing overshoot.
    let b = batch(Kind::Deposit, 2);
    let air = MultiAir::with_height(Kind::Deposit, 256);
    let s = Kind::Deposit.slot_rows();
    let (honest, _, _) = generate_trace(&air, b.old_root, &b.updates);
    let mut trace = honest.clone();
    let get = |row: usize, col: usize| honest.values[row * WIDTH_COLS + col];
    let (mut root, mut acc) = ([F::ZERO; 8], [F::ZERO; 8]);
    for i in 0..8 {
        root[i] = get(s, ROOT + i) + (get(2 * s, ROOT + i) - get(s, ROOT + i)).double();
        acc[i] = get(s, ACC + i) + (get(2 * s, ACC + i) - get(s, ACC + i)).double();
    }
    for row in s..256 {
        if row < 2 * s {
            trace.values[row * WIDTH_COLS + LIVE] = F::TWO;
        } else {
            trace.values[row * WIDTH_COLS + ROOT..][..8].copy_from_slice(&root);
        }
        if row > s + 4 {
            trace.values[row * WIDTH_COLS + ACC..][..8].copy_from_slice(&acc);
        }
    }
    // The empty slot after it folds from the running digest too.
    let start = (2 * s + 4) * WIDTH_COLS;
    let mut state: [F; 16] = core::array::from_fn(|k| trace.values[start + INPUTS + k]);
    state[..8].copy_from_slice(&acc);
    let _ = perm::fill(&mut trace.values[start..start + WIDTH_COLS], PERM, state);
    assert!(!holds(air, trace, public_values(b.old_root, root, acc)), "a slot that counts twice");

    // A live slot after an empty one.
    let (one, _, _) = generate_trace(&air, b.old_root, &b.updates[..1]);
    let mut values = one.values[..2 * s * WIDTH_COLS].to_vec();
    values.extend_from_slice(&honest.values[s * WIDTH_COLS..2 * s * WIDTH_COLS]);
    values.extend_from_slice(&honest.values[3 * s * WIDTH_COLS..]);
    let digest = core::array::from_fn(|i| get(255, ACC + i));
    let gap = RowMajorMatrix::new(values, WIDTH_COLS);
    assert!(!holds(air, gap, public_values(b.old_root, b.new_root, digest)), "a gap");
}
