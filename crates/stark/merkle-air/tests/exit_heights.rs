//! One verifying key per trace height, for the exit circuit.
//!
//! The same property the transfer circuit has (tests/heights.rs): the
//! preprocessed commitment depends on the height and not on how many exits the
//! batch has, and the empty slots that takes cannot touch the root or the
//! digest.

use p3_air::{BaseAir, check_constraints};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_mersenne_31::Mersenne31 as F;
use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
use qbtc_l2_merkle_air::config::{Fri, config};
use qbtc_l2_merkle_air::exit::{
    ACC, Exit, ExitAir, LIVE, PATH_LEVELS, ROWS_PER_EXIT, WIDTH_COLS, exit_digest,
    generate_trace, generate_trace_at,
};
use qbtc_l2_state::hash::Hasher;
use qbtc_l2_state::state::{Account, StateTree};

fn batch(n: u32) -> (Vec<Exit>, Vec<F>) {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    let ids: Vec<u32> = (0..n).map(|k| k * 977 + 5).collect();
    for (k, &id) in ids.iter().enumerate() {
        let mut a = Account::empty();
        a.balance = 50_000 + k as u64;
        a.leaf_counter = k as u32;
        a.l1_owner_pkh = [k as u8 + 40; 32];
        tree.set(&h, id, a);
    }
    let list: Vec<Exit> = ids.iter().map(|&id| Exit::read(&tree, id)).collect();
    let mut public = tree.root().to_vec();
    public.extend_from_slice(&exit_digest(&list));
    (list, public)
}

/// Two and three exits share a 128-row trace, which holds three.
#[test]
fn the_preprocessed_trace_depends_on_the_height_alone() {
    assert_eq!(ExitAir::new(2).height(), 128);
    assert_eq!(ExitAir::new(3).height(), 128);
    assert_eq!(ExitAir::new(2).slots(), 3);
    let p = |air: ExitAir| air.preprocessed_trace().unwrap().values;
    assert_eq!(p(ExitAir::new(2)), p(ExitAir::new(3)));
    assert_eq!(p(ExitAir::new(2)), p(ExitAir::with_height(128)));
}

#[test]
fn one_verifying_key_serves_every_batch_size_at_a_height() {
    let cfg = config(Fri::default());
    let key = |air: &ExitAir| {
        let (_, vk) = setup_preprocessed(&cfg, air, air.height().trailing_zeros() as usize)
            .unwrap()
            .unwrap();
        postcard::to_allocvec(&vk.commitment).unwrap()
    };
    assert_eq!(key(&ExitAir::new(2)), key(&ExitAir::new(3)));
    assert_ne!(key(&ExitAir::with_height(128)), key(&ExitAir::with_height(256)));
}

/// The digest the trace publishes is L1's digest over the live exits only.
#[test]
fn empty_slots_leave_the_digest_alone() {
    let (list, public) = batch(2);
    let (trace, digest) = generate_trace(&list);
    assert_eq!(digest.to_vec(), public[8..].to_vec());
    let last = (trace.height() - 1) * WIDTH_COLS;
    assert_eq!(&trace.values[last + ACC..last + ACC + 8], &public[8..]);
}

/// A batch of two proves at its own height with the third slot empty, against
/// a verifier built from the height alone.
#[test]
fn a_batch_with_an_empty_slot_proves_against_the_height_key() {
    let (list, public) = batch(2);
    let (trace, _) = generate_trace(&list);
    let cfg = config(Fri::default());
    let prover_air = ExitAir::new(2);
    let verifier_air = ExitAir::with_height(128);
    let (pd, _) = setup_preprocessed(&cfg, &prover_air, 7).unwrap().unwrap();
    let (_, vk) = setup_preprocessed(&cfg, &verifier_air, 7).unwrap().unwrap();
    let proof = prove_with_preprocessed(&cfg, &prover_air, trace, &public, Some(&pd)).unwrap();
    verify_with_preprocessed(&cfg, &verifier_air, &proof, &public, Some(&vk))
        .expect("a batch with an empty slot did not verify against the height's key");
}

#[test]
fn a_batch_can_prove_at_a_larger_height() {
    let (list, public) = batch(2);
    let (trace, _) = generate_trace_at(&list, 1024);
    let air = ExitAir::with_height(1024);
    assert_eq!(air.slots(), 30);
    check_constraints(&air, &trace, &public);
}

#[test]
#[should_panic(expected = "do not fit")]
fn a_batch_too_large_for_the_height_is_refused() {
    let (list, _) = batch(4);
    generate_trace_at(&list, 128);
}

fn rejected(trace: RowMajorMatrix<F>, height: usize, public: Vec<F>) -> bool {
    let air = ExitAir::with_height(height);
    std::panic::catch_unwind(move || check_constraints(&air, &trace, &public)).is_err()
}

fn set_live(trace: &mut RowMajorMatrix<F>, rows: core::ops::Range<usize>, v: u32) {
    for row in rows {
        trace.values[row * WIDTH_COLS + LIVE] = F::from_u32(v);
    }
}

/// Switching the dummy slot on would fold its record into the digest. It
/// cannot, because a live slot's path has to reach the state root and the
/// dummy's path reaches a tree of its own.
#[test]
fn the_dummy_slot_cannot_be_made_live() {
    let (list, public) = batch(2);
    let (mut trace, _) = generate_trace(&list);
    set_live(&mut trace, 2 * ROWS_PER_EXIT..3 * ROWS_PER_EXIT, 1);
    assert!(rejected(trace, 128, public), "the dummy slot went live");
}

#[test]
fn a_slot_cannot_go_dead_halfway() {
    let (list, public) = batch(3);
    let (mut trace, _) = generate_trace(&list);
    set_live(&mut trace, 2 * ROWS_PER_EXIT + 10..3 * ROWS_PER_EXIT, 0);
    assert!(rejected(trace, 128, public), "a slot changed mid-way");
}

/// A batch cannot be all dummies, even claiming the empty digest.
#[test]
fn the_first_slot_is_live() {
    let (list, mut public) = batch(1);
    let (mut trace, _) = generate_trace(&list);
    assert_eq!(trace.height(), 64);
    set_live(&mut trace, 0..ROWS_PER_EXIT, 0);
    for v in &mut public[8..] {
        *v = F::ZERO;
    }
    // With the slot dead the digest never moves, so make the trace say so on
    // every row: only the rule that the first slot is live is left to object.
    for row in 0..trace.height() {
        for c in ACC..ACC + 8 {
            trace.values[row * WIDTH_COLS + c] = F::ZERO;
        }
    }
    assert!(rejected(trace, 64, public), "a batch with no live slot passed");
}
