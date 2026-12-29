//! One verifying key per trace height.
//!
//! L1 holds the preprocessed commitment for each height it accepts. That only
//! works if the commitment depends on the height and not on how many
//! transfers the batch has, so these tests pin that down, and then check that
//! the empty slots it takes to get there cannot be used to touch the state.

use p3_air::{BaseAir, check_constraints};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use p3_mersenne_31::Mersenne31 as F;
use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
use qbtc_l2_merkle_air::config::{Fri, config};
use qbtc_l2_merkle_air::transfer::{
    Entry, list_digest, public_values,
    LIVE, PATH_LEVELS, ROWS_PER_TRANSFER, TransferAir, WIDTH_COLS, Witness, generate_trace,
    generate_trace_at, prepare,
};
use qbtc_l2_state::hash::Hasher;
use qbtc_l2_state::keytree::Signer;
use qbtc_l2_state::state::{Account, StateTree, Transfer};
use qbtc_l2_state::wots::Wots;

/// `n` transfers between distinct accounts, and the roots either side.
fn batch(n: u32) -> (Vec<Witness>, [F; 8], [F; 8]) {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    let signers: Vec<Signer> = (0..n)
        .map(|k| {
            let seed = core::array::from_fn(|i| F::from_u32(i as u32 + 40 * k + 1));
            Signer::new(&h, Wots::W4, seed, 1)
        })
        .collect();
    for k in 0..2 * n {
        let mut account = Account::empty();
        account.balance = 1_000_000;
        account.l1_owner_pkh = [k as u8; 32];
        if k < n {
            account.l2_auth_root = signers[k as usize].root();
        }
        tree.set(&h, k * 101 + 5, account);
    }
    let old_root = tree.root();
    let witnesses = (0..n)
        .map(|k| {
            let tx = Transfer {
                sender_id: k * 101 + 5,
                recipient_id: (k + n) * 101 + 5,
                amount: 50 + k as u64,
                fee: 2 + k as u64,
                nonce: 0,
            };
            prepare(&mut tree, &h, &signers[k as usize], &tx)
        })
        .collect();
    (witnesses, old_root, tree.root())
}

fn public(old_root: [F; 8], new_root: [F; 8], batch: &[Witness]) -> Vec<F> {
    let fees = batch.iter().map(|w| w.tx.fee).sum();
    let list: Vec<Entry> = batch.iter().map(|w| Entry::from(&w.tx)).collect();
    public_values(old_root, new_root, fees, list_digest(&Hasher::new(), &list))
}

/// Two and three transfers share a 2,048-row trace, which has room for three.
/// Before the slots were laid out by height, their preprocessed traces
/// differed in the padding and in the row that reached the new root.
#[test]
fn the_preprocessed_trace_depends_on_the_height_alone() {
    let two = TransferAir::new(2);
    let three = TransferAir::new(3);
    assert_eq!(two.height(), 2_048);
    assert_eq!(three.height(), 2_048);
    assert_eq!(two.slots(), 3);
    assert_eq!(
        two.preprocessed_trace().unwrap().values,
        TransferAir::with_height(2_048).preprocessed_trace().unwrap().values
    );
    assert_eq!(
        two.preprocessed_trace().unwrap().values,
        three.preprocessed_trace().unwrap().values
    );
}

/// The verifying key itself, which is what L1 would store.
#[test]
fn one_verifying_key_serves_every_batch_size_at_a_height() {
    let cfg = config(Fri::default());
    let key = |air: &TransferAir| {
        let (_, vk) = setup_preprocessed(&cfg, air, air.height().trailing_zeros() as usize)
            .unwrap()
            .unwrap();
        postcard::to_allocvec(&vk.commitment).unwrap()
    };
    assert_eq!(key(&TransferAir::new(2)), key(&TransferAir::new(3)));
    assert_ne!(
        key(&TransferAir::with_height(2_048)),
        key(&TransferAir::with_height(4_096)),
        "each height has its own"
    );
}

/// A batch of two proves at its own height with the third slot empty, and the
/// verifier needs nothing but the height to check it.
#[test]
fn a_batch_with_an_empty_slot_proves_against_the_height_key() {
    let (witnesses, old_root, new_root) = batch(2);
    let trace = generate_trace(&witnesses);
    assert_eq!(trace.height(), 2_048);
    let pv = public(old_root, new_root, &witnesses);

    let prover_air = TransferAir::new(witnesses.len());
    let verifier_air = TransferAir::with_height(2_048);
    let cfg = config(Fri::default());
    let (prover_data, _) = setup_preprocessed(&cfg, &prover_air, 11).unwrap().unwrap();
    let (_, vk) = setup_preprocessed(&cfg, &verifier_air, 11).unwrap().unwrap();
    let proof =
        prove_with_preprocessed(&cfg, &prover_air, trace, &pv, Some(&prover_data)).unwrap();
    verify_with_preprocessed(&cfg, &verifier_air, &proof, &pv, Some(&vk))
        .expect("a batch with an empty slot did not verify against the height's key");
}

/// An operator with more memory can prove the same batch at a larger height.
#[test]
fn a_batch_can_prove_at_a_larger_height() {
    let (witnesses, old_root, new_root) = batch(2);
    let trace = generate_trace_at(&witnesses, 8_192);
    assert_eq!(trace.height(), 8_192);
    let air = TransferAir::with_height(8_192);
    assert_eq!(air.slots(), 12);
    check_constraints(&air, &trace, &public(old_root, new_root, &witnesses));
}

#[test]
#[should_panic(expected = "do not fit")]
fn a_batch_too_large_for_the_height_is_refused() {
    let (witnesses, _, _) = batch(4);
    generate_trace_at(&witnesses, 2_048);
}

fn rejected(trace: p3_matrix::dense::RowMajorMatrix<F>, height: usize, pv: Vec<F>) -> bool {
    let air = TransferAir::with_height(height);
    std::panic::catch_unwind(move || check_constraints(&air, &trace, &pv)).is_err()
}

fn set_live(trace: &mut p3_matrix::dense::RowMajorMatrix<F>, rows: core::ops::Range<usize>, v: u32) {
    for row in rows {
        trace.values[row * WIDTH_COLS + LIVE] = F::from_u32(v);
    }
}

/// Switching the dummy slot on would let its transfer move the batch. It
/// cannot, because a live slot has to start from the batch's root and the
/// dummy starts from a tree of its own.
#[test]
fn the_dummy_slot_cannot_be_made_live() {
    let (witnesses, old_root, new_root) = batch(2);
    let mut trace = generate_trace(&witnesses);
    let pv = public(old_root, new_root, &witnesses);
    let slot = 2 * ROWS_PER_TRANSFER..3 * ROWS_PER_TRANSFER;
    set_live(&mut trace, slot, 1);
    assert!(rejected(trace, 2_048, pv), "the dummy slot went live");
}

/// A slot is live as a whole.
#[test]
fn a_slot_cannot_go_dead_halfway() {
    let (witnesses, old_root, new_root) = batch(3);
    let mut trace = generate_trace(&witnesses);
    let pv = public(old_root, new_root, &witnesses);
    let half = 2 * ROWS_PER_TRANSFER + ROWS_PER_TRANSFER / 2;
    set_live(&mut trace, half..3 * ROWS_PER_TRANSFER, 0);
    assert!(rejected(trace, 2_048, pv), "a slot changed mid-way");
}

/// A dead slot followed by a live one is refused, even when the public values
/// are set to what that trace actually reached. Two rules object here: the
/// ordering, and the third slot's link to a root the skipped second one never
/// produced. Neither the ordering nor anything else lets a dead slot move the
/// state; the ordering is there so a batch has one trace, not several.
#[test]
fn live_slots_come_first() {
    let (witnesses, old_root, _) = batch(3);
    let mut trace = generate_trace(&witnesses);
    let middle = ROWS_PER_TRANSFER..2 * ROWS_PER_TRANSFER;
    set_live(&mut trace, middle, 0);
    // Whatever the trace ends on, claim exactly that.
    let last = (trace.height() - 1) * WIDTH_COLS;
    let root_col = qbtc_l2_merkle_air::transfer::ROOT;
    let fees_col = qbtc_l2_merkle_air::transfer::FEES;
    let mut pv = old_root.to_vec();
    pv.extend_from_slice(&trace.values[last + root_col..last + root_col + 8]);
    pv.extend_from_slice(&trace.values[last + fees_col..last + fees_col + 2]);
    let list_col = qbtc_l2_merkle_air::transfer::LIST;
    pv.extend_from_slice(&trace.values[last + list_col..last + list_col + 8]);
    assert!(rejected(trace, 2_048, pv), "a dead slot came before a live one");
}

/// The first slot has to be live, so a batch cannot be all dummies.
#[test]
fn the_first_slot_is_live() {
    let (witnesses, old_root, new_root) = batch(1);
    let mut trace = generate_trace(&witnesses);
    assert_eq!(trace.height(), 1_024);
    set_live(&mut trace, 0..ROWS_PER_TRANSFER, 0);
    let mut pv = public(old_root, new_root, &witnesses);
    pv[8..16].copy_from_slice(&old_root);
    pv[16] = F::ZERO;
    pv[17] = F::ZERO;
    pv[18..].fill(F::ZERO);
    assert!(rejected(trace, 1_024, pv), "a batch with no live slot passed");
}
