//! Transfers that take money nobody gave.
//!
//! Each trace here is a complete forgery: every hash, path and signature is
//! right, and only the one rule under test stands in its way. All of them
//! passed before the circuit bounded both limbs of the sender's new balance and
//! of the transfer's own fields, and made the path consume the whole index.

use p3_air::check_constraints;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_mersenne_31::Mersenne31 as F;
use qbtc_l2_merkle_air::canonical::{alias_witness, split};
use qbtc_l2_merkle_air::perm;
use qbtc_l2_merkle_air::transfer::*;
use qbtc_l2_state::hash::{Digest, Hasher};
use qbtc_l2_state::keytree::Signer;
use qbtc_l2_state::state::{Account, StateTree, Transfer};
use qbtc_l2_state::wots::Wots;

const S: u32 = 12_345;
const R: u32 = 999_001;

type Trace = RowMajorMatrix<F>;

fn world(sender: u64, recipient: u64) -> (Hasher, Signer, StateTree) {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    let sk = Signer::new(&h, Wots::W4, core::array::from_fn(|i| F::from_usize(i + 1)), 1);
    let account = |balance, l2_auth_root, owner| Account {
        balance,
        leaf_counter: 0,
        l2_auth_root,
        l1_owner_pkh: [owner; 32],
    };
    tree.set(&h, S, account(sender, sk.root(), 7));
    tree.set(&h, R, account(recipient, [F::ONE; 8], 9));
    (h, sk, tree)
}

fn sign(w: &mut Witness, h: &Hasher, sk: &Signer, digest: &Digest) {
    let signed = sk.sign(h, digest, 0);
    w.signature = signed.signature;
    w.digits = signed.digits;
    w.key_siblings = signed.key_siblings;
    w.signature_public_key = signed.public_key;
}

fn pair(left: Digest, right: Digest) -> [F; 16] {
    [left, right].concat().try_into().unwrap()
}

/// Hash `state` on a row, whatever was there.
fn put(trace: &mut Trace, row: usize, state: [F; 16]) -> Digest {
    perm::fill(&mut trace.values[row * WIDTH_COLS..(row + 1) * WIDTH_COLS], PERM, state)
}

fn set(trace: &mut Trace, rows: core::ops::Range<usize>, col: usize, values: &[F]) {
    for row in rows {
        trace.values[row * WIDTH_COLS + col..][..values.len()].copy_from_slice(values);
    }
}

fn climb(h: &Hasher, id: u32, leaf: Digest, siblings: &[Digest]) -> Digest {
    siblings.iter().enumerate().fold(leaf, |d, (level, s)| {
        if id >> level & 1 == 0 { h.compress(d, *s) } else { h.compress(*s, d) }
    })
}

/// Walk one side of the sender's path over the trace.
fn climb_trace(t: &mut Trace, side: usize, id: u32, leaf: Digest, siblings: &[Digest]) -> Digest {
    let col = [OLD, NEW][side];
    let mut running = leaf;
    for (level, &sibling) in siblings.iter().enumerate() {
        let row = SENDER_BASE + 4 + 2 * level + side;
        set(t, row - 1..row + 1, col, &running);
        let state = if id >> level & 1 == 0 { pair(running, sibling) } else { pair(sibling, running) };
        running = put(t, row, state);
        set(t, row + 1..row + 3, col, &running);
    }
    running
}

/// Which rows and constraints object, or None if nothing does.
fn objection(trace: Trace, public: Vec<F>) -> Option<String> {
    let run = move || check_constraints(&TransferAir::new(1), &trace, &public);
    let error = std::panic::catch_unwind(run).err()?;
    let text = error.downcast_ref::<String>().cloned();
    Some(text.or_else(|| error.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default())
}

fn public(old: Digest, new: Digest, trace: &Trace) -> Vec<F> {
    let last = trace.values.len() - WIDTH_COLS;
    public_values(old, new, 0, trace.values[last + LIST..][..8].try_into().unwrap())
}

/// Row `n` of the range check, which starts on the sender's first.
fn range_row(n: usize) -> String {
    format!("row {}", SENDER_BASE + n - 1)
}

/// A sender with 1,000 satoshis pays out seven times 2^30. Its own balance
/// ends below zero, and the recipient's is good money.
#[test]
fn paying_more_than_the_balance_is_refused() {
    let (h, sk, tree) = world(1_000, 0);
    let old = tree.root();
    let tx = Transfer { sender_id: S, recipient_id: R, amount: 7 << 30, fee: 0, nonce: 0 };
    let sender_before = tree.account(S);
    let sender_after = Account { leaf_counter: 1, ..sender_before };
    let recipient_before = tree.account(R);
    let recipient_after = Account { balance: 7 << 30, ..recipient_before };

    // The leaf no account type can hold: a high limb of minus seven.
    let short = -F::from_u32(7);
    let mut fields = sender_after.to_elements();
    fields[1] = short;
    let leaf = h.hash_tree(&fields);

    let sender_siblings = tree.path(S);
    let mut recipient_siblings = tree.path(R);
    let meet = (S ^ R).ilog2() as usize;
    recipient_siblings[meet] = climb(&h, S, leaf, &sender_siblings[..meet]);
    let mid_root = climb(&h, S, leaf, &sender_siblings);
    let new = climb(&h, R, recipient_after.hash(&h), &recipient_siblings);

    let signed = sk.sign(&h, &tx.digest(&h), 0);
    let mut trace = generate_trace(&[Witness {
        tx,
        old_root: old,
        sender_before,
        sender_after,
        recipient_before,
        recipient_after,
        sender_siblings: sender_siblings.clone(),
        recipient_siblings,
        mid_root,
        signature: signed.signature,
        digits: signed.digits,
        key_siblings: signed.key_siblings,
        signature_public_key: signed.public_key,
    }]);
    set(&mut trace, 0..ROWS_PER_TRANSFER, SENDER_NEW + 1, &[short]);
    let first = put(&mut trace, SENDER_BASE + 1, fields[..16].try_into().unwrap());
    set(&mut trace, SENDER_BASE + 2..SENDER_BASE + 4, NEW, &first);
    let mut tail = [F::ZERO; 8];
    tail[..4].copy_from_slice(&fields[16..]);
    assert_eq!(put(&mut trace, SENDER_BASE + 3, pair(first, tail)), leaf);
    assert_eq!(climb_trace(&mut trace, 1, S, leaf, &sender_siblings), mid_root);

    let pv = public(old, new, &trace);
    let reason = objection(trace, pv).expect("the sender paid what it did not have");
    // After the 213 bits there were before, the sender's high limb.
    assert!(reason.contains(&range_row(213 + 21)), "{reason}");
}

/// A sender signs a payment of minus three times 2^30, and the recipient, who
/// signs nothing, pays it.
#[test]
fn a_negative_amount_is_refused() {
    let (h, sk, mut tree) = world(1_000, 5 << 30);
    let old = tree.root();
    let less = -F::from_u32(3);
    let placeholder = Transfer { sender_id: S, recipient_id: R, amount: 3 << 30, fee: 0, nonce: 0 };
    let mut fields = [F::ZERO; 16];
    fields[..7].copy_from_slice(&placeholder.to_elements());
    fields[3] = less;
    let digest = h.hash_tree(&fields[..7]);

    let siblings = tree.path(S);
    let before = [tree.account(S), tree.account(R)];
    let mut after = before;
    after[0].leaf_counter = 1;
    after[0].balance += 3 << 30;
    after[1].balance -= 3 << 30;
    tree.set(&h, S, after[0]);
    let mid_root = tree.root();
    let recipient_siblings = tree.path(R);
    tree.set(&h, R, after[1]);
    let mut w = Witness {
        tx: placeholder,
        old_root: old,
        sender_before: before[0],
        sender_after: after[0],
        recipient_before: before[1],
        recipient_after: after[1],
        sender_siblings: siblings,
        recipient_siblings,
        mid_root,
        signature: vec![],
        digits: vec![],
        key_siblings: vec![],
        signature_public_key: [F::ZERO; 8],
    };
    sign(&mut w, &h, &sk, &digest);
    let mut trace = generate_trace(&[w]);

    let all = 0..ROWS_PER_TRANSFER;
    set(&mut trace, all.clone(), AMOUNT + 1, &[less]);
    set(&mut trace, all.clone(), TOTAL + 1, &[less]);
    set(&mut trace, all, TXD, &digest);
    assert_eq!(put(&mut trace, DIGEST_ROW, fields), digest);
    for (element, &value) in digest.iter().enumerate() {
        let row = SIGNATURE_BASE + (element + 1) * SLOTS_PER_ELEMENT * ROWS_PER_CHAIN - 1;
        let (low, top) = split(value);
        assert_eq!(trace.values[row * WIDTH_COLS + BITACC], low);
        set(&mut trace, row..row + 1, MSG_TOP, &[top, alias_witness(low, top)]);
    }
    let entry = [fields[0], fields[1], fields[2], less, F::ZERO, F::ZERO, F::ZERO, F::ZERO];
    let list = put(&mut trace, FOLD_ROW, pair([F::ZERO; 8], entry));
    let height = trace.values.len() / WIDTH_COLS;
    set(&mut trace, ROWS_PER_TRANSFER..height, LIST, &list);

    let pv = public(old, tree.root(), &trace);
    let reason = objection(trace, pv).expect("the recipient was made to pay");
    assert!(reason.contains(&range_row(213 + 21 + 30 + 21)), "{reason}");
}

/// A transfer signed and published as one account's, taken from another. In
/// the field any index leaves a remainder after thirty bits, so the last level
/// has to leave none.
#[test]
fn a_transfer_moves_the_account_it_names() {
    let (h, sk, mut tree) = world(1_000, 0);
    let (old, before, siblings) = (tree.root(), tree.account(S), tree.path(S));
    let tx = Transfer { sender_id: S, recipient_id: R, amount: 5, fee: 0, nonce: 0 };
    let mut w = prepare(&mut tree, &h, &sk, &tx);
    let leaves = [before.hash(&h), w.sender_after.hash(&h)];
    w.tx.sender_id = S + 1;
    let digest = w.tx.digest(&h);
    sign(&mut w, &h, &sk, &digest);
    let mut trace = generate_trace(&[w]);

    let mut index = F::from_u32(S + 1);
    for level in 0..PATH_LEVELS {
        let bit = F::from_u32(S >> level & 1);
        let row = SENDER_BASE + 4 + 2 * level;
        set(&mut trace, row..row + 2, BIT, &[bit, index]);
        index = (index - bit).halve();
    }
    assert_ne!(index, F::ZERO, "the index has a remainder");
    set(&mut trace, RECIPIENT_BASE..RECIPIENT_BASE + 1, IDX, &[index]);
    for (side, leaf) in leaves.into_iter().enumerate() {
        let _ = climb_trace(&mut trace, side, S, leaf, &siblings);
    }
    let pv = public(old, tree.root(), &trace);
    let reason = objection(trace, pv).expect("one account signed and another paid");
    assert!(reason.contains(&format!("row {}", RECIPIENT_BASE - 1)), "{reason}");
}

/// The digest over the list starts empty, takes in exactly the transfer's own
/// fields, and is what the batch publishes.
#[test]
fn the_list_cannot_say_anything_else() {
    let (h, sk, mut tree) = world(1_000, 0);
    let old = tree.root();
    let tx = Transfer { sender_id: S, recipient_id: R, amount: 5, fee: 0, nonce: 0 };
    let w = prepare(&mut tree, &h, &sk, &tx);
    let new = tree.root();
    let honest = generate_trace(&[w]);
    let height = honest.values.len() / WIDTH_COLS;
    let fields = [S, R, 5, 0, 0, 0, 0, 0].map(F::from_u32);
    // A trace whose fold row reads `start` and `entry`, consistent after it.
    let folded = |start: Digest, shown: Digest, entry: [F; 8]| {
        let mut trace = Trace::new(honest.values.clone(), WIDTH_COLS);
        set(&mut trace, 0..ROWS_PER_TRANSFER, LIST, &start);
        let list = put(&mut trace, FOLD_ROW, pair(shown, entry));
        set(&mut trace, ROWS_PER_TRANSFER..height, LIST, &list);
        let pv = public(old, new, &trace);
        objection(trace, pv)
    };
    let (zero, other) = ([F::ZERO; 8], [F::ONE; 8]);
    assert_eq!(folded(zero, zero, fields), None);
    assert!(folded(other, other, fields).is_some(), "the list started with something in it");
    assert!(folded(zero, other, fields).is_some(), "the fold dropped what came before");
    for i in 0..8 {
        let mut entry = fields;
        entry[i] += F::ONE;
        assert!(folded(zero, zero, entry).is_some(), "element {i} is not the transfer's");
    }
    // The published digest, and the digest after the last transfer.
    let again = || Trace::new(honest.values.clone(), WIDTH_COLS);
    let pv = public(old, new, &honest);
    for i in 0..8 {
        let mut wrong = pv.clone();
        wrong[18 + i] += F::ONE;
        assert!(objection(again(), wrong).is_some(), "public element {i}");
    }
    let mut trace = again();
    set(&mut trace, height - 5..height, LIST, &other);
    let pv = public(old, new, &trace);
    assert!(objection(trace, pv).is_some(), "the digest changed after the last transfer");
}
