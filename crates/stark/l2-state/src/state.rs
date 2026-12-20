//! The L2 account tree and the transfer that moves it, to the spec agreed for
//! phase 2.
//!
//! State tree: a binary Poseidon2 Merkle tree over Mersenne31, keyed by a u32
//! account id, with an eight-element root. Sparse, so an empty subtree costs
//! nothing to store and the depth can be 20 or 24 without materialising a
//! million leaves.

use std::collections::HashMap;

use p3_field::PrimeCharacteristicRing;
use p3_mersenne_31::Mersenne31 as F;

use crate::hash::{DIGEST_ELEMS, Digest, Hasher};
use crate::limbs::{AMOUNT_LIMBS, MAX_MONEY, PKH_LIMBS, to_limbs};

/// Elements in one account leaf before hashing.
pub const LEAF_ELEMS: usize = AMOUNT_LIMBS + 1 + DIGEST_ELEMS + PKH_LIMBS;

/// One account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Account {
    /// Smallest units. Bounded by `MAX_MONEY`, so 51 bits, so two limbs.
    pub balance: u64,
    /// Index of the next unused WOTS+ leaf. The circuit requires a transfer's
    /// nonce to equal it, which is what makes a reused one-time key produce an
    /// unsatisfiable trace instead of a forgeable signature.
    pub leaf_counter: u32,
    /// Root of this account's tree of WOTS+ public keys.
    pub l2_auth_root: Digest,
    /// Hash of the L1 ML-DSA-65 public key that owns this account. Carried
    /// through transfers untouched; checked on deposits and exits.
    pub l1_owner_pkh: [u8; 32],
}

impl Account {
    pub fn empty() -> Self {
        Self {
            balance: 0,
            leaf_counter: 0,
            l2_auth_root: [F::ZERO; DIGEST_ELEMS],
            l1_owner_pkh: [0u8; 32],
        }
    }

    /// Flatten into field elements, in the order the AIR will read them.
    pub fn to_elements(&self) -> [F; LEAF_ELEMS] {
        let mut out = [F::ZERO; LEAF_ELEMS];
        let mut i = 0;
        for limb in to_limbs::<AMOUNT_LIMBS>(self.balance) {
            out[i] = limb;
            i += 1;
        }
        out[i] = F::from_u32(self.leaf_counter);
        i += 1;
        out[i..i + DIGEST_ELEMS].copy_from_slice(&self.l2_auth_root);
        i += DIGEST_ELEMS;
        out[i..].copy_from_slice(&crate::limbs::pkh_to_limbs(&self.l1_owner_pkh));
        out
    }

    /// The leaf digest.
    ///
    /// Built from the width-16 compression rather than the width-24 sponge:
    /// twenty elements are three chunks and so two compressions, which is what
    /// the sponge costs too, but at 300 trace columns against 452. With the
    /// WOTS+ chains and the Merkle paths already width 16, this is the last
    /// hash in the circuit, so one AIR can host all of it.
    pub fn hash(&self, h: &Hasher) -> Digest {
        h.hash_tree(&self.to_elements())
    }
}

/// A sparse binary Merkle tree. Levels count up from the leaves: level 0 holds
/// leaf hashes, level `depth` holds the root.
pub struct StateTree {
    pub depth: u32,
    /// Hash of an empty subtree, indexed by level.
    empty: Vec<Digest>,
    /// Non-empty nodes, keyed by (level, index).
    nodes: HashMap<(u32, u64), Digest>,
    accounts: HashMap<u32, Account>,
}

impl StateTree {
    /// Build an empty tree. `depth` 20 holds about a million accounts, 24 about
    /// sixteen million; the auth path costs one permutation per level per
    /// account touched, so the depth is a direct cost.
    pub fn new(h: &Hasher, depth: u32) -> Self {
        assert!((1..=32).contains(&depth));
        let mut empty = Vec::with_capacity(depth as usize + 1);
        empty.push(Account::empty().hash(h));
        for level in 1..=depth as usize {
            let below = empty[level - 1];
            empty.push(h.compress(below, below));
        }
        Self {
            depth,
            empty,
            nodes: HashMap::new(),
            accounts: HashMap::new(),
        }
    }

    /// Largest account id this depth can address.
    pub fn capacity(&self) -> u64 {
        1u64 << self.depth
    }

    fn node(&self, level: u32, index: u64) -> Digest {
        *self
            .nodes
            .get(&(level, index))
            .unwrap_or(&self.empty[level as usize])
    }

    pub fn root(&self) -> Digest {
        self.node(self.depth, 0)
    }

    pub fn account(&self, id: u32) -> Account {
        self.accounts.get(&id).cloned().unwrap_or_else(Account::empty)
    }

    /// Sibling hashes from the leaf up to the root.
    pub fn path(&self, id: u32) -> Vec<Digest> {
        assert!((id as u64) < self.capacity(), "account id outside the tree");
        (0..self.depth)
            .map(|level| self.node(level, (id as u64 >> level) ^ 1))
            .collect()
    }

    /// Write an account and rehash the path to the root.
    pub fn set(&mut self, h: &Hasher, id: u32, account: Account) {
        assert!((id as u64) < self.capacity(), "account id outside the tree");
        assert!(account.balance <= MAX_MONEY, "balance above the total supply");
        let mut index = id as u64;
        let mut digest = account.hash(h);
        self.accounts.insert(id, account);
        self.nodes.insert((0, index), digest);
        for level in 0..self.depth {
            let sibling = self.node(level, index ^ 1);
            digest = if index & 1 == 0 {
                h.compress(digest, sibling)
            } else {
                h.compress(sibling, digest)
            };
            index >>= 1;
            self.nodes.insert((level + 1, index), digest);
        }
    }

    /// Recompute a root from a leaf and its path, the way the AIR will.
    pub fn root_from_path(h: &Hasher, id: u32, leaf: Digest, path: &[Digest]) -> Digest {
        let mut index = id as u64;
        let mut digest = leaf;
        for sibling in path {
            digest = if index & 1 == 0 {
                h.compress(digest, *sibling)
            } else {
                h.compress(*sibling, digest)
            };
            index >>= 1;
        }
        digest
    }
}

/// One L2 transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    pub sender_id: u32,
    pub recipient_id: u32,
    pub amount: u64,
    pub fee: u64,
    /// Must equal the sender's `leaf_counter`.
    pub nonce: u32,
}

impl Transfer {
    /// The field elements a signature commits to.
    pub fn to_elements(&self) -> Vec<F> {
        let mut out = Vec::with_capacity(2 + 2 * AMOUNT_LIMBS + 1);
        out.push(F::from_u32(self.sender_id));
        out.push(F::from_u32(self.recipient_id));
        out.extend(to_limbs::<AMOUNT_LIMBS>(self.amount));
        out.extend(to_limbs::<AMOUNT_LIMBS>(self.fee));
        out.push(F::from_u32(self.nonce));
        out
    }

    /// What the sender signs.
    pub fn digest(&self, h: &Hasher) -> Digest {
        h.hash_tree(&self.to_elements())
    }
}

/// Why a transfer was refused. Each of these is a constraint the AIR has to
/// enforce, so the list is also a checklist for the circuit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// `nonce != sender.leaf_counter`: a replayed or skipped one-time key.
    NonceMismatch,
    /// The sender cannot cover amount plus fee.
    InsufficientBalance,
    /// Sender and recipient are the same account.
    SelfTransfer,
    /// An id lies outside the tree's depth.
    IdOutOfRange,
    /// A balance would exceed the total supply.
    BalanceOverflow,
    /// The sender has used every WOTS+ leaf it owns.
    KeysExhausted,
}

/// Where fees go.
///
/// Jack settled this: the fee is not credited per transfer but accumulated
/// across a batch and credited once, so that a batch conserves value exactly
/// without paying for a third account update every transfer. So
/// [`apply_transfer`] returns the fee it took rather than moving it, and
/// [`apply_batch`] adds them up. The circuit publishes that total, and
/// crediting this account from it is a protocol step outside the batch, not
/// yet written on either side.
pub const FEE_ACCOUNT: u32 = 0;

/// Why a rollup genesis is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GenesisError {
    /// The operator's L1 key hash is all zeros. L1 checks that a spend's
    /// public key hashes to the output's key hash, and nothing hashes to
    /// zeros, so fees exited to that account could never be spent.
    ZeroOwner,
}

/// The state at rollup genesis: an empty tree with the fee account set to the
/// configured operator. The same leaf goes into the genesis data availability,
/// so the escape hatch can rebuild it from L1 alone.
///
/// Leaf 0 is otherwise an ordinary account. After a freeze it exits like any
/// other, to this key hash, if its balance is above zero; the verifier and the
/// claimed-id bitmap have no special case for it.
pub fn rollup_genesis(
    h: &Hasher,
    depth: u32,
    operator_pkh: [u8; 32],
    operator_auth_root: Digest,
) -> Result<StateTree, GenesisError> {
    if operator_pkh == [0u8; 32] {
        return Err(GenesisError::ZeroOwner);
    }
    let mut tree = StateTree::new(h, depth);
    let mut fee = Account::empty();
    fee.l1_owner_pkh = operator_pkh;
    fee.l2_auth_root = operator_auth_root;
    tree.set(h, FEE_ACCOUNT, fee);
    Ok(tree)
}

/// Apply a batch and return the fees it accrued, which is what the circuit
/// publishes.
///
/// Stops at the first transfer that cannot be applied, leaving the tree where
/// that transfer found it: a batch is built from transfers already known to
/// apply, so this is a caller's error rather than a state to recover from.
pub fn apply_batch(
    h: &Hasher,
    tree: &mut StateTree,
    txs: &[Transfer],
    key_tree_depth: u32,
) -> Result<u64, Invalid> {
    let mut fees = 0u64;
    for tx in txs {
        fees = fees
            .checked_add(apply_transfer(h, tree, tx, key_tree_depth)?)
            .ok_or(Invalid::BalanceOverflow)?;
    }
    Ok(fees)
}

/// Apply a transfer and return the fee it took, or say why it cannot be
/// applied.
///
/// `key_tree_depth` bounds how many times an account may ever sign.
pub fn apply_transfer(
    h: &Hasher,
    tree: &mut StateTree,
    tx: &Transfer,
    key_tree_depth: u32,
) -> Result<u64, Invalid> {
    if (tx.sender_id as u64) >= tree.capacity() || (tx.recipient_id as u64) >= tree.capacity() {
        return Err(Invalid::IdOutOfRange);
    }
    if tx.sender_id == tx.recipient_id {
        return Err(Invalid::SelfTransfer);
    }

    let mut sender = tree.account(tx.sender_id);
    if tx.nonce != sender.leaf_counter {
        return Err(Invalid::NonceMismatch);
    }
    if (sender.leaf_counter as u64) >= 1u64 << key_tree_depth {
        return Err(Invalid::KeysExhausted);
    }
    let total = tx.amount.checked_add(tx.fee).ok_or(Invalid::BalanceOverflow)?;
    if sender.balance < total {
        return Err(Invalid::InsufficientBalance);
    }

    let mut recipient = tree.account(tx.recipient_id);
    if recipient.balance + tx.amount > MAX_MONEY {
        return Err(Invalid::BalanceOverflow);
    }

    sender.balance -= total;
    sender.leaf_counter += 1;
    recipient.balance += tx.amount;

    tree.set(h, tx.sender_id, sender);
    tree.set(h, tx.recipient_id, recipient);
    Ok(tx.fee)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn funded(h: &Hasher, depth: u32) -> StateTree {
        let mut tree = StateTree::new(h, depth);
        let mut a = Account::empty();
        a.balance = 1_000_000;
        a.l1_owner_pkh = [7u8; 32];
        tree.set(h, 1, a);
        tree
    }

    #[test]
    fn leaf_is_twenty_elements_so_two_permutations() {
        assert_eq!(LEAF_ELEMS, 20);
        let h = Hasher::new();
        h.reset();
        Account::empty().hash(&h);
        let counts = h.counts();
        assert_eq!(counts.compress, 2, "three chunks of eight, so two compressions");
        assert_eq!(counts.sponge, 0, "nothing in the circuit may use the wider permutation");
    }

    /// Everything a transfer hashes has to be the width-16 compression, or an
    /// AIR proving a transfer would carry a second set of permutation columns
    /// on every row for the sake of a handful of them.
    #[test]
    fn nothing_a_transfer_hashes_uses_the_wider_permutation() {
        let h = Hasher::new();
        let mut tree = StateTree::new(&h, 30);
        let mut from = Account::empty();
        from.balance = 10_000;
        tree.set(&h, 1, from);
        tree.set(&h, 2, Account::empty());
        h.reset();
        let transfer = Transfer {
            sender_id: 1,
            recipient_id: 2,
            amount: 100,
            fee: 1,
            nonce: 0,
        };
        transfer.digest(&h);
        apply_transfer(&h, &mut tree, &transfer, 20).expect("the transfer applies");
        assert_eq!(h.counts().sponge, 0, "a transfer reached the wider permutation");
    }

    #[test]
    fn a_path_rebuilds_the_root() {
        let h = Hasher::new();
        let tree = funded(&h, 8);
        let leaf = tree.account(1).hash(&h);
        let path = tree.path(1);
        assert_eq!(StateTree::root_from_path(&h, 1, leaf, &path), tree.root());
    }

    #[test]
    fn an_empty_tree_has_a_defined_root_at_every_depth() {
        let h = Hasher::new();
        for depth in [1u32, 8, 20, 24] {
            let tree = StateTree::new(&h, depth);
            let leaf = Account::empty().hash(&h);
            assert_eq!(
                StateTree::root_from_path(&h, 0, leaf, &tree.path(0)),
                tree.root(),
                "depth {depth}"
            );
        }
    }

    #[test]
    fn a_transfer_moves_the_balance_and_the_root() {
        let h = Hasher::new();
        let mut tree = funded(&h, 8);
        let before = tree.root();
        let tx = Transfer { sender_id: 1, recipient_id: 2, amount: 1000, fee: 7, nonce: 0 };
        let fee = apply_transfer(&h, &mut tree, &tx, 20).unwrap();

        assert_eq!(tree.account(1).balance, 1_000_000 - 1007);
        assert_eq!(tree.account(2).balance, 1000);
        assert_eq!(fee, 7, "the fee is handed back, not moved");
        assert_eq!(
            tree.account(FEE_ACCOUNT).balance,
            0,
            "a transfer must not touch the fee account; a batch credits it once"
        );
        assert_eq!(tree.account(1).leaf_counter, 1);
        assert_ne!(tree.root(), before);
    }

    /// A batch moves value and sets aside the fees, and the two together are
    /// what conserves. The circuit publishes the same total, so L1 can check
    /// that the balances fell by exactly what the batch claims to have taken.
    #[test]
    fn a_batch_conserves_value_once_the_fees_are_counted() {
        let h = Hasher::new();
        let mut tree = funded(&h, 8);
        let total = |t: &StateTree| -> u64 { (0..8).map(|i| t.account(i).balance).sum() };
        let before = total(&tree);
        let txs: Vec<_> = (0..5)
            .map(|nonce| Transfer {
                sender_id: 1,
                recipient_id: 3,
                amount: 100,
                fee: 3,
                nonce,
            })
            .collect();
        let fees = apply_batch(&h, &mut tree, &txs, 20).unwrap();
        assert_eq!(fees, 15);
        assert_eq!(
            total(&tree) + fees,
            before,
            "a batch must not create or destroy value"
        );
    }

    /// And a batch stops where a transfer fails, rather than reporting fees
    /// for work it did not do.
    #[test]
    fn a_batch_stops_at_a_transfer_that_cannot_apply() {
        let h = Hasher::new();
        let mut tree = funded(&h, 8);
        let good = Transfer { sender_id: 1, recipient_id: 3, amount: 100, fee: 3, nonce: 0 };
        let bad = Transfer { sender_id: 1, recipient_id: 3, amount: 100, fee: 3, nonce: 9 };
        assert_eq!(
            apply_batch(&h, &mut tree, &[good, bad], 20),
            Err(Invalid::NonceMismatch)
        );
        assert_eq!(tree.account(3).balance, 100, "the good one stands");
    }

    #[test]
    fn a_replayed_nonce_is_refused() {
        let h = Hasher::new();
        let mut tree = funded(&h, 8);
        let tx = Transfer { sender_id: 1, recipient_id: 2, amount: 10, fee: 0, nonce: 0 };
        apply_transfer(&h, &mut tree, &tx, 20).unwrap();
        // The same nonce is exactly the case that would reuse a WOTS+ leaf.
        assert_eq!(
            apply_transfer(&h, &mut tree, &tx, 20),
            Err(Invalid::NonceMismatch)
        );
    }

    #[test]
    fn spending_more_than_the_balance_is_refused() {
        let h = Hasher::new();
        let mut tree = funded(&h, 8);
        let tx = Transfer { sender_id: 1, recipient_id: 2, amount: 1_000_000, fee: 1, nonce: 0 };
        assert_eq!(
            apply_transfer(&h, &mut tree, &tx, 20),
            Err(Invalid::InsufficientBalance),
            "the fee has to be covered too"
        );
    }

    #[test]
    fn an_account_cannot_outlive_its_key_tree() {
        let h = Hasher::new();
        let mut tree = funded(&h, 8);
        let mut a = tree.account(1);
        a.leaf_counter = 4;
        tree.set(&h, 1, a);
        let tx = Transfer { sender_id: 1, recipient_id: 2, amount: 1, fee: 0, nonce: 4 };
        assert_eq!(
            apply_transfer(&h, &mut tree, &tx, 2),
            Err(Invalid::KeysExhausted)
        );
    }

    #[test]
    fn ids_outside_the_tree_are_refused() {
        let h = Hasher::new();
        let mut tree = funded(&h, 8);
        let tx = Transfer { sender_id: 1, recipient_id: 256, amount: 1, fee: 0, nonce: 0 };
        assert_eq!(apply_transfer(&h, &mut tree, &tx, 20), Err(Invalid::IdOutOfRange));
    }

    #[test]
    fn a_self_transfer_is_refused() {
        let h = Hasher::new();
        let mut tree = funded(&h, 8);
        let tx = Transfer { sender_id: 1, recipient_id: 1, amount: 1, fee: 0, nonce: 0 };
        assert_eq!(apply_transfer(&h, &mut tree, &tx, 20), Err(Invalid::SelfTransfer));
    }

    #[test]
    fn genesis_sets_the_fee_account_to_the_operator() {
        let h = Hasher::new();
        let root = [F::from_u32(9); DIGEST_ELEMS];
        let tree = rollup_genesis(&h, 30, [3u8; 32], root).unwrap();
        let fee = tree.account(FEE_ACCOUNT);
        assert_eq!(fee.l1_owner_pkh, [3u8; 32]);
        assert_eq!(fee.l2_auth_root, root);
        assert_eq!(fee.balance, 0);
    }

    #[test]
    fn genesis_refuses_an_all_zero_owner() {
        let h = Hasher::new();
        let root = [F::from_u32(9); DIGEST_ELEMS];
        assert_eq!(rollup_genesis(&h, 30, [0u8; 32], root).err(), Some(GenesisError::ZeroOwner));
    }
}