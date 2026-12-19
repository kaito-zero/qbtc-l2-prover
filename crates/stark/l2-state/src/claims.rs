//! What L1 has to remember once the L2 is frozen: which accounts have been paid.
//!
//! This is a reference for the consensus rule, not code that runs in the node.
//! It is here so the rule has tests before it is written in C++.
//!
//! ## Scope
//!
//! Only the frozen exodus. While batches are still being proven, a live forced
//! exit is cancelled or settled by the account's counter: once a batch moves
//! the counter past the snapshot the request carried, the request is spent.
//! After the freeze no batch will ever move a counter again, so the state root
//! is fixed for good and "this account has been paid" becomes a permanent fact
//! that L1 has to keep itself.
//!
//! ## The rule
//!
//! An exit batch is valid only if its account ids are strictly increasing,
//! every id is below 2^30, and none has been claimed before. Connecting the
//! block marks the ids claimed; disconnecting it in a reorg unmarks them.
//!
//! Strictly increasing does two jobs at once. It rules out a duplicate inside
//! a batch, and it lets the check against the claimed set and the mempool
//! conflict test run as a merge of two sorted lists rather than a hash lookup
//! per id.
//!
//! The range check is not optional. The circuit pins the index to thirty bits,
//! but the list L1 reads carries a u32, and a u32 at or above the Mersenne31
//! modulus becomes the same field element as a small one: 5 and 2^31 + 4 are
//! the same leaf. Keyed by the raw u32, the claimed set would see two accounts
//! where the proof sees one, and the second would be paid again.
//!
//! ## Why a race between aggregators steals nothing
//!
//! Anyone can prove a batch for any accounts, because the record binds each
//! payout to the owner's public key hash. Two aggregators whose batches
//! overlap conflict like two spends of one coin, and only one gets mined, but
//! either way the owners are paid to their own keys. The loser re-proves
//! without the overlap. A griefer can cost an aggregator a re-prove; they
//! cannot redirect a payout.
//!
//! ## Size
//!
//! Four bytes an account claimed, plus whatever the node's database adds per
//! key. A million accounts is 4 MB of ids. A dense bitmap over the 2^30 id
//! space would be 128 MiB from the first claim, so the set wins until most of
//! the id space is in use, which a depth-30 tree with sequential registration
//! will not reach.

use std::collections::BTreeSet;

/// Bits in an account id: the depth of the state tree.
pub const ID_BITS: u32 = 30;

/// Why L1 refuses an exit batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// A batch with no exits.
    Empty,
    /// An id at or above 2^30, which would alias a smaller one in the field.
    OutOfRange(u32),
    /// Ids not strictly increasing, which includes a repeat.
    NotIncreasing { at: usize },
    /// An id that an earlier batch already paid.
    AlreadyClaimed(u32),
}

/// What a connected batch added, kept for a reorg.
#[derive(Debug, PartialEq, Eq)]
pub struct Undo(Vec<u32>);

/// The accounts paid since the freeze.
#[derive(Default, Debug)]
pub struct Claims {
    claimed: BTreeSet<u32>,
}

/// The checks that need nothing but the batch: run them before any lookup.
pub fn check_shape(ids: &[u32]) -> Result<(), Reject> {
    if ids.is_empty() {
        return Err(Reject::Empty);
    }
    for (n, &id) in ids.iter().enumerate() {
        if id >> ID_BITS != 0 {
            return Err(Reject::OutOfRange(id));
        }
        if n > 0 && ids[n - 1] >= id {
            return Err(Reject::NotIncreasing { at: n });
        }
    }
    Ok(())
}

/// Whether two well formed batches share an account, which makes them
/// conflict in the mempool. A merge of two sorted lists.
pub fn conflict(a: &[u32], b: &[u32]) -> Option<u32> {
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            core::cmp::Ordering::Less => i += 1,
            core::cmp::Ordering::Greater => j += 1,
            core::cmp::Ordering::Equal => return Some(a[i]),
        }
    }
    None
}

impl Claims {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.claimed.len()
    }

    pub fn is_empty(&self) -> bool {
        self.claimed.is_empty()
    }

    pub fn is_claimed(&self, id: u32) -> bool {
        self.claimed.contains(&id)
    }

    /// The full validity check for a batch against what has been paid.
    pub fn check(&self, ids: &[u32]) -> Result<(), Reject> {
        check_shape(ids)?;
        match ids.iter().find(|id| self.claimed.contains(id)) {
            Some(&id) => Err(Reject::AlreadyClaimed(id)),
            None => Ok(()),
        }
    }

    /// Mark a valid batch paid, as connecting its block does.
    pub fn connect(&mut self, ids: &[u32]) -> Result<Undo, Reject> {
        self.check(ids)?;
        self.claimed.extend(ids.iter().copied());
        Ok(Undo(ids.to_vec()))
    }

    /// Unmark a batch, as disconnecting its block does. Blocks disconnect in
    /// reverse order, so every id here was added by this batch and is still
    /// present.
    pub fn disconnect(&mut self, undo: Undo) {
        for id in undo.0 {
            let removed = self.claimed.remove(&id);
            debug_assert!(removed, "undo for an id that was not claimed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_mersenne_31::Mersenne31 as F;
    use p3_field::PrimeCharacteristicRing;

    #[test]
    fn a_batch_pays_once() {
        let mut c = Claims::new();
        c.connect(&[3, 9, 40]).unwrap();
        assert_eq!(c.check(&[1, 9]), Err(Reject::AlreadyClaimed(9)));
        assert_eq!(c.check(&[1, 2]), Ok(()));
    }

    #[test]
    fn a_repeat_inside_a_batch_is_refused() {
        assert_eq!(check_shape(&[4, 4]), Err(Reject::NotIncreasing { at: 1 }));
        assert_eq!(check_shape(&[4, 2]), Err(Reject::NotIncreasing { at: 1 }));
        assert_eq!(check_shape(&[]), Err(Reject::Empty));
    }

    /// The alias the range check exists for. Without it, id 5 and the u32
    /// that wraps onto 5 are two keys for one leaf.
    #[test]
    fn an_id_that_wraps_in_the_field_is_refused() {
        let p = (1u32 << 31) - 1;
        assert_eq!(F::from_u32(5), F::from_u32(p + 5), "the alias is real");

        let mut c = Claims::new();
        c.connect(&[5]).unwrap();
        assert_eq!(c.check(&[p + 5]), Err(Reject::OutOfRange(p + 5)));
        assert_eq!(check_shape(&[1 << ID_BITS]), Err(Reject::OutOfRange(1 << ID_BITS)));
        assert_eq!(check_shape(&[(1 << ID_BITS) - 1]), Ok(()));
    }

    #[test]
    fn a_reorg_gives_the_claims_back() {
        let mut c = Claims::new();
        let first = c.connect(&[1, 2]).unwrap();
        let second = c.connect(&[3]).unwrap();
        c.disconnect(second);
        assert!(!c.is_claimed(3));
        assert!(c.is_claimed(2));
        c.disconnect(first);
        assert!(c.is_empty());
        // And the same accounts can be paid on the new branch.
        c.connect(&[1, 2, 3]).unwrap();
        assert_eq!(c.len(), 3);
    }

    /// A refused batch leaves nothing behind.
    #[test]
    fn a_refused_batch_marks_nothing() {
        let mut c = Claims::new();
        c.connect(&[7]).unwrap();
        assert_eq!(c.connect(&[2, 7, 11]), Err(Reject::AlreadyClaimed(7)));
        assert!(!c.is_claimed(2));
        assert!(!c.is_claimed(11));
    }

    #[test]
    fn overlapping_batches_conflict() {
        assert_eq!(conflict(&[1, 5, 9], &[2, 5, 10]), Some(5));
        assert_eq!(conflict(&[1, 5, 9], &[2, 6, 10]), None);
        assert_eq!(conflict(&[], &[1]), None);
    }

    /// The merge agrees with the obvious quadratic check on random batches.
    #[test]
    fn the_merge_agrees_with_brute_force() {
        let mut seed = 0x9e37_79b9_u32;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed % 200
        };
        for _ in 0..500 {
            let mut a: Vec<u32> = (0..12).map(|_| next()).collect();
            let mut b: Vec<u32> = (0..12).map(|_| next()).collect();
            a.sort();
            a.dedup();
            b.sort();
            b.dedup();
            let brute = a.iter().any(|x| b.contains(x));
            assert_eq!(conflict(&a, &b).is_some(), brute);
        }
    }
}
