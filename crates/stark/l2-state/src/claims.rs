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
//! every id is below 2^30, no exit pays zero, and none has been claimed
//! before. Connecting the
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
//! A zero payout is refused because the dust limit on L1 is relay policy, not
//! consensus: every output a block creates goes into the node's unspent set,
//! in memory and on disk, so zero-value exits would let anyone fill both.
//!
//! The fee account, id 0, is not special. It is set to the operator's key at
//! rollup genesis and exits like any other account.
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
//! ## Storage: a bitmap paged on first claim
//!
//! A flat bit per id over the 2^30 space would be 128 MiB from the first
//! claim. Split into 4 KiB pages of 32,768 ids each and allocated only when an
//! id in the page is first claimed, the active footprint follows the ids
//! actually used. Registration is sequential, so a million accounts touch 31
//! pages, about 124 KiB, and the worst case is still bounded at the same
//! 128 MiB. A page whose last claim is undone by a reorg is freed, so the
//! stored pages depend only on which ids are claimed and not on the history
//! that got there.
//!
//! A sorted set of ids would be four bytes a claim plus per-key overhead, which
//! loses to the pages by about thirty times for sequential ids and only wins
//! when claims are scattered one or two per page.

use std::collections::BTreeMap;

/// Bits in an account id: the depth of the state tree.
pub const ID_BITS: u32 = 30;

/// Ids a page covers: 4 KiB of bits.
pub const PAGE_IDS: u32 = 4096 * 8;

/// Pages over the whole id space, the bound on what can ever be allocated.
pub const MAX_PAGES: u32 = (1 << ID_BITS) / PAGE_IDS;

const WORDS: usize = (PAGE_IDS / 64) as usize;

struct Page {
    bits: Box<[u64; WORDS]>,
    set: u32,
}

impl Page {
    fn new() -> Self {
        Self { bits: Box::new([0; WORDS]), set: 0 }
    }
}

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
    /// An exit that pays nothing.
    ZeroBalance(u32),
}

/// What a connected batch added, kept for a reorg.
#[derive(Debug, PartialEq, Eq)]
pub struct Undo(Vec<u32>);

/// The accounts paid since the freeze.
#[derive(Default)]
pub struct Claims {
    pages: BTreeMap<u32, Page>,
}

fn locate(id: u32) -> (u32, usize, u64) {
    let offset = id % PAGE_IDS;
    (id / PAGE_IDS, (offset / 64) as usize, 1u64 << (offset % 64))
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

    /// Ids claimed.
    pub fn len(&self) -> usize {
        self.pages.values().map(|p| p.set as usize).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.pages.is_empty()
    }

    /// Pages allocated, and so the storage in use, at 4 KiB each.
    pub fn pages(&self) -> usize {
        self.pages.len()
    }

    pub fn is_claimed(&self, id: u32) -> bool {
        let (page, word, mask) = locate(id);
        self.pages.get(&page).is_some_and(|p| p.bits[word] & mask != 0)
    }

    /// The full validity check for a batch against what has been paid.
    pub fn check(&self, ids: &[u32]) -> Result<(), Reject> {
        check_shape(ids)?;
        match ids.iter().find(|&&id| self.is_claimed(id)) {
            Some(&id) => Err(Reject::AlreadyClaimed(id)),
            None => Ok(()),
        }
    }

    /// The full check on a batch as L1 reads it: each exit's id and the
    /// balance its record pays.
    pub fn check_exits(&self, exits: &[(u32, u64)]) -> Result<(), Reject> {
        let ids: Vec<u32> = exits.iter().map(|&(id, _)| id).collect();
        check_shape(&ids)?;
        if let Some(&(id, _)) = exits.iter().find(|&&(_, balance)| balance == 0) {
            return Err(Reject::ZeroBalance(id));
        }
        self.check(&ids)
    }

    /// [`connect`](Self::connect) for a batch as L1 reads it.
    pub fn connect_exits(&mut self, exits: &[(u32, u64)]) -> Result<Undo, Reject> {
        self.check_exits(exits)?;
        let ids: Vec<u32> = exits.iter().map(|&(id, _)| id).collect();
        self.connect(&ids)
    }

    /// Mark a valid batch paid, as connecting its block does.
    pub fn connect(&mut self, ids: &[u32]) -> Result<Undo, Reject> {
        self.check(ids)?;
        for &id in ids {
            let (page, word, mask) = locate(id);
            let p = self.pages.entry(page).or_insert_with(Page::new);
            p.bits[word] |= mask;
            p.set += 1;
        }
        Ok(Undo(ids.to_vec()))
    }

    /// Unmark a batch, as disconnecting its block does. Blocks disconnect in
    /// reverse order, so every id here was added by this batch and is still
    /// present.
    pub fn disconnect(&mut self, undo: Undo) {
        for id in undo.0 {
            let (page, word, mask) = locate(id);
            let p = self.pages.get_mut(&page).expect("undo for a page never allocated");
            debug_assert!(p.bits[word] & mask != 0, "undo for an id that was not claimed");
            p.bits[word] &= !mask;
            p.set -= 1;
            if p.set == 0 {
                self.pages.remove(&page);
            }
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

    /// Sequential registration keeps the footprint to the pages the ids span.
    #[test]
    fn a_million_sequential_claims_take_thirty_one_pages() {
        let mut c = Claims::new();
        let ids: Vec<u32> = (0..1_000_000).collect();
        for chunk in ids.chunks(1_927) {
            c.connect(chunk).unwrap();
        }
        assert_eq!(c.len(), 1_000_000);
        assert_eq!(c.pages(), 31, "ceil(1,000,000 / 32,768)");
        assert_eq!(MAX_PAGES, 32_768, "the worst case, 128 MiB");
    }

    /// Ids on both sides of a page edge land in different pages and both stick.
    #[test]
    fn page_edges_are_exact() {
        let mut c = Claims::new();
        let edge = PAGE_IDS;
        c.connect(&[edge - 1, edge, (1 << ID_BITS) - 1]).unwrap();
        assert_eq!(c.pages(), 3);
        for id in [edge - 1, edge, (1 << ID_BITS) - 1] {
            assert!(c.is_claimed(id), "{id}");
        }
        for id in [edge - 2, edge + 1, 0] {
            assert!(!c.is_claimed(id), "{id}");
        }
    }

    /// A reorg that undoes a page's only claims frees the page, so storage
    /// depends on what is claimed and not on how it got there.
    #[test]
    fn a_reorg_frees_a_page_it_emptied() {
        let mut c = Claims::new();
        c.connect(&[1]).unwrap();
        let far = c.connect(&[5 * PAGE_IDS + 3]).unwrap();
        assert_eq!(c.pages(), 2);
        c.disconnect(far);
        assert_eq!(c.pages(), 1);
    }

    #[test]
    fn a_zero_payout_is_refused() {
        let mut c = Claims::new();
        assert_eq!(c.check_exits(&[(3, 10), (8, 0)]), Err(Reject::ZeroBalance(8)));
        assert_eq!(c.connect_exits(&[(3, 10), (8, 0)]), Err(Reject::ZeroBalance(8)));
        assert!(c.is_empty(), "a refused batch marks nothing");
        c.connect_exits(&[(3, 10), (8, 1)]).unwrap();
        assert_eq!(c.len(), 2);
    }

    /// The fee account exits like any other, once.
    #[test]
    fn the_fee_account_is_not_special() {
        let mut c = Claims::new();
        c.connect_exits(&[(0, 500), (1, 7)]).unwrap();
        assert_eq!(c.check_exits(&[(0, 500)]), Err(Reject::AlreadyClaimed(0)));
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
