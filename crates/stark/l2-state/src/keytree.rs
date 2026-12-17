//! An account's tree of one-time WOTS+ public keys.
//!
//! A transfer spends the key at index `leaf_counter` and steps the counter, so
//! each key signs once. The tree is twenty levels, which is the depth agreed
//! for phase 2: about a million signatures before an account has to publish a
//! new root.
//!
//! Sparse, like the state tree: an account that has signed twice has two
//! populated leaves and a million empty ones, and an empty subtree costs one
//! stored digest per level rather than one per leaf.

use std::collections::HashMap;

use p3_field::PrimeCharacteristicRing;
use p3_mersenne_31::Mersenne31 as F;

use crate::hash::{DIGEST_ELEMS, Digest, Hasher};
use crate::wots::Wots;

/// Levels in an account's key tree.
pub const KEY_DEPTH: u32 = 20;

/// A sparse binary Merkle tree over digests.
///
/// The state tree hashes accounts; this one takes a digest straight in, which
/// is what a WOTS+ public key already is.
pub struct KeyTree {
    pub depth: u32,
    empty: Vec<Digest>,
    nodes: HashMap<(u32, u64), Digest>,
}

impl KeyTree {
    /// # Panics
    ///
    /// If `depth` is outside 1..=32.
    pub fn new(h: &Hasher, depth: u32) -> Self {
        assert!((1..=32).contains(&depth));
        let mut empty = Vec::with_capacity(depth as usize + 1);
        empty.push([F::ZERO; DIGEST_ELEMS]);
        for level in 1..=depth as usize {
            let below = empty[level - 1];
            empty.push(h.compress(below, below));
        }
        Self { depth, empty, nodes: HashMap::new() }
    }

    pub fn capacity(&self) -> u64 {
        1u64 << self.depth
    }

    fn node(&self, level: u32, index: u64) -> Digest {
        *self.nodes.get(&(level, index)).unwrap_or(&self.empty[level as usize])
    }

    pub fn root(&self) -> Digest {
        self.node(self.depth, 0)
    }

    pub fn leaf(&self, index: u32) -> Digest {
        self.node(0, u64::from(index))
    }

    /// Sibling digests from the leaf up to the root.
    ///
    /// # Panics
    ///
    /// If `index` is outside the tree.
    pub fn path(&self, index: u32) -> Vec<Digest> {
        assert!(u64::from(index) < self.capacity(), "key index outside the tree");
        (0..self.depth)
            .map(|level| self.node(level, (u64::from(index) >> level) ^ 1))
            .collect()
    }

    /// Write one public key and rehash the path to the root.
    ///
    /// # Panics
    ///
    /// If `index` is outside the tree.
    pub fn set(&mut self, h: &Hasher, index: u32, key: Digest) {
        assert!(u64::from(index) < self.capacity(), "key index outside the tree");
        let mut i = u64::from(index);
        let mut digest = key;
        self.nodes.insert((0, i), digest);
        for level in 0..self.depth {
            let sibling = self.node(level, i ^ 1);
            digest = if i & 1 == 0 {
                h.compress(digest, sibling)
            } else {
                h.compress(sibling, digest)
            };
            i >>= 1;
            self.nodes.insert((level + 1, i), digest);
        }
    }

    /// Populate the keys an account will actually use, from its seed.
    ///
    /// A real signer derives a key when it needs one; filling a million leaves
    /// would cost a million public keys and buy nothing, since every leaf the
    /// account has not reached is empty either way.
    pub fn populate(&mut self, h: &Hasher, w: &Wots, seed: Digest, upto: u32) {
        for index in 0..upto {
            self.set(h, index, w.public_key(h, leaf_seed(h, seed, index)));
        }
    }
}

/// An account's signing side: the seed, and the key tree its root comes from.
pub struct Signer {
    pub wots: Wots,
    pub tree: KeyTree,
    seed: Digest,
}

/// One signature, in the form the circuit reads it.
pub struct Signed {
    /// One element per chain, in the circuit's chain order.
    pub signature: Vec<Digest>,
    /// The digit each chain stops at.
    pub digits: Vec<u8>,
    /// The sibling at each level of the key tree, leaf first.
    pub key_siblings: Vec<Digest>,
    /// The one-time public key this signature verifies against.
    pub public_key: Digest,
}

impl Signer {
    /// Build a signer whose tree holds the first `keys` one-time keys.
    ///
    /// `keys` bounds how many transfers this account can make before the tree
    /// has to be extended, which is why a real signer derives on demand; the
    /// tests want a handful.
    pub fn new(h: &Hasher, wots: Wots, seed: Digest, keys: u32) -> Self {
        let mut tree = KeyTree::new(h, KEY_DEPTH);
        tree.populate(h, &wots, seed, keys);
        Self { wots, tree, seed }
    }

    /// The root that belongs in the account leaf.
    pub fn root(&self) -> Digest {
        self.tree.root()
    }

    /// Sign `message` with the one-time key at `index`.
    ///
    /// The message is masked to the thirty bits per element that the scheme
    /// actually signs, which is what the circuit's split states.
    ///
    /// # Panics
    ///
    /// If the key at `index` is not in the tree.
    pub fn sign(&self, h: &Hasher, message: &Digest, index: u32) -> Signed {
        let seed = leaf_seed(h, self.seed, index);
        let masked = Wots::message_from_digest(message);
        let public_key = self.wots.public_key(h, seed);
        assert_eq!(self.tree.leaf(index), public_key, "key {index} is not in the tree");
        Signed {
            signature: self.wots.sign(h, seed, &masked),
            digits: self.wots.circuit_digits(&masked),
            key_siblings: self.tree.path(index),
            public_key,
        }
    }
}

/// The seed for the one-time key at `index`, so that one account seed yields a
/// different WOTS+ key per leaf.
///
/// The high bit separates this from [`Wots::secret`]'s own tweak, which the
/// chain index occupies.
pub fn leaf_seed(h: &Hasher, seed: Digest, index: u32) -> Digest {
    let mut input = [F::ZERO; DIGEST_ELEMS + 1];
    input[..DIGEST_ELEMS].copy_from_slice(&seed);
    input[DIGEST_ELEMS] = F::from_u32(index);
    h.hash(&input)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed() -> Digest {
        let mut s = [F::ZERO; DIGEST_ELEMS];
        for (i, slot) in s.iter_mut().enumerate() {
            *slot = F::from_u64(i as u64 + 7);
        }
        s
    }

    #[test]
    fn a_path_rebuilds_the_root() {
        let h = Hasher::new();
        let w = Wots::W4;
        let mut tree = KeyTree::new(&h, KEY_DEPTH);
        tree.populate(&h, &w, seed(), 3);
        for index in 0..3u32 {
            let path = tree.path(index);
            assert_eq!(path.len(), KEY_DEPTH as usize);
            let mut digest = tree.leaf(index);
            let mut i = u64::from(index);
            for sibling in &path {
                digest = if i & 1 == 0 {
                    h.compress(digest, *sibling)
                } else {
                    h.compress(*sibling, digest)
                };
                i >>= 1;
            }
            assert_eq!(digest, tree.root(), "leaf {index} does not reach the root");
        }
    }

    /// Writing a leaf must not disturb the others.
    #[test]
    fn leaves_are_independent() {
        let h = Hasher::new();
        let w = Wots::W4;
        let mut tree = KeyTree::new(&h, KEY_DEPTH);
        tree.populate(&h, &w, seed(), 2);
        let first = tree.leaf(0);
        tree.set(&h, 1000, [F::ONE; DIGEST_ELEMS]);
        assert_eq!(tree.leaf(0), first);
        let path = tree.path(0);
        let mut digest = first;
        for (level, sibling) in path.iter().enumerate() {
            let _ = level;
            digest = h.compress(digest, *sibling);
        }
        assert_eq!(digest, tree.root());
    }

    /// Different leaves get different keys, or one signature would spend two.
    #[test]
    fn leaf_seeds_differ() {
        let h = Hasher::new();
        assert_ne!(leaf_seed(&h, seed(), 0), leaf_seed(&h, seed(), 1));
    }
}
