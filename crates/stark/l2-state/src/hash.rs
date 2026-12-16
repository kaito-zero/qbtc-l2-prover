//! The Poseidon2 instance the L2 state tree and the L2 signatures use, wrapped
//! so that every permutation is counted.
//!
//! The counts are the point. An estimate of how many hashes a transfer costs is
//! worth much less than a number produced by running the thing, and the AIR's
//! size follows almost entirely from this count.
//!
//! Parameters match the Merkle configuration the field sweep measured as
//! fastest, so the microseconds-per-permutation figure from `results/` applies
//! directly: width 24 for absorbing (rate 16, 8-element output) and width 16
//! for compressing two digests into one.

use core::cell::Cell;

use p3_field::PrimeCharacteristicRing;
use p3_mersenne_31::{
    Mersenne31 as F, Poseidon2Mersenne31, default_mersenne31_poseidon2_16,
    default_mersenne31_poseidon2_24,
};
use p3_symmetric::{
    CryptographicHasher, PaddingFreeSponge, PseudoCompressionFunction, TruncatedPermutation,
};
/// Field elements in a digest.
pub const DIGEST_ELEMS: usize = 8;
/// Elements absorbed per width-24 permutation.
pub const RATE: usize = 16;

pub type Digest = [F; DIGEST_ELEMS];

type Perm16 = Poseidon2Mersenne31<16>;
type Perm24 = Poseidon2Mersenne31<24>;
type Sponge = PaddingFreeSponge<Perm24, 24, RATE, DIGEST_ELEMS>;
type Compress = TruncatedPermutation<Perm16, 2, DIGEST_ELEMS, 16>;

/// Where a permutation was spent, so the cost report can show a breakdown
/// instead of one opaque total.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Absorbing, width 24.
    pub sponge: usize,
    /// Compressing two digests, width 16.
    pub compress: usize,
}

/// Trace columns one width-24 permutation needs, at one S-box register per
/// element: the state, then every full round's registers and output, then
/// every partial round's register and first element.
pub const SPONGE_COLUMNS: usize = 24 + 2 * 4 * (24 + 24) + 22 * 2;

/// The same for width 16, which has eight fewer elements and eight fewer
/// partial rounds.
pub const COMPRESS_COLUMNS: usize = 16 + 2 * 4 * (16 + 16) + 14 * 2;

impl Counts {
    pub const fn total(&self) -> usize {
        self.sponge + self.compress
    }

    /// Permutations weighted by the trace columns each needs.
    ///
    /// A bare permutation count understates a sponge by half: proof size and
    /// proving time follow trace area, and a width-24 permutation is 452
    /// columns against a width-16 one's 300. Reported as a multiple of a
    /// width-16 permutation so it stays comparable with `total`.
    pub fn weighted(&self) -> f64 {
        (self.sponge * SPONGE_COLUMNS + self.compress * COMPRESS_COLUMNS) as f64
            / COMPRESS_COLUMNS as f64
    }

    pub fn minus(&self, other: &Self) -> Self {
        Self {
            sponge: self.sponge - other.sponge,
            compress: self.compress - other.compress,
        }
    }
}

/// Poseidon2 over Mersenne31, counting as it goes.
pub struct Hasher {
    sponge: Sponge,
    compress: Compress,
    counts: Cell<Counts>,
}

impl Hasher {
    /// The canonical Mersenne31 round constants.
    ///
    /// These rather than a seeded set, because the AIR is built from the same
    /// published constant arrays. A tree hashed under one set of constants and
    /// an AIR constrained under another would each be self-consistent and prove
    /// nothing about one another, and the mismatch would not show up until a
    /// proof failed to verify against a real root.
    pub fn new() -> Self {
        Self {
            sponge: Sponge::new(default_mersenne31_poseidon2_24()),
            compress: Compress::new(default_mersenne31_poseidon2_16()),
            counts: Cell::new(Counts::default()),
        }
    }

    /// Absorb `input` and squeeze one digest.
    pub fn hash(&self, input: &[F]) -> Digest {
        let perms = input.len().div_ceil(RATE).max(1);
        let mut c = self.counts.get();
        c.sponge += perms;
        self.counts.set(c);
        self.sponge.hash_iter(input.iter().copied())
    }

    /// Compress two digests into one, as a Merkle node does.
    pub fn compress(&self, left: Digest, right: Digest) -> Digest {
        let mut c = self.counts.get();
        c.compress += 1;
        self.counts.set(c);
        self.compress.compress([left, right])
    }

    /// One step along a Winternitz chain: a digest to a digest, with the chain
    /// index absorbed so that steps in different chains differ.
    /// Hash a fixed-length message with the width-16 compression instead of
    /// the width-24 sponge.
    ///
    /// The message is cut into [`DIGEST_ELEMS`]-element chunks, the first chunk
    /// is the chaining value, and each further chunk is compressed into it. A
    /// 20-element leaf is three chunks and so two compressions, which is what
    /// the sponge costs it as well, but at 300 trace columns rather than 452.
    ///
    /// Merkle-Damgard without length padding, so it would be extendable if a
    /// verifier did not already know the length. Every use here is a fixed
    /// shape fixed by the type being hashed, and a verifier hashing a leaf
    /// knows it is hashing twenty elements.
    pub fn hash_tree(&self, input: &[F]) -> Digest {
        let mut chunks = input.chunks(DIGEST_ELEMS);
        let first = chunks.next().expect("nothing to hash");
        let mut acc = [F::ZERO; DIGEST_ELEMS];
        acc[..first.len()].copy_from_slice(first);
        let mut compressed = false;
        for chunk in chunks {
            let mut block = [F::ZERO; DIGEST_ELEMS];
            block[..chunk.len()].copy_from_slice(chunk);
            acc = self.compress(acc, block);
            compressed = true;
        }
        if !compressed {
            // A single chunk still has to go through the permutation, or the
            // "hash" would be the message itself.
            acc = self.compress(acc, [F::ZERO; DIGEST_ELEMS]);
        }
        acc
    }

    /// One step of a WOTS+ hash chain, tweaked so that a step at one position
    /// cannot be replayed at another.
    ///
    /// Built from the width-16 compression rather than the width-24 sponge.
    /// Nine elements fit in either and both cost one permutation, but the
    /// width-24 permutation needs 452 trace columns against 300 — eight more
    /// S-boxes in every full round and eight more partial rounds. The chains
    /// are 375 of a transfer's 595 permutations, so that is the difference
    /// between a circuit that is mostly width 24 and one that is entirely
    /// width 16, which lets a single AIR host the chains and the Merkle paths
    /// without carrying two sets of permutation columns.
    pub fn chain_step(&self, x: Digest, tweak: u32) -> Digest {
        let mut block = [F::ZERO; DIGEST_ELEMS];
        block[0] = F::from_u32(tweak);
        self.compress(x, block)
    }

    pub fn counts(&self) -> Counts {
        self.counts.get()
    }

    pub fn reset(&self) {
        self.counts.set(Counts::default());
    }
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_track_the_rate() {
        let h = Hasher::new();
        h.hash(&[F::ZERO; 1]);
        assert_eq!(h.counts().sponge, 1, "a short input is still one permutation");
        h.hash(&[F::ZERO; RATE]);
        assert_eq!(h.counts().sponge, 2, "a full rate block is one permutation");
        h.hash(&[F::ZERO; RATE + 1]);
        assert_eq!(h.counts().sponge, 4, "one element over costs another");
        h.hash(&[]);
        assert_eq!(h.counts().sponge, 5, "an empty input still permutes once");
    }

    #[test]
    fn compression_is_one_permutation_and_order_matters() {
        let h = Hasher::new();
        let a = h.hash(&[F::ONE]);
        let b = h.hash(&[F::TWO]);
        h.reset();
        let ab = h.compress(a, b);
        assert_eq!(h.counts(), Counts { sponge: 0, compress: 1 });
        assert_ne!(ab, h.compress(b, a), "a Merkle node must not be symmetric");
    }

    #[test]
    fn chain_steps_differ_by_tweak() {
        let h = Hasher::new();
        let x = h.hash(&[F::from_u32(7)]);
        assert_ne!(h.chain_step(x, 0), h.chain_step(x, 1));
    }
}
