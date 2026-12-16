//! WOTS+ one-time signatures over Poseidon2, and the per-account tree of them.
//!
//! This is a reference implementation written to **cost** the circuit, not a
//! security-reviewed scheme. The structure follows RFC 8391's Winternitz
//! construction, but the parameters here are chosen to fit Mersenne31 digests
//! and would need review before anything real depends on them. In particular
//! the message digest carries 240 bits (eight limbs of 30), not 256.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_mersenne_31::Mersenne31 as F;

use crate::hash::{Counts, DIGEST_ELEMS, Digest, Hasher};
use crate::limbs::LIMB_BITS;

/// Bits of message a signature covers: eight digest elements of 30 bits.
pub const MESSAGE_BITS: u32 = DIGEST_ELEMS as u32 * LIMB_BITS;

/// Winternitz parameters.
#[derive(Clone, Copy, Debug)]
pub struct Wots {
    /// log2 of the chain length. 2 gives w=4, which phase 1 chose.
    pub log_w: u32,
}

impl Wots {
    pub const W4: Self = Self { log_w: 2 };
    pub const W16: Self = Self { log_w: 4 };

    pub const fn w(&self) -> usize {
        1 << self.log_w
    }

    /// Chains covering the message.
    pub const fn len1(&self) -> usize {
        (MESSAGE_BITS / self.log_w) as usize
    }

    /// Chains covering the checksum, which is what stops an attacker from
    /// walking every digit forward.
    pub fn len2(&self) -> usize {
        let max_checksum = (self.len1() * (self.w() - 1)) as f64;
        (max_checksum.log2().floor() as u32 / self.log_w) as usize + 1
    }

    pub fn len(&self) -> usize {
        self.len1() + self.len2()
    }

    /// Chains the circuit actually walks: [`Self::len`] rounded up to a power
    /// of two.
    ///
    /// A chain is `w - 1` step rows plus one row folding its end into the
    /// public key digest, so the rows per chain are a power of two and the
    /// trace height is too only if the chain count is. Rounding up costs a few
    /// permutations and a few signature bytes; the alternative is a
    /// preprocessed column marking where the real chains stop, on every row.
    /// The extra chains carry no digit and are always walked their full length.
    pub fn circuit_chains(&self) -> usize {
        if self.layout_binds_the_message() {
            DIGEST_ELEMS * self.slots_per_element()
        } else {
            self.len().next_power_of_two()
        }
    }

    /// Read bit `n` of the message, where the digest's eight elements are read
    /// low element first and each contributes [`LIMB_BITS`] bits.
    fn bit(digest: &Digest, n: u32) -> u32 {
        let element = digest[(n / LIMB_BITS) as usize].as_canonical_u32();
        (element >> (n % LIMB_BITS)) & 1
    }

    /// Reduce a digest to a signable message: the low [`LIMB_BITS`] bits of
    /// every element.
    ///
    /// The scheme reads [`MESSAGE_BITS`] bits, thirty per element, but a
    /// Mersenne31 element carries thirty-one and its top bit is set about half
    /// the time. Signing the digest directly therefore ignores a bit per
    /// element: two digests differing only in those bits have the same digits,
    /// so one signature verifies against both. Whoever is checking a signature
    /// has to be checking it against *this* message, and the 240 bits that
    /// remain are a 120-bit collision bound, which is the security the scheme
    /// claims anyway.
    ///
    /// Found while constraining the digits in-circuit, where the reconstructed
    /// element has to equal the message element and a dropped bit shows up at
    /// once.
    pub fn message_from_digest(digest: &Digest) -> Digest {
        let mask = (1u32 << LIMB_BITS) - 1;
        core::array::from_fn(|i| F::from_u32(digest[i].as_canonical_u32() & mask))
    }

    /// Split a message into base-w digits, low bits first, then append the
    /// checksum digits.
    ///
    /// Expects a message from [`Self::message_from_digest`]; anything above
    /// [`MESSAGE_BITS`] is not read and so not signed.
    ///
    /// The bits are taken from the concatenated stream rather than per element,
    /// because `LIMB_BITS` is 30 and a digit width need not divide it: w=16
    /// takes four bits at a time and so straddles element boundaries.
    pub fn digits(&self, digest: &Digest) -> Vec<u8> {
        let mask = (self.w() - 1) as u32;
        let mut out = Vec::with_capacity(self.len());
        for j in 0..self.len1() as u32 {
            let mut d = 0u32;
            for b in 0..self.log_w {
                d |= Self::bit(digest, j * self.log_w + b) << b;
            }
            out.push(d as u8);
        }
        let checksum: u32 = out.iter().map(|d| (self.w() - 1) as u32 - *d as u32).sum();
        for k in 0..self.len2() {
            out.push(((checksum >> (k as u32 * self.log_w)) & mask) as u8);
        }
        out
    }

    /// Digits per message element, when the digit width divides
    /// [`LIMB_BITS`].
    pub const fn digits_per_element(&self) -> usize {
        (LIMB_BITS / self.log_w) as usize
    }

    /// Chain slots an element gets: its digits plus one, rounded up to a power
    /// of two.
    ///
    /// The spare slot is what makes the circuit layout work. An element's
    /// digits have to be accumulated back into the element and checked against
    /// the public message, and that check needs a row the accumulation is
    /// finished on. With fifteen digits and one closing slot per element, eight
    /// elements come to 128 chains, which is already the count the trace wants.
    pub const fn slots_per_element(&self) -> usize {
        (self.digits_per_element() + 1).next_power_of_two()
    }

    /// Which digit a chain carries, as the circuit numbers the chains.
    ///
    /// Chain `c` belongs to element `c / slots`. Within an element the first
    /// fifteen slots carry that element's message digits and the sixteenth
    /// closes it. The five checksum digits go in the closing slots of the last
    /// five elements, because the checksum is not known until every message
    /// digit has been read, and a circuit can only check it once both are
    /// complete. The closing slots of the first three elements carry nothing.
    ///
    /// Renumbering chains is free: any bijection between digits and chains does,
    /// as long as signer and verifier agree, since the tweak follows the chain
    /// index. What is not free is the digit width — this layout needs `log_w`
    /// to divide [`LIMB_BITS`], which holds for w=4 and not for w=16.
    pub fn chain_digit(&self, digest: &Digest, chain: usize) -> u8 {
        let digits = self.digits(digest);
        let slots = self.slots_per_element();
        let per = self.digits_per_element();
        let (element, slot) = (chain / slots, chain % slots);
        if slot < per {
            return digits[element * per + slot];
        }
        let spare = DIGEST_ELEMS - self.len2();
        if element >= spare {
            digits[self.len1() + (element - spare)]
        } else {
            0
        }
    }

    /// The digits the circuit works from, one per chain in the circuit's own
    /// chain order. See [`Self::chain_digit`].
    pub fn circuit_digits(&self, digest: &Digest) -> Vec<u8> {
        if !self.layout_binds_the_message() {
            let mut out = self.digits(digest);
            out.resize(self.circuit_chains(), 0);
            return out;
        }
        (0..self.circuit_chains())
            .map(|c| self.chain_digit(digest, c))
            .collect()
    }

    /// Whether the element-closing chain layout applies, and so whether a
    /// circuit can tie the digits back to the message digest.
    ///
    /// It needs the digit width to divide [`LIMB_BITS`], so that an element's
    /// digits are exactly its own bits and can be accumulated back into it.
    /// True for w=4, where two bits divide thirty. False for w=16, where four
    /// do not and digits straddle element boundaries — a circuit would have to
    /// carry a partial digit across the boundary, which the fixed row shape has
    /// nowhere to put. One more reason w=4 is the parameter, on top of the 1.9x
    /// in permutations the sweep already measured.
    pub const fn layout_binds_the_message(&self) -> bool {
        LIMB_BITS as usize % self.log_w as usize == 0
    }

    /// Walk a chain `steps` times, tweaked by the chain index and the position
    /// so that no two hash calls in the scheme share an input.
    fn walk(&self, h: &Hasher, mut x: Digest, chain: usize, from: u8, steps: u8) -> Digest {
        for s in 0..steps {
            x = h.chain_step(x, (chain as u32) << 8 | (from + s) as u32);
        }
        x
    }

    /// Derive the secret start of one chain from the account seed.
    fn secret(&self, h: &Hasher, seed: Digest, chain: usize) -> Digest {
        let mut input = [F::ZERO; DIGEST_ELEMS + 1];
        input[..DIGEST_ELEMS].copy_from_slice(&seed);
        input[DIGEST_ELEMS] = F::from_u32(0x8000_0000 | chain as u32);
        h.hash(&input)
    }

    /// The public key: every chain walked to its end, then absorbed into one
    /// digest.
    pub fn public_key(&self, h: &Hasher, seed: Digest) -> Digest {
        let ends: Vec<Digest> = (0..self.circuit_chains())
            .map(|i| {
                let sk = self.secret(h, seed, i);
                self.walk(h, sk, i, 0, (self.w() - 1) as u8)
            })
            .collect();
        self.compress_ends(h, &ends)
    }

    /// Fold the chain ends into the public key digest.
    ///
    /// A chain of width-16 compressions rather than one width-24 sponge
    /// absorbing all the ends. The sponge needs fewer permutations — 63 against
    /// 128 — but an AIR pays for a permutation width in columns on *every* row,
    /// not only the rows that use it, and width 24 is 452 columns against width
    /// 16's 300. A single AIR carrying both widths would be about 780 columns
    /// over 512 rows; carrying one is 318 over 512, which is two and a half
    /// times less trace area. The alternative is a second table and a lookup
    /// argument to tie it to this one, which is a lot of machinery to save 8%.
    fn compress_ends(&self, h: &Hasher, ends: &[Digest]) -> Digest {
        let mut acc = [F::ZERO; DIGEST_ELEMS];
        for end in ends {
            acc = h.compress(acc, *end);
        }
        acc
    }

    /// Sign: stop each chain at its digit.
    pub fn sign(&self, h: &Hasher, seed: Digest, message: &Digest) -> Vec<Digest> {
        let digits = self.circuit_digits(message);
        (0..self.circuit_chains())
            .map(|i| {
                let sk = self.secret(h, seed, i);
                self.walk(h, sk, i, 0, digits[i])
            })
            .collect()
    }

    /// Verify: finish each chain and rebuild the public key.
    ///
    /// A circuit pays the worst case on every chain, `w - 1` steps, because the
    /// shape of the trace cannot depend on the digits. [`verify_circuit_cost`]
    /// reports that fixed cost; this function does the real, cheaper walk.
    pub fn verify(&self, h: &Hasher, signature: &[Digest], message: &Digest) -> Digest {
        let digits = self.circuit_digits(message);
        let ends: Vec<Digest> = signature
            .iter()
            .enumerate()
            .map(|(i, sig)| {
                let d = digits[i];
                self.walk(h, *sig, i, d, (self.w() - 1) as u8 - d)
            })
            .collect();
        self.compress_ends(h, &ends)
    }

    /// Permutations a circuit spends verifying one signature, where every chain
    /// costs the full `w - 1` steps whatever its digit.
    pub fn verify_circuit_cost(&self) -> usize {
        self.verify_circuit_counts().total()
    }

    /// The same, split by permutation width.
    ///
    /// The chain steps are width-16 compressions; only the hash over the
    /// public key's chain ends is a width-24 sponge. The split matters because
    /// the two cost different numbers of trace columns — see
    /// [`Counts::weighted`].
    pub fn verify_circuit_counts(&self) -> Counts {
        let chains = self.circuit_chains();
        Counts {
            sponge: 0,
            compress: chains * (self.w() - 1) + chains,
        }
    }

    /// Bytes a signature occupies, at four bytes per field element.
    pub fn signature_bytes(&self) -> usize {
        self.circuit_chains() * DIGEST_ELEMS * 4
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(h: &Hasher, n: u32) -> Digest {
        h.hash(&[F::from_u32(n)])
    }

    #[test]
    fn parameters_match_the_construction() {
        assert_eq!(MESSAGE_BITS, 240);
        assert_eq!(Wots::W4.len1(), 120);
        assert_eq!(Wots::W4.len2(), 5);
        assert_eq!(Wots::W4.len(), 125);
        assert_eq!(Wots::W16.len1(), 60);
        assert_eq!(Wots::W16.len2(), 3);
        assert_eq!(Wots::W16.len(), 63);
    }

    #[test]
    fn signature_verifies_against_the_public_key() {
        for wots in [Wots::W4, Wots::W16] {
            let h = Hasher::new();
            let sk = seed(&h, 1);
            let pk = wots.public_key(&h, sk);
            let msg = seed(&h, 42);
            let sig = wots.sign(&h, sk, &msg);
            assert_eq!(wots.verify(&h, &sig, &msg), pk, "w={}", wots.w());
        }
    }

    #[test]
    fn a_signature_does_not_verify_against_another_message() {
        let h = Hasher::new();
        let wots = Wots::W4;
        let sk = seed(&h, 1);
        let pk = wots.public_key(&h, sk);
        let sig = wots.sign(&h, sk, &seed(&h, 42));
        assert_ne!(wots.verify(&h, &sig, &seed(&h, 43)), pk);
    }

    #[test]
    fn the_checksum_blocks_walking_a_digit_forward() {
        // Forging by advancing one message digit must break the checksum, which
        // is the whole reason the checksum chains exist.
        let h = Hasher::new();
        let wots = Wots::W4;
        let sk = seed(&h, 7);
        let pk = wots.public_key(&h, sk);

        let msg = seed(&h, 99);
        let sig = wots.sign(&h, sk, &msg);
        let digits = wots.digits(&msg);

        let chain = digits.iter().position(|d| *d < (wots.w() - 1) as u8).unwrap();
        let mut forged = sig.clone();
        forged[chain] = wots.walk(&h, sig[chain], chain, digits[chain], 1);

        // The forged signature is a valid chain walk, so it reconstructs some
        // public key, but not this one.
        assert_ne!(wots.verify(&h, &forged, &msg), pk);
    }

    /// The scheme reads thirty bits an element but the field carries
    /// thirty-one, so a digest signed without reduction drops a bit per
    /// element and one signature covers two messages.
    #[test]
    fn a_digest_must_be_reduced_before_signing() {
        let wots = Wots::W4;
        let h = Hasher::new();
        let mut digest = seed(&h, 7);
        // Find an element whose top bit is clear and set it: the reduced
        // message is unchanged, so the digits are too.
        let spot = digest
            .iter()
            .position(|e| e.as_canonical_u32() < 1 << LIMB_BITS)
            .expect("some element has room");
        let flipped = {
            let mut d = digest;
            d[spot] = F::from_u32(d[spot].as_canonical_u32() | 1 << LIMB_BITS);
            d
        };
        assert_ne!(digest, flipped, "the two digests differ");
        assert_eq!(
            wots.digits(&digest),
            wots.digits(&flipped),
            "two digests differing above the message width must share their digits"
        );
        // Reducing first makes them the same message, which is the point:
        // the signature is over the message, and the message is what a
        // verifier has to be handed.
        assert_eq!(
            Wots::message_from_digest(&digest),
            Wots::message_from_digest(&flipped)
        );
        digest[spot] = F::ZERO;
    }

    #[test]
    fn circuit_cost_is_the_worst_case_not_the_average() {
        let h = Hasher::new();
        let wots = Wots::W4;
        let sk = seed(&h, 3);
        let msg = seed(&h, 4);
        let sig = wots.sign(&h, sk, &msg);

        h.reset();
        wots.verify(&h, &sig, &msg);
        let actual = h.counts().total();
        assert!(
            actual <= wots.verify_circuit_cost(),
            "a real verification ({actual}) cannot cost more than the worst case ({})",
            wots.verify_circuit_cost()
        );
    }
}
