//! Packing integers and byte strings into Mersenne31 limbs.
//!
//! M31 holds values below 2^31 - 1, so a limb carries 30 bits unambiguously
//! with one bit of headroom. Every packed value is range-checked here; the AIR
//! will have to repeat those checks as constraints, and the counts in
//! `src/main.rs` are what tells us how much that costs.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_mersenne_31::Mersenne31 as F;

/// Bits carried by one limb.
pub const LIMB_BITS: u32 = 30;
/// Largest value a limb may hold.
pub const LIMB_MAX: u64 = (1 << LIMB_BITS) - 1;

/// Total supply in the smallest unit, from `MAX_MONEY` in the node's
/// `src/utxo.rs`: 21,000,000 coins at 8 decimals.
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

/// Limbs needed for a balance or an amount.
///
/// `MAX_MONEY` is 2.1e15, which is under 2^51, so two limbs (60 bits) hold any
/// amount this chain can represent. A naive u64 would have taken three.
pub const AMOUNT_LIMBS: usize = 2;

/// Limbs needed for a 32-byte L1 public key hash: 256 bits over 30 per limb.
pub const PKH_LIMBS: usize = 9;

/// Split `value` into `N` little-endian limbs of [`LIMB_BITS`] bits each.
///
/// Panics if the value does not fit, which is the point: a silent wrap here
/// would become a soundness bug in the circuit.
pub fn to_limbs<const N: usize>(value: u64) -> [F; N] {
    assert!(
        N as u32 * LIMB_BITS >= 64 || value < 1u64 << (N as u32 * LIMB_BITS),
        "value {value} does not fit in {N} limbs of {LIMB_BITS} bits"
    );
    let mut out = [F::ZERO; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = F::from_u64((value >> (i as u32 * LIMB_BITS)) & LIMB_MAX);
    }
    out
}

/// Rebuild the integer from little-endian limbs.
pub fn from_limbs(limbs: &[F]) -> u64 {
    limbs.iter().enumerate().fold(0u64, |acc, (i, l)| {
        acc | ((l.as_canonical_u32() as u64) << (i as u32 * LIMB_BITS))
    })
}

/// Pack 32 bytes, read as a little-endian integer, into [`PKH_LIMBS`] limbs.
pub fn pkh_to_limbs(bytes: &[u8; 32]) -> [F; PKH_LIMBS] {
    let mut out = [F::ZERO; PKH_LIMBS];
    for (i, slot) in out.iter_mut().enumerate() {
        let start = i as u32 * LIMB_BITS;
        let mut acc = 0u64;
        for bit in 0..LIMB_BITS {
            let abs = start + bit;
            if abs >= 256 {
                break;
            }
            let byte = bytes[(abs / 8) as usize];
            acc |= (((byte >> (abs % 8)) & 1) as u64) << bit;
        }
        *slot = F::from_u64(acc);
    }
    out
}

/// Inverse of [`pkh_to_limbs`].
pub fn limbs_to_pkh(limbs: &[F; PKH_LIMBS]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, limb) in limbs.iter().enumerate() {
        let start = i as u32 * LIMB_BITS;
        let v = limb.as_canonical_u32() as u64;
        for bit in 0..LIMB_BITS {
            let abs = start + bit;
            if abs >= 256 {
                break;
            }
            if (v >> bit) & 1 == 1 {
                out[(abs / 8) as usize] |= 1 << (abs % 8);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_round_trip() {
        for v in [0, 1, 50_00000000, MAX_MONEY, MAX_MONEY - 1] {
            let limbs = to_limbs::<AMOUNT_LIMBS>(v);
            assert_eq!(from_limbs(&limbs), v, "round trip failed for {v}");
        }
    }

    #[test]
    fn two_limbs_hold_the_whole_supply() {
        // The reason the leaf carries two limbs and not three.
        assert!(MAX_MONEY < 1u64 << (AMOUNT_LIMBS as u32 * LIMB_BITS));
        assert!(MAX_MONEY < 1u64 << 51, "supply should need only 51 bits");
    }

    #[test]
    #[should_panic(expected = "does not fit")]
    fn over_wide_values_are_rejected_not_wrapped() {
        to_limbs::<AMOUNT_LIMBS>(1u64 << 60);
    }

    #[test]
    fn pkh_round_trips() {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        assert_eq!(limbs_to_pkh(&pkh_to_limbs(&bytes)), bytes);
        assert_eq!(limbs_to_pkh(&pkh_to_limbs(&[0xff; 32])), [0xff; 32]);
    }
}
