//! The chain AIR against the WOTS+ reference implementation.
//!
//! The test that matters: a trace built from a real signature has to produce
//! the public key the reference derived from the seed. The AIR walks the chains
//! with its own constraints and its own trace generation, so agreement is two
//! implementations agreeing rather than one checking itself.

use p3_air::check_constraints;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use p3_mersenne_31::Mersenne31 as F;
use p3_uni_stark::{prove, verify};
use qbtc_l2_merkle_air::chain::{
    ACC, ACTIVE, CHAIN, CHAINS, ChainAir, REAL_CHAINS, ROWS_PER_CHAIN, STEPS, V, WIDTH_COLS,
    generate_trace,
};
use qbtc_l2_merkle_air::config::{Fri, config};
use qbtc_l2_state::hash::{Digest, Hasher};
use qbtc_l2_state::wots::Wots;

/// A seed and a message, fixed so a failure is reproducible.
fn fixture() -> (Hasher, Wots, Digest, Digest) {
    let h = Hasher::new();
    let wots = Wots::W4;
    let seed: Digest = core::array::from_fn(|i| F::from_u32(i as u32 * 7 + 3));
    let message: Digest = core::array::from_fn(|i| F::from_u32(0x1234_5678 ^ (i as u32 * 31)));
    (h, wots, seed, message)
}

#[test]
fn the_trace_reproduces_the_reference_public_key() {
    let (h, wots, seed, message) = fixture();
    let pk = wots.public_key(&h, seed);
    let signature = wots.sign(&h, seed, &message);
    let digits = wots.circuit_digits(&message);

    let (trace, produced) = generate_trace(&signature, &digits);
    assert_eq!(trace.height(), CHAINS * ROWS_PER_CHAIN);
    assert_eq!(produced, pk, "the trace did not reach the reference public key");
}

/// And it has to agree with what verification computes, which is the same
/// digest by a different route.
#[test]
fn the_trace_agrees_with_verification() {
    let (h, wots, seed, message) = fixture();
    let signature = wots.sign(&h, seed, &message);
    let digits = wots.circuit_digits(&message);
    let (_, produced) = generate_trace(&signature, &digits);
    assert_eq!(produced, wots.verify(&h, &signature, &message));
}

/// The flags have to say "apply this step" exactly from the digit onward.
#[test]
fn the_flags_encode_the_digit() {
    let (h, wots, seed, message) = fixture();
    let signature = wots.sign(&h, seed, &message);
    let digits = wots.circuit_digits(&message);
    let (trace, _) = generate_trace(&signature, &digits);

    for chain in 0..CHAINS {
        let mut applied = 0usize;
        for step in 0..STEPS {
            let row = chain * ROWS_PER_CHAIN + step;
            let flag = trace.values[row * WIDTH_COLS + ACTIVE];
            assert!(flag == F::ZERO || flag == F::ONE);
            if flag == F::ONE {
                applied += 1;
            }
            assert_eq!(trace.values[row * WIDTH_COLS + CHAIN], F::from_usize(chain));
        }
        assert_eq!(
            applied,
            STEPS - digits[chain] as usize,
            "chain {chain} applied the wrong number of steps"
        );
    }
}

/// The padding chains past the scheme's 125 are walked their full length.
#[test]
fn the_padding_chains_are_fully_walked() {
    let (_, wots, _, message) = fixture();
    let digits = wots.circuit_digits(&message);
    assert_eq!(digits.len(), CHAINS);
    for d in &digits[REAL_CHAINS..] {
        assert_eq!(*d, 0, "a padding chain carries a digit");
    }
}

#[test]
fn an_honest_trace_satisfies_every_constraint() {
    let (h, wots, seed, message) = fixture();
    let signature = wots.sign(&h, seed, &message);
    let digits = wots.circuit_digits(&message);
    let (trace, pk) = generate_trace(&signature, &digits);
    check_constraints(&ChainAir::new(), &trace, &pk);
}

#[test]
fn a_proof_verifies_against_the_public_key() {
    let (h, wots, seed, message) = fixture();
    let signature = wots.sign(&h, seed, &message);
    let digits = wots.circuit_digits(&message);
    let (trace, pk) = generate_trace(&signature, &digits);
    let cfg = config(Fri::default());
    let air = ChainAir::new();
    let proof = prove(&cfg, &air, trace, &pk).expect("proving failed");
    verify(&cfg, &air, &proof, &pk).expect("an honest proof did not verify");
}

/// A signature for one message must not walk to the public key under another
/// message's digits.
#[test]
fn another_messages_digits_do_not_reach_the_key() {
    let (h, wots, seed, message) = fixture();
    let signature = wots.sign(&h, seed, &message);
    let other: Digest = core::array::from_fn(|i| F::from_u32(0x0bad_f00d ^ (i as u32 * 17)));
    assert_ne!(wots.digits(&message), wots.digits(&other), "pick a different message");
    let (_, produced) = generate_trace(&signature, &wots.circuit_digits(&other));
    assert_ne!(produced, wots.public_key(&h, seed));
}

/// Corrupt one cell and require a constraint to catch it.
fn assert_rejected(what: &str, column: usize, row: usize) {
    let (h, wots, seed, message) = fixture();
    let signature = wots.sign(&h, seed, &message);
    let digits = wots.circuit_digits(&message);
    let (mut trace, pk) = generate_trace(&signature, &digits);
    trace.values[row * WIDTH_COLS + column] += F::ONE;
    let air = ChainAir::new();
    let result = std::panic::catch_unwind(move || check_constraints(&air, &trace, &pk));
    assert!(result.is_err(), "{what}: the corrupted trace satisfied every constraint");
}

#[test]
fn a_corrupted_signature_element_is_rejected() {
    assert_rejected("signature", V, 0);
}

#[test]
fn a_corrupted_chain_index_is_rejected() {
    assert_rejected("chain index", CHAIN, 1);
}

#[test]
fn a_corrupted_accumulator_is_rejected() {
    assert_rejected("accumulator", ACC, STEPS);
}

/// Flags that fall again would let a chain apply a non-contiguous set of
/// steps, which is not the function the scheme defines.
#[test]
fn falling_flags_are_rejected() {
    let (h, wots, seed, message) = fixture();
    let signature = wots.sign(&h, seed, &message);
    let mut digits = wots.circuit_digits(&message);
    // A chain whose digit leaves at least one inactive step, so the pattern
    // can be made to fall.
    let chain = digits.iter().position(|&d| d == 1).expect("some digit is 1");
    digits[chain] = 1;
    let (mut trace, pk) = generate_trace(&signature, &digits);
    // Turn (0, 1, 1) into (1, 0, 1).
    let base = chain * ROWS_PER_CHAIN;
    trace.values[base * WIDTH_COLS + ACTIVE] = F::ONE;
    trace.values[(base + 1) * WIDTH_COLS + ACTIVE] = F::ZERO;
    let air = ChainAir::new();
    let result = std::panic::catch_unwind(move || check_constraints(&air, &trace, &pk));
    assert!(result.is_err(), "a falling flag pattern satisfied every constraint");
}
