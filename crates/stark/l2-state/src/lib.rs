//! Native reference implementation of the QBTC L2 state model.
//!
//! The circuit comes next; this is the witness generator it will need, and the
//! thing that turns the agreed spec into measured hash counts rather than
//! estimates. Every hash goes through [`hash::Hasher`], which counts
//! permutations, so `cargo run --release --bin l2-cost` reports what a transfer
//! actually costs instead of what it was guessed to cost.
//!
//! Spec, as agreed for phase 2:
//! - Mersenne31, Circle STARK, BLAKE3 for the outer commitments.
//! - State: binary Poseidon2 Merkle tree over M31, eight-element root, keyed by
//!   a u32 account id, depth 20 or 24.
//! - Leaf: balance (two 30-bit limbs, bounded by the total supply),
//!   leaf_counter, the account's WOTS+ key-tree root, and the L1 owner's public
//!   key hash.
//! - Transfer: sender, recipient, amount, fee, nonce, with nonce equal to the
//!   sender's leaf_counter and incremented in the circuit.
//!
//! What is assumed rather than specified is marked in place: see
//! [`state::FEE_ACCOUNT`] and the note on parameters in [`wots`].

pub mod claims;
pub mod hash;
pub mod keytree;
pub mod limbs;
pub mod state;
pub mod wots;
