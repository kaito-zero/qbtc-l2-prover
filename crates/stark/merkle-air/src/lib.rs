//! A STARK over Poseidon2 Merkle paths: the exit circuit, and the first thing
//! in this repository that proves a statement about L2 state rather than
//! counting what such a proof would cost.
//!
//! The statement is: for a public state root, the prover knows a leaf and a
//! path to that root, for each of some number of paths proved together. That is
//! the hashing half of a forced exit. The other half, binding each leaf to the
//! account and amount being withdrawn, needs per-exit public data and comes
//! next.
//!
//! Batching is the reason the circuit is shaped this way. One row is one level,
//! so N paths of depth D is N*D rows and one proof, and `results/` shows what
//! that is worth: a thousand exits in one proof costs 2.9x the proof of one.

pub mod air;
pub mod columns;
pub mod perm;
pub mod canonical;
pub mod chain;
pub mod config;
pub mod trace;
pub mod update;

pub use air::MerklePathAir;
pub use trace::{Opening, exit_digest, generate_trace};
