//! STARKs over the QBTC L2 state: the circuits, rather than estimates of what
//! they would cost.
//!
//! Several of them, each proving a piece of the L2 against the state
//! implementation in `qbtc-l2-state` rather than against itself:
//!
//! - [`exit`] proves a batch of forced exits against a public state root and a
//!   public digest over the exit list.
//! - [`chain`] proves a WOTS+ signature, with the digits tied to the message.
//! - [`update`] proves one account moving from an old state root to a new one,
//!   which is the piece a transfer is built from twice.
//! - [`multi`] proves many such updates of one kind in one trace.
//! - [`canonical`] is the gadget for splitting a digest element into the thirty
//!   bits the message uses and the bit above them.
//!
//! [`verifier`] is the side L1 runs, from bytes and stored keys.
//!
//! They all spend one width-16 Poseidon2 permutation a row and differ only in
//! the columns around it, which [`perm`] holds.

pub mod batch;
pub mod canonical;
pub mod chain;
pub mod config;
pub mod exit;
pub mod multi;
pub mod perm;
pub mod transfer;
pub mod update;
pub mod verifier;

// L1 needs the state's types to call the verifier, at the same version.
pub use qbtc_l2_state;
