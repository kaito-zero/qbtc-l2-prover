//! What L1 runs: proofs as bytes, checked against stored verifying keys.
//!
//! Everything here takes input from strangers. A proof is decoded with a size
//! limit and has one encoding, a list is refused before it is hashed if an
//! entry could stand for another one in the field, and nothing panics.
//!
//! The keys are the commitments to the preprocessed traces, one per circuit
//! and height. Building the largest takes gigabytes and minutes, so they ship
//! as `keys.bin`, which `cargo run --release --bin keys` writes and which the
//! tests rebuild in part.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_mersenne_31::Mersenne31 as F;
pub use p3_uni_stark::Proof;
use p3_uni_stark::{
    PreprocessedVerifierKey, prove_with_preprocessed, setup_preprocessed,
};
use qbtc_l2_state::hash::{DIGEST_ELEMS, Digest, Hasher};
use qbtc_l2_state::limbs::{LIMB_BITS, pkh_to_limbs};
use qbtc_l2_state::state::StateTree;

use crate::config::{Config, Fri, config};
use crate::exit::{Exit, ExitAir, PATH_LEVELS, ROWS_PER_EXIT, generate_trace_at};
use crate::multi::{Kind, MultiAir};
use crate::transfer::TransferAir;

/// A preprocessed key for one circuit at one height.
pub type Key = PreprocessedVerifierKey<Config>;

/// Largest proof that is decoded. The largest measured is under 170 KB.
pub const MAX_PROOF_BYTES: usize = 256 * 1024;

/// Heights a forced exit is accepted at, as logarithms.
pub const EXIT_HEIGHTS: core::ops::RangeInclusive<u32> = 6..=16;

/// A circuit L1 holds keys for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Circuit {
    Exit,
    Updates(Kind),
    Transfer,
}

impl Circuit {
    /// The order the keys are stored in.
    pub const ALL: [Circuit; 5] = [
        Circuit::Exit,
        Circuit::Updates(Kind::Deposit),
        Circuit::Updates(Kind::Opening),
        Circuit::Updates(Kind::LiveExit),
        Circuit::Transfer,
    ];

    /// Accepted heights, as logarithms.
    pub fn heights(self) -> core::ops::RangeInclusive<u32> {
        match self {
            Circuit::Exit => EXIT_HEIGHTS,
            Circuit::Updates(_) => crate::batch::UPDATE_HEIGHTS,
            Circuit::Transfer => crate::batch::TRANSFER_HEIGHTS,
        }
    }

    /// Compute a key, which is what `keys.bin` saves everyone from.
    pub fn build_key(self, log_height: u32) -> Key {
        let cfg = config(Fri::default());
        let (rows, log) = (1usize << log_height, log_height as usize);
        let built = match self {
            Circuit::Exit => setup_preprocessed(&cfg, &ExitAir::with_height(rows), log),
            Circuit::Updates(kind) => {
                setup_preprocessed(&cfg, &MultiAir::with_height(kind, rows), log)
            }
            Circuit::Transfer => setup_preprocessed(&cfg, &TransferAir::with_height(rows), log),
        };
        built.expect("preprocessing failed").expect("the AIR has preprocessed columns").1
    }
}

const KEYS: &[u8] = include_bytes!("keys.bin");

/// Width, height and the commitment's bytes.
type StoredKey = (u8, u8, Vec<u8>);

/// The bytes of a key table, one entry per circuit and accepted height. A key
/// that is not known yet is None, and its height is refused.
pub fn encode_keys(keys: &[Option<Key>]) -> Vec<u8> {
    let stored: Vec<Option<StoredKey>> = keys
        .iter()
        .map(|key| {
            key.as_ref().map(|k| {
                let commitment = postcard::to_allocvec(&k.commitment).expect("a key serializes");
                (k.width as u8, k.degree_bits as u8, commitment)
            })
        })
        .collect();
    postcard::to_allocvec(&stored).expect("a key table serializes")
}

fn decode_keys(bytes: &[u8]) -> Option<Vec<Option<Key>>> {
    let stored: Vec<Option<StoredKey>> = postcard::from_bytes(bytes).ok()?;
    stored
        .into_iter()
        .map(|entry| match entry {
            None => Some(None),
            Some((width, degree_bits, commitment)) => Some(Some(Key {
                width: width.into(),
                degree_bits: degree_bits.into(),
                commitment: postcard::from_bytes(&commitment).ok()?,
            })),
        })
        .collect()
}

/// The stored key, or None if L1 does not accept the height.
pub fn key(circuit: Circuit, log_height: u32) -> Option<&'static Key> {
    static TABLE: std::sync::OnceLock<Vec<Option<Key>>> = std::sync::OnceLock::new();
    if !circuit.heights().contains(&log_height) {
        return None;
    }
    let mut at = (log_height - circuit.heights().start()) as usize;
    for earlier in Circuit::ALL.into_iter().take_while(|&c| c != circuit) {
        at += earlier.heights().count();
    }
    // The file is part of the build, so a damaged one is caught by any test.
    TABLE.get_or_init(|| decode_keys(KEYS).expect("keys.bin is damaged")).get(at)?.as_ref()
}

/// Read a proof, accepting only the bytes that writing it gives.
pub fn decode_proof(bytes: &[u8]) -> Option<Proof<Config>> {
    if bytes.len() > MAX_PROOF_BYTES {
        return None;
    }
    let proof: Proof<Config> = postcard::from_bytes(bytes).ok()?;
    (postcard::to_allocvec(&proof).ok()? == bytes).then_some(proof)
}

pub fn encode_proof(proof: &Proof<Config>) -> Vec<u8> {
    postcard::to_allocvec(proof).expect("a proof serializes")
}

/// Check a proof against a stored key. A macro because the bounds uni-stark
/// puts on an AIR differ between debug and release builds.
///
/// The library is written to return errors on bad proofs. Catching a panic as
/// well means that a case it missed refuses one transaction and does not stop
/// the node.
macro_rules! check_proof {
    ($circuit:expr, $air:expr, $log_height:expr, $proof:expr, $public:expr) => {
        match $crate::verifier::key($circuit, $log_height) {
            Some(key) => std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let cfg = $crate::config::config($crate::config::Fri::default());
                p3_uni_stark::verify_with_preprocessed(&cfg, &$air, $proof, $public, Some(key)).is_ok()
            }))
            .unwrap_or(false),
            None => false,
        }
    };
}
pub(crate) use check_proof;

/// A root as L1 stores it: eight elements, little-endian.
pub fn digest_to_bytes(digest: &Digest) -> [u8; 32] {
    let mut out = [0; 32];
    for (chunk, element) in out.chunks_exact_mut(4).zip(digest) {
        chunk.copy_from_slice(&element.as_canonical_u32().to_le_bytes());
    }
    out
}

/// None if an element is not in its canonical form.
pub fn digest_from_bytes(bytes: &[u8; 32]) -> Option<Digest> {
    let mut out = [F::ZERO; DIGEST_ELEMS];
    for (element, chunk) in out.iter_mut().zip(bytes.chunks_exact(4)) {
        let value = u32::from_le_bytes(chunk.try_into().ok()?);
        if value >= F::ORDER_U32 {
            return None;
        }
        *element = F::from_u32(value);
    }
    Some(out)
}

/// One entry of an exit list: the account as the proven root holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitRecord {
    pub index: u32,
    pub balance: u64,
    pub counter: u32,
    pub owner: [u8; 32],
}

/// The digest over an exit list. Entries have to be in range first.
fn exit_records_digest(h: &Hasher, records: &[ExitRecord]) -> Digest {
    let mut acc = [F::ZERO; DIGEST_ELEMS];
    for r in records {
        let mut elements = vec![
            F::from_u32(r.index),
            F::from_u64(r.balance & ((1 << LIMB_BITS) - 1)),
            F::from_u64(r.balance >> LIMB_BITS),
            F::from_u32(r.counter),
        ];
        elements.extend_from_slice(&pkh_to_limbs(&r.owner));
        acc = h.compress(acc, h.hash_tree(&elements));
    }
    acc
}

/// Whether the accounts are in the state under `root` as listed.
///
/// This says nothing about whether they may be paid: repeats, zero balances
/// and earlier claims are for the caller.
pub fn verify_exits(
    root: &Digest,
    records: &[ExitRecord],
    log_height: u32,
    proof: &Proof<Config>,
) -> bool {
    if !EXIT_HEIGHTS.contains(&log_height)
        || records.is_empty()
        || records.len() > (1usize << log_height) / ROWS_PER_EXIT
        || records.iter().any(|r| {
            r.index >= 1 << PATH_LEVELS
                || r.balance >= 1 << (2 * LIMB_BITS)
                || r.counter >= F::ORDER_U32
        })
    {
        return false;
    }
    let public = [*root, exit_records_digest(&Hasher::new(), records)].concat();
    let air = ExitAir::with_height(1 << log_height);
    check_proof!(Circuit::Exit, air, log_height, proof, &public)
}

/// Prove that accounts are in the state as they stand, for a wallet that
/// forces its way out. Returns the list to publish, the height and the proof.
///
/// # Panics
///
/// If the list is empty or longer than the largest height holds.
pub fn prove_exits(tree: &StateTree, indices: &[u32]) -> (Vec<ExitRecord>, u32, Proof<Config>) {
    let rows = (indices.len() * ROWS_PER_EXIT).next_power_of_two();
    let log_height = rows.trailing_zeros().max(*EXIT_HEIGHTS.start());
    let exits: Vec<Exit> = indices.iter().map(|&index| Exit::read(tree, index)).collect();
    let records = exits
        .iter()
        .map(|e| ExitRecord {
            index: e.index,
            balance: e.account.balance,
            counter: e.account.leaf_counter,
            owner: e.account.l1_owner_pkh,
        })
        .collect();
    let (trace, digest) = generate_trace_at(&exits, 1 << log_height);
    let public = [tree.root(), digest].concat();
    let (cfg, air) = (config(Fri::default()), ExitAir::with_height(1 << log_height));
    let (data, _) = setup_preprocessed(&cfg, &air, log_height as usize)
        .expect("preprocessing failed")
        .expect("the AIR has preprocessed columns");
    let proof = prove_with_preprocessed(&cfg, &air, trace, &public, Some(&data))
        .expect("proving failed");
    (records, log_height, proof)
}
