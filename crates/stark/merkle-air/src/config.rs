//! The proving configuration: Mersenne31 with a Circle PCS and BLAKE3 outer
//! commitments, as agreed for phase 2.
//!
//! BLAKE3 rather than Poseidon2 for the Merkle commitments because the field
//! sweep measured it 1.7 to 3.0 times faster: the commitment hash runs on the
//! host and is never proven in-circuit. That reverses under recursion, which
//! v1 does not use.

use core::marker::PhantomData;

use p3_blake3::Blake3;
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_circle::CirclePcs;
use p3_commit::ExtensionMmcs;
use p3_field::extension::BinomialExtensionField;
use p3_fri::FriParameters;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_mersenne_31::Mersenne31;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::StarkConfig;

pub type Val = Mersenne31;
type Challenge = BinomialExtensionField<Val, 3>;
type FieldHash = SerializingHasher<Blake3>;
type Compress = CompressionFunctionFromHasher<Blake3, 2, 32>;
type ValMmcs = MerkleTreeMmcs<Val, u8, FieldHash, Compress, 2, 32>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
pub type Challenger = SerializingChallenger32<Val, HashChallenger<u8, Blake3, 32>>;
type Pcs = CirclePcs<Val, ValMmcs, ChallengeMmcs>;

pub type Config = StarkConfig<Pcs, Challenge, Challenger>;

/// FRI settings.
///
/// The defaults are the operating point the exit sweep picked: a blowup of 5
/// with 20 queries, where the proof is 44 KB and the size curve has gone flat.
#[derive(Clone, Copy, Debug)]
pub struct Fri {
    pub log_blowup: usize,
    pub num_queries: usize,
    pub query_pow_bits: usize,
}

impl Default for Fri {
    fn default() -> Self {
        Self {
            log_blowup: 5,
            num_queries: 20,
            query_pow_bits: 16,
        }
    }
}

/// Build a config at the given FRI settings.
pub fn config(fri: Fri) -> Config {
    let val_mmcs = ValMmcs::new(FieldHash::new(Blake3 {}), Compress::new(Blake3 {}), 3);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri_params = FriParameters {
        log_blowup: fri.log_blowup,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: fri.num_queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: fri.query_pow_bits,
        mmcs: challenge_mmcs,
    };
    let pcs = Pcs {
        mmcs: val_mmcs,
        fri_params,
        _phantom: PhantomData,
    };
    StarkConfig::new(pcs, Challenger::from_hasher(vec![], Blake3 {}))
}
