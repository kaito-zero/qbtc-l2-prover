//! Proving cost of one fixed AIR across STARK fields and Merkle hashes.
//!
//! Phase 1 of the plan: answer "M31/Circle or Goldilocks, Poseidon2 or BLAKE3"
//! with measurements. Plonky3's own example binary covers only the 31-bit
//! fields with Poseidon2 or Keccak, so this adds Goldilocks and BLAKE3 and puts
//! all six combinations behind one interface.
//!
//! The workload is deliberately held fixed: the Keccak-f[1600] AIR, which is
//! bit-oriented and so expresses the same constraint system over every field.
//! That isolates the field and the Merkle hash as the only variables. It is not
//! the workload the L2 will actually prove; it is the one that makes the
//! comparison honest.
//!
//!     cargo run --release -- --field goldilocks --merkle-hash blake3
//!
//! Output is one TSV row per run, with the same columns as
//! `results/primitives.tsv` so the two sets of measurements merge.

use std::time::Instant;

use clap::{Parser, ValueEnum};
use p3_challenger::{DuplexChallenger, HashChallenger, SerializingChallenger32, SerializingChallenger64};
use p3_circle::CirclePcs;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::Field;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_keccak_air::{KeccakAir, generate_trace_rows};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{
    CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher, TruncatedPermutation,
};
use p3_uni_stark::{StarkConfig, prove, verify};
use rand::rngs::SmallRng;
use rand::{RngExt, SeedableRng};

/// Rows of trace per Keccak-f permutation, fixed by the AIR.
const ROWS_PER_PERMUTATION: usize = 24;

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum FieldChoice {
    /// 64-bit, two-adic. Products of two 32-bit values fit natively.
    Goldilocks,
    /// 31-bit, two-adic, Montgomery.
    BabyBear,
    /// 31-bit, not two-adic: proved with the Circle STARK instead of FRI over a
    /// multiplicative coset.
    Mersenne31,
}

/// Which AIR is proved. The field comparison holds this fixed; the exit-proof
/// question needs a narrow one.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Objective {
    /// Keccak-f[1600]. Bit-oriented, so it means the same thing over every
    /// field, which is what makes the field comparison fair. About 2,600
    /// columns wide.
    Keccak,
    /// The Poseidon2 permutation, width 16. Narrow, and the primitive an exit
    /// circuit is actually built from: a Merkle path is one of these per level.
    Poseidon2,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum MerkleHash {
    /// Field-native, cheap to prove, more expensive to compute on the host.
    Poseidon2,
    /// Byte-oriented, very cheap on the host, expensive to prove. Only ever
    /// used for commitments the verifier recomputes, never inside a circuit.
    Blake3,
}

#[derive(Parser)]
#[command(about = "Proving cost of the Keccak AIR across fields and Merkle hashes")]
struct Args {
    #[arg(long, value_enum)]
    field: FieldChoice,
    #[arg(long, value_enum)]
    merkle_hash: MerkleHash,
    /// Which AIR to prove. The Poseidon2 objective is implemented for
    /// Mersenne31 with BLAKE3 commitments only, which is the configuration
    /// phases 0 and 1 settled on.
    #[arg(long, value_enum, default_value = "keccak")]
    objective: Objective,
    /// Trace length as a power of two. 2^14 gives 682 permutations.
    #[arg(long, default_value_t = 14)]
    log_trace_length: usize,
    /// Print a header row before the result.
    #[arg(long)]
    header: bool,
    /// FRI blowup as a power of two. Larger means a bigger evaluation domain,
    /// so slower proving, but fewer queries are needed for the same soundness.
    #[arg(long, default_value_t = 1)]
    log_blowup: usize,
    /// FRI query count.
    #[arg(long, default_value_t = 100)]
    num_queries: usize,
    /// Grinding bits before the query phase.
    #[arg(long, default_value_t = 16)]
    query_pow_bits: usize,
}

/// FRI parameters, exposed because they are the knob that trades proving time
/// against proof size. Soundness in the query phase goes roughly as
/// `num_queries * log_blowup`, so holding that product fixed while raising the
/// blowup is the way to shrink a proof without weakening it.
#[derive(Copy, Clone, Debug)]
struct FriOpts {
    log_blowup: usize,
    num_queries: usize,
    query_pow_bits: usize,
}

impl FriOpts {
    fn build<M>(&self, mmcs: M) -> FriParameters<M> {
        FriParameters {
            log_blowup: self.log_blowup,
            log_final_poly_len: 0,
            max_log_arity: 1,
            num_queries: self.num_queries,
            batch_proof_of_work_bits: 0,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: self.query_pow_bits,
            mmcs,
        }
    }
}

/// What one run produced.
struct Run {
    permutations: usize,
    prove_seconds: f64,
    proof_bytes: usize,
    /// Degree of the extension field the challenges live in. The same FRI
    /// parameters give different soundness over different degrees, so this has
    /// to travel with the timing or the rows are not comparable.
    ext_degree: usize,
}

fn permutations_for(log_trace_length: usize) -> usize {
    (1usize << log_trace_length) / ROWS_PER_PERMUTATION
}

/// Two-adic fields with a Poseidon2 Merkle tree, width 8 (Goldilocks).
fn goldilocks_poseidon2(log_len: usize, fri: FriOpts) -> Run {
    use p3_goldilocks::{Goldilocks, Poseidon2Goldilocks};

    type Val = Goldilocks;
    type Challenge = BinomialExtensionField<Val, 2>;
    type Perm = Poseidon2Goldilocks<8>;

    let mut rng = SmallRng::seed_from_u64(1);
    let perm = Perm::new_from_rng_128(&mut rng);

    type MyHash = PaddingFreeSponge<Perm, 8, 4, 4>;
    type MyCompress = TruncatedPermutation<Perm, 2, 4, 8>;
    type ValPacking = <Val as Field>::Packing;
    type ValMmcs = MerkleTreeMmcs<ValPacking, ValPacking, MyHash, MyCompress, 2, 4>;
    type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
    type Dft = Radix2DitParallel<Val>;
    type Challenger = DuplexChallenger<Val, Perm, 8, 4>;
    type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;

    let val_mmcs = ValMmcs::new(MyHash::new(perm.clone()), MyCompress::new(perm.clone()), 0);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri_params = fri.build(challenge_mmcs);
    let log_blowup = fri_params.log_blowup;

    let n = permutations_for(log_len);
    let inputs = (0..n).map(|_| rng.random()).collect::<Vec<_>>();
    let trace = generate_trace_rows::<Val>(inputs, log_blowup);

    let pcs = Pcs::new(Dft::default(), val_mmcs, fri_params);
    let config = StarkConfig::new(pcs, Challenger::new(perm));

    let t = Instant::now();
    let proof = prove(&config, &KeccakAir {}, trace, &[]).unwrap();
    let prove_seconds = t.elapsed().as_secs_f64();
    verify(&config, &KeccakAir {}, &proof, &[]).expect("proof did not verify");

    Run {
        permutations: n,
        prove_seconds,
        proof_bytes: postcard::to_allocvec(&proof).unwrap().len(),
        ext_degree: 2,
    }
}

/// Goldilocks with a BLAKE3 Merkle tree. BLAKE3 is a byte hash, so the field
/// elements are serialised into it and the challenger works over bytes.
fn goldilocks_blake3(log_len: usize, fri: FriOpts) -> Run {
    use p3_blake3::Blake3;
    use p3_goldilocks::Goldilocks;

    type Val = Goldilocks;
    type Challenge = BinomialExtensionField<Val, 2>;
    type FieldHash = SerializingHasher<Blake3>;
    type MyCompress = CompressionFunctionFromHasher<Blake3, 2, 32>;
    type ValMmcs = MerkleTreeMmcs<Val, u8, FieldHash, MyCompress, 2, 32>;
    type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
    type Dft = Radix2DitParallel<Val>;
    type Challenger = SerializingChallenger64<Val, HashChallenger<u8, Blake3, 32>>;
    type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;

    let val_mmcs = ValMmcs::new(FieldHash::new(Blake3 {}), MyCompress::new(Blake3 {}), 3);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri_params = fri.build(challenge_mmcs);
    let log_blowup = fri_params.log_blowup;

    let mut rng = SmallRng::seed_from_u64(1);
    let n = permutations_for(log_len);
    let inputs = (0..n).map(|_| rng.random()).collect::<Vec<_>>();
    let trace = generate_trace_rows::<Val>(inputs, log_blowup);

    let pcs = Pcs::new(Dft::default(), val_mmcs, fri_params);
    let config = StarkConfig::new(pcs, Challenger::from_hasher(vec![], Blake3 {}));

    let t = Instant::now();
    let proof = prove(&config, &KeccakAir {}, trace, &[]).unwrap();
    let prove_seconds = t.elapsed().as_secs_f64();
    verify(&config, &KeccakAir {}, &proof, &[]).expect("proof did not verify");

    Run {
        permutations: n,
        prove_seconds,
        proof_bytes: postcard::to_allocvec(&proof).unwrap().len(),
        ext_degree: 2,
    }
}

/// BabyBear with a Poseidon2 Merkle tree, widths 16 and 24.
fn baby_bear_poseidon2(log_len: usize, fri: FriOpts) -> Run {
    use p3_baby_bear::{BabyBear, Poseidon2BabyBear};

    type Val = BabyBear;
    type Challenge = BinomialExtensionField<Val, 4>;
    type Perm16 = Poseidon2BabyBear<16>;
    type Perm24 = Poseidon2BabyBear<24>;

    let mut rng = SmallRng::seed_from_u64(1);
    let perm16 = Perm16::new_from_rng_128(&mut rng);
    let perm24 = Perm24::new_from_rng_128(&mut rng);

    type MyHash = PaddingFreeSponge<Perm24, 24, 16, 8>;
    type MyCompress = TruncatedPermutation<Perm16, 2, 8, 16>;
    type ValPacking = <Val as Field>::Packing;
    type ValMmcs = MerkleTreeMmcs<ValPacking, ValPacking, MyHash, MyCompress, 2, 8>;
    type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
    type Dft = Radix2DitParallel<Val>;
    type Challenger = DuplexChallenger<Val, Perm24, 24, 16>;
    type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;

    let val_mmcs = ValMmcs::new(
        MyHash::new(perm24.clone()),
        MyCompress::new(perm16.clone()),
        0,
    );
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri_params = fri.build(challenge_mmcs);
    let log_blowup = fri_params.log_blowup;

    let n = permutations_for(log_len);
    let inputs = (0..n).map(|_| rng.random()).collect::<Vec<_>>();
    let trace = generate_trace_rows::<Val>(inputs, log_blowup);

    let pcs = Pcs::new(Dft::default(), val_mmcs, fri_params);
    let config = StarkConfig::new(pcs, Challenger::new(perm24));

    let t = Instant::now();
    let proof = prove(&config, &KeccakAir {}, trace, &[]).unwrap();
    let prove_seconds = t.elapsed().as_secs_f64();
    verify(&config, &KeccakAir {}, &proof, &[]).expect("proof did not verify");

    Run {
        permutations: n,
        prove_seconds,
        proof_bytes: postcard::to_allocvec(&proof).unwrap().len(),
        ext_degree: 4,
    }
}

/// BabyBear with a BLAKE3 Merkle tree.
fn baby_bear_blake3(log_len: usize, fri: FriOpts) -> Run {
    use p3_baby_bear::BabyBear;
    use p3_blake3::Blake3;

    type Val = BabyBear;
    type Challenge = BinomialExtensionField<Val, 4>;
    type FieldHash = SerializingHasher<Blake3>;
    type MyCompress = CompressionFunctionFromHasher<Blake3, 2, 32>;
    type ValMmcs = MerkleTreeMmcs<Val, u8, FieldHash, MyCompress, 2, 32>;
    type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
    type Dft = Radix2DitParallel<Val>;
    type Challenger = SerializingChallenger32<Val, HashChallenger<u8, Blake3, 32>>;
    type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;

    let val_mmcs = ValMmcs::new(FieldHash::new(Blake3 {}), MyCompress::new(Blake3 {}), 3);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri_params = fri.build(challenge_mmcs);
    let log_blowup = fri_params.log_blowup;

    let mut rng = SmallRng::seed_from_u64(1);
    let n = permutations_for(log_len);
    let inputs = (0..n).map(|_| rng.random()).collect::<Vec<_>>();
    let trace = generate_trace_rows::<Val>(inputs, log_blowup);

    let pcs = Pcs::new(Dft::default(), val_mmcs, fri_params);
    let config = StarkConfig::new(pcs, Challenger::from_hasher(vec![], Blake3 {}));

    let t = Instant::now();
    let proof = prove(&config, &KeccakAir {}, trace, &[]).unwrap();
    let prove_seconds = t.elapsed().as_secs_f64();
    verify(&config, &KeccakAir {}, &proof, &[]).expect("proof did not verify");

    Run {
        permutations: n,
        prove_seconds,
        proof_bytes: postcard::to_allocvec(&proof).unwrap().len(),
        ext_degree: 4,
    }
}

/// Mersenne31 with a Poseidon2 Merkle tree. Circle STARK, no DFT over a
/// multiplicative coset.
fn mersenne31_poseidon2(log_len: usize, fri: FriOpts) -> Run {
    use core::marker::PhantomData;

    use p3_mersenne_31::{Mersenne31, Poseidon2Mersenne31};

    type Val = Mersenne31;
    type Challenge = BinomialExtensionField<Val, 3>;
    type Perm16 = Poseidon2Mersenne31<16>;
    type Perm24 = Poseidon2Mersenne31<24>;

    let mut rng = SmallRng::seed_from_u64(1);
    let perm16 = Perm16::new_from_rng_128(&mut rng);
    let perm24 = Perm24::new_from_rng_128(&mut rng);

    type MyHash = PaddingFreeSponge<Perm24, 24, 16, 8>;
    type MyCompress = TruncatedPermutation<Perm16, 2, 8, 16>;
    type ValPacking = <Val as Field>::Packing;
    type ValMmcs = MerkleTreeMmcs<ValPacking, ValPacking, MyHash, MyCompress, 2, 8>;
    type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
    type Challenger = DuplexChallenger<Val, Perm24, 24, 16>;
    type Pcs = CirclePcs<Val, ValMmcs, ChallengeMmcs>;

    let val_mmcs = ValMmcs::new(
        MyHash::new(perm24.clone()),
        MyCompress::new(perm16.clone()),
        0,
    );
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri_params = fri.build(challenge_mmcs);
    let log_blowup = fri_params.log_blowup;

    let n = permutations_for(log_len);
    let inputs = (0..n).map(|_| rng.random()).collect::<Vec<_>>();
    let trace = generate_trace_rows::<Val>(inputs, log_blowup);

    let pcs = Pcs {
        mmcs: val_mmcs,
        fri_params,
        _phantom: PhantomData,
    };
    let config = StarkConfig::new(pcs, Challenger::new(perm24));

    let t = Instant::now();
    let proof = prove(&config, &KeccakAir {}, trace, &[]).unwrap();
    let prove_seconds = t.elapsed().as_secs_f64();
    verify(&config, &KeccakAir {}, &proof, &[]).expect("proof did not verify");

    Run {
        permutations: n,
        prove_seconds,
        proof_bytes: postcard::to_allocvec(&proof).unwrap().len(),
        ext_degree: 3,
    }
}

/// Mersenne31 with a BLAKE3 Merkle tree.
fn mersenne31_blake3(log_len: usize, fri: FriOpts) -> Run {
    use core::marker::PhantomData;

    use p3_blake3::Blake3;
    use p3_mersenne_31::Mersenne31;

    type Val = Mersenne31;
    type Challenge = BinomialExtensionField<Val, 3>;
    type FieldHash = SerializingHasher<Blake3>;
    type MyCompress = CompressionFunctionFromHasher<Blake3, 2, 32>;
    type ValMmcs = MerkleTreeMmcs<Val, u8, FieldHash, MyCompress, 2, 32>;
    type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
    type Challenger = SerializingChallenger32<Val, HashChallenger<u8, Blake3, 32>>;
    type Pcs = CirclePcs<Val, ValMmcs, ChallengeMmcs>;

    let val_mmcs = ValMmcs::new(FieldHash::new(Blake3 {}), MyCompress::new(Blake3 {}), 3);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri_params = fri.build(challenge_mmcs);
    let log_blowup = fri_params.log_blowup;

    let mut rng = SmallRng::seed_from_u64(1);
    let n = permutations_for(log_len);
    let inputs = (0..n).map(|_| rng.random()).collect::<Vec<_>>();
    let trace = generate_trace_rows::<Val>(inputs, log_blowup);

    let pcs = Pcs {
        mmcs: val_mmcs,
        fri_params,
        _phantom: PhantomData,
    };
    let config = StarkConfig::new(pcs, Challenger::from_hasher(vec![], Blake3 {}));

    let t = Instant::now();
    let proof = prove(&config, &KeccakAir {}, trace, &[]).unwrap();
    let prove_seconds = t.elapsed().as_secs_f64();
    verify(&config, &KeccakAir {}, &proof, &[]).expect("proof did not verify");

    Run {
        permutations: n,
        prove_seconds,
        proof_bytes: postcard::to_allocvec(&proof).unwrap().len(),
        ext_degree: 3,
    }
}

/// The Poseidon2 permutation AIR over Mersenne31, committed with BLAKE3.
///
/// One permutation per row, so a Merkle path of depth 32 is a 32-row trace.
/// `p3-poseidon2-air` is deprecated upstream as of 0.9.0 but is the current API
/// at the commit this repository pins, and a hand-written Poseidon2 AIR is the
/// next piece of work regardless.
#[allow(deprecated)]
fn mersenne31_blake3_poseidon2_air(log_len: usize, fri: FriOpts) -> Run {
    use core::marker::PhantomData;

    use p3_blake3::Blake3;
    use p3_mersenne_31::{
        GenericPoseidon2LinearLayersMersenne31, MERSENNE31_POSEIDON2_HALF_FULL_ROUNDS,
        MERSENNE31_POSEIDON2_PARTIAL_ROUNDS_16, MERSENNE31_S_BOX_DEGREE, Mersenne31,
    };
    use p3_poseidon2_air::{Poseidon2Air, RoundConstants, generate_trace_rows};

    type Val = Mersenne31;
    type Challenge = BinomialExtensionField<Val, 3>;
    type FieldHash = SerializingHasher<Blake3>;
    type MyCompress = CompressionFunctionFromHasher<Blake3, 2, 32>;
    type ValMmcs = MerkleTreeMmcs<Val, u8, FieldHash, MyCompress, 2, 32>;
    type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
    type Challenger = SerializingChallenger32<Val, HashChallenger<u8, Blake3, 32>>;
    type Pcs = CirclePcs<Val, ValMmcs, ChallengeMmcs>;

    const WIDTH: usize = 16;
    const SBOX_DEGREE: u64 = MERSENNE31_S_BOX_DEGREE;
    const SBOX_REGISTERS: usize = 1;
    const PARTIAL_ROUNDS: usize = MERSENNE31_POSEIDON2_PARTIAL_ROUNDS_16;
    const HALF_FULL_ROUNDS: usize = MERSENNE31_POSEIDON2_HALF_FULL_ROUNDS;

    let val_mmcs = ValMmcs::new(FieldHash::new(Blake3 {}), MyCompress::new(Blake3 {}), 3);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri_params = fri.build(challenge_mmcs);
    let log_blowup = fri_params.log_blowup;

    let mut rng = SmallRng::seed_from_u64(1);
    let constants: RoundConstants<Val, WIDTH, HALF_FULL_ROUNDS, PARTIAL_ROUNDS> =
        RoundConstants::from_rng(&mut rng);
    let air: Poseidon2Air<
        Val,
        GenericPoseidon2LinearLayersMersenne31,
        WIDTH,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
    > = Poseidon2Air::new(constants.clone());

    let n = 1usize << log_len;
    let inputs: Vec<[Val; WIDTH]> = (0..n).map(|_| rng.random()).collect();
    let trace = generate_trace_rows::<
        Val,
        GenericPoseidon2LinearLayersMersenne31,
        WIDTH,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
    >(inputs, &constants, log_blowup);
    let width = trace.values.len() / n;

    let pcs = Pcs {
        mmcs: val_mmcs,
        fri_params,
        _phantom: PhantomData,
    };
    let config = StarkConfig::new(pcs, Challenger::from_hasher(vec![], Blake3 {}));

    let t = Instant::now();
    let proof = prove(&config, &air, trace, &[]).unwrap();
    let prove_seconds = t.elapsed().as_secs_f64();
    verify(&config, &air, &proof, &[]).expect("proof did not verify");
    eprintln!("Poseidon2 AIR: {width} columns, {n} permutations");

    Run {
        permutations: n,
        prove_seconds,
        proof_bytes: postcard::to_allocvec(&proof).unwrap().len(),
        ext_degree: 3,
    }
}

fn main() {
    let args = Args::parse();

    let fri = FriOpts {
        log_blowup: args.log_blowup,
        num_queries: args.num_queries,
        query_pow_bits: args.query_pow_bits,
    };

    if args.objective == Objective::Poseidon2 {
        assert!(
            args.field == FieldChoice::Mersenne31 && args.merkle_hash == MerkleHash::Blake3,
            "the poseidon2 objective is implemented for mersenne31 with blake3 only"
        );
    }

    let run = if args.objective == Objective::Poseidon2 {
        mersenne31_blake3_poseidon2_air(args.log_trace_length, fri)
    } else {
        match (args.field, args.merkle_hash) {
        (FieldChoice::Goldilocks, MerkleHash::Poseidon2) => {
            goldilocks_poseidon2(args.log_trace_length, fri)
        }
        (FieldChoice::Goldilocks, MerkleHash::Blake3) => goldilocks_blake3(args.log_trace_length, fri),
        (FieldChoice::BabyBear, MerkleHash::Poseidon2) => baby_bear_poseidon2(args.log_trace_length, fri),
        (FieldChoice::BabyBear, MerkleHash::Blake3) => baby_bear_blake3(args.log_trace_length, fri),
        (FieldChoice::Mersenne31, MerkleHash::Poseidon2) => {
            mersenne31_poseidon2(args.log_trace_length, fri)
        }
        (FieldChoice::Mersenne31, MerkleHash::Blake3) => mersenne31_blake3(args.log_trace_length, fri),
        }
    };

    let pcs = match args.field {
        FieldChoice::Mersenne31 => "circle",
        _ => "two-adic-fri",
    };
    let field = match args.field {
        FieldChoice::Goldilocks => "goldilocks",
        FieldChoice::BabyBear => "baby-bear",
        FieldChoice::Mersenne31 => "mersenne-31",
    };
    let hash = match args.merkle_hash {
        MerkleHash::Poseidon2 => "poseidon-2",
        MerkleHash::Blake3 => "blake-3",
    };

    if args.header {
        println!(
            "date\tfield\tpcs\text_degree\tmerkle_hash\tobjective\tlog_trace_len\tlog_blowup\tnum_queries\tpermutations\tprove_s\tus_per_perm\tproof_bytes"
        );
    }
    println!(
        "{}\t{field}\t{pcs}\t{}\t{hash}\t{}\t{}\t{}\t{}\t{}\t{:.3}\t{:.1}\t{}",
        today(),
        run.ext_degree,
        match args.objective { Objective::Keccak => "keccak-f", Objective::Poseidon2 => "poseidon2" },
        args.log_trace_length,
        args.log_blowup,
        args.num_queries,
        run.permutations,
        run.prove_seconds,
        run.prove_seconds * 1e6 / run.permutations as f64,
        run.proof_bytes,
    );
}

/// Days since the Unix epoch, rendered as a date. Avoids a chrono dependency
/// for one field of bookkeeping.
fn today() -> String {
    let days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0) as i64;
    let (mut y, mut d) = (1970i64, days);
    loop {
        let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let len = if leap { 366 } else { 365 };
        if d < len {
            break;
        }
        d -= len;
        y += 1;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let months = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut m = 0;
    while d >= months[m] {
        d -= months[m];
        m += 1;
    }
    format!("{y:04}-{:02}-{:02}", m + 1, d + 1)
}
