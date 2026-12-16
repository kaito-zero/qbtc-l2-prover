//! Prove one WOTS+ signature's chains and report what it cost.

use std::time::Instant;

use clap::Parser;
use p3_field::PrimeCharacteristicRing;
use p3_mersenne_31::Mersenne31 as F;
use p3_uni_stark::{prove, verify};
use qbtc_l2_merkle_air::chain::{
    CHAINS, ChainAir, ROWS_PER_CHAIN, WIDTH_COLS, generate_batch_trace,
};
use qbtc_l2_merkle_air::config::{Fri, config};
use qbtc_l2_state::hash::{Digest, Hasher};
use qbtc_l2_state::wots::Wots;

#[derive(Parser)]
#[command(about = "Prove the hash chains of one QBTC L2 WOTS+ signature")]
struct Args {
    #[arg(long, default_value_t = 5)]
    log_blowup: usize,
    #[arg(long, default_value_t = 20)]
    num_queries: usize,
    #[arg(long, default_value_t = 16)]
    query_pow_bits: usize,
    /// Signatures proved together. Must be a power of two.
    #[arg(long, default_value_t = 1)]
    signatures: usize,
    /// Tie the digits to the message. One signature only.
    #[arg(long)]
    bind: bool,
    #[arg(long)]
    tsv: bool,
}

fn main() {
    let args = Args::parse();
    let h = Hasher::new();
    let wots = Wots::W4;
    // Each signature gets its own seed and message, so no two traces are
    // copies of one another.
    let signed: Vec<(Vec<Digest>, Vec<u8>, Digest)> = (0..args.signatures)
        .map(|n| {
            let seed: Digest = core::array::from_fn(|i| F::from_u32((i as u32 * 7 + 3) ^ n as u32));
            let message = Wots::message_from_digest(&core::array::from_fn(|i| {
                F::from_u32(0x1234_5678 ^ (i as u32 * 31) ^ (n as u32) << 3)
            }));
            (wots.sign(&h, seed, &message), wots.circuit_digits(&message), message)
        })
        .collect();
    let borrowed: Vec<(&[Digest], &[u8])> =
        signed.iter().map(|(s, d, _)| (s.as_slice(), d.as_slice())).collect();
    let (trace, pk) = generate_batch_trace(&borrowed);

    assert!(
        !args.bind || args.signatures == 1,
        "binding the digits needs a public message, so one signature at a time"
    );
    let air = if args.bind { ChainAir::binding() } else { ChainAir::new() };
    let mut public = pk.to_vec();
    if args.bind {
        public.extend_from_slice(&signed[0].2);
    }

    let cfg = config(Fri {
        log_blowup: args.log_blowup,
        num_queries: args.num_queries,
        query_pow_bits: args.query_pow_bits,
    });

    let start = Instant::now();
    let proof = prove(&cfg, &air, trace, &public).expect("proving failed");
    let prove_seconds = start.elapsed().as_secs_f64();
    verify(&cfg, &air, &proof, &public).expect("proof did not verify");
    let bytes = postcard::to_allocvec(&proof).expect("proof serializes").len();

    let rows = args.signatures * CHAINS * ROWS_PER_CHAIN;
    if args.tsv {
        println!(
            "{}\t{}\t{}\t{}\t{:.3}\t{}\t{:.3}",
            args.signatures,
            rows,
            args.log_blowup,
            args.num_queries,
            prove_seconds,
            bytes,
            bytes as f64 / args.signatures as f64 / 1024.0
        );
    } else {
        println!(
            "{} signatures, {CHAINS} chains each, {rows} rows, {WIDTH_COLS} columns",
            args.signatures
        );
        println!("FRI: blowup {}, {} queries", args.log_blowup, args.num_queries);
        println!("prove: {prove_seconds:.3} s");
        println!("proof: {bytes} bytes ({:.1} KB)", bytes as f64 / 1024.0);
        println!("per signature: {:.2} KB", bytes as f64 / args.signatures as f64 / 1024.0);
        println!("signature on the wire: {} bytes", wots.signature_bytes());
        println!("digits tied to the message: {}", args.bind);
    }
}
