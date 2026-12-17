//! Prove a batch of forced exits and report what the proof cost.

use std::time::Instant;

use clap::Parser;
use p3_field::PrimeCharacteristicRing;
use p3_mersenne_31::Mersenne31 as F;
use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
use qbtc_l2_merkle_air::config::{Fri, config};
use qbtc_l2_merkle_air::exit::{
    Exit, ExitAir, PATH_LEVELS, ROWS_PER_EXIT, WIDTH_COLS, exit_digest, generate_trace,
};
use qbtc_l2_state::hash::Hasher;
use qbtc_l2_state::state::{Account, StateTree};

/// What L1 is handed per exit besides the proof: the payout output (value 8,
/// owner 32, recovery tag 1) and the account id for the double-claim bitmap.
const L1_BYTES_PER_EXIT: usize = 41 + 4;

/// Block space a batch can use, as Jack sizes it.
const USABLE_BLOCK_BYTES: usize = 4_430_000;

#[derive(Parser)]
#[command(about = "Prove a batch of QBTC L2 forced exits")]
struct Args {
    /// Exits proved together. Any count; the trace is padded to a power of two.
    #[arg(long, default_value_t = 1)]
    exits: usize,

    /// Use the largest batch that fills a trace of this many rows instead.
    #[arg(long)]
    fill: Option<usize>,

    #[arg(long, default_value_t = 5)]
    log_blowup: usize,
    #[arg(long, default_value_t = 20)]
    num_queries: usize,
    #[arg(long, default_value_t = 16)]
    query_pow_bits: usize,
    #[arg(long)]
    tsv: bool,
}

fn main() {
    let args = Args::parse();
    let exits = match args.fill {
        Some(height) => ExitAir::batch_filling(height),
        None => args.exits,
    };

    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    let capacity = 1u64 << PATH_LEVELS;
    let ids: Vec<u32> = (0..exits as u64)
        .map(|i| (i.wrapping_mul(2_654_435_761) % capacity) as u32)
        .collect();
    for (n, &id) in ids.iter().enumerate() {
        let mut account = Account::empty();
        account.balance = 100_000 + n as u64;
        account.leaf_counter = n as u32;
        account.l2_auth_root = core::array::from_fn(|i| F::from_u32(i as u32 + 3));
        account.l1_owner_pkh = [(n as u8).wrapping_add(31); 32];
        tree.set(&h, id, account);
    }
    let root = tree.root();

    let list: Vec<Exit> = ids.iter().map(|&id| Exit::read(&tree, id)).collect();
    let (trace, digest) = generate_trace(&list);
    assert_eq!(digest, exit_digest(&list), "the trace disagrees with L1's digest");

    let mut public = root.to_vec();
    public.extend_from_slice(&digest);

    let air = ExitAir::new(exits);
    let cfg = config(Fri {
        log_blowup: args.log_blowup,
        num_queries: args.num_queries,
        query_pow_bits: args.query_pow_bits,
    });
    let degree_bits = air.height().trailing_zeros() as usize;
    let (prover_data, vk) = setup_preprocessed(&cfg, &air, degree_bits)
        .expect("preprocessing failed")
        .expect("the AIR has preprocessed columns");

    let start = Instant::now();
    let proof = prove_with_preprocessed(&cfg, &air, trace, &public, Some(&prover_data))
        .expect("proving failed");
    let prove_seconds = start.elapsed().as_secs_f64();
    verify_with_preprocessed(&cfg, &air, &proof, &public, Some(&vk))
        .expect("proof did not verify");
    let bytes = postcard::to_allocvec(&proof).expect("proof serializes").len();

    let per_exit = bytes as f64 / exits as f64;
    let l1_per_exit = per_exit + L1_BYTES_PER_EXIT as f64;
    let per_block = (USABLE_BLOCK_BYTES as f64 / l1_per_exit) as usize;

    if args.tsv {
        println!(
            "{}\t{}\t{}\t{}\t{}\t{:.3}\t{}\t{:.3}\t{:.0}\t{}",
            exits,
            exits * ROWS_PER_EXIT,
            air.height(),
            args.log_blowup,
            args.num_queries,
            prove_seconds,
            bytes,
            per_exit / 1024.0,
            l1_per_exit,
            per_block
        );
    } else {
        println!(
            "{exits} exits, {} rows of work in a {}-row trace, {WIDTH_COLS} columns",
            exits * ROWS_PER_EXIT,
            air.height()
        );
        println!("FRI: blowup {}, {} queries", args.log_blowup, args.num_queries);
        println!("prove: {prove_seconds:.3} s");
        println!("proof: {bytes} bytes ({:.1} KB)", bytes as f64 / 1024.0);
        println!("proof per exit: {:.0} bytes", per_exit);
        println!("L1 per exit, with the payout and the id: {l1_per_exit:.0} bytes");
        println!("exits per 4.43 MB block: {per_block}");
    }
}
