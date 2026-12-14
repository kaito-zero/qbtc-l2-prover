//! Prove a batch of exits and report what the proof cost.
//!
//! This replaces the Poseidon2-AIR proxy the earlier sweeps used. That AIR
//! proved bare permutations with nothing tying them into a path, so its sizes
//! were a lower bound on this circuit rather than a measurement of it.

use std::time::Instant;

use clap::Parser;
use p3_uni_stark::{prove, verify};
use qbtc_l2_merkle_air::columns::WIDTH_COLS;
use qbtc_l2_merkle_air::config::{Fri, config};
use qbtc_l2_merkle_air::{MerklePathAir, Opening, generate_trace};
use qbtc_l2_state::hash::Hasher;
use qbtc_l2_state::state::{Account, StateTree};

#[derive(Parser)]
#[command(about = "Prove a batch of QBTC L2 forced exits")]
struct Args {
    /// Depth of the state tree.
    #[arg(long, default_value_t = 32)]
    depth: u32,

    /// Exits proved together. Multiplied by depth it must be a power of two.
    #[arg(long, default_value_t = 1)]
    exits: usize,

    #[arg(long, default_value_t = 5)]
    log_blowup: usize,

    #[arg(long, default_value_t = 20)]
    num_queries: usize,

    #[arg(long, default_value_t = 16)]
    query_pow_bits: usize,

    /// Print one tab-separated row instead of a report, for a sweep.
    #[arg(long)]
    tsv: bool,
}

fn main() {
    let args = Args::parse();

    // A tree holding every account that will exit. Balances differ so that no
    // two leaves are equal.
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, args.depth);
    let ids: Vec<u32> = (0..args.exits as u32).map(|i| i.wrapping_mul(2_654_435_761)).collect();
    for (n, &id) in ids.iter().enumerate() {
        let mut account = Account::empty();
        account.balance = 100_000 + n as u64;
        account.leaf_counter = n as u32;
        tree.set(&h, id, account);
    }
    let root = tree.root();

    let openings: Vec<Opening> = ids.iter().map(|&id| Opening::from_tree(&tree, &h, id)).collect();
    let trace = generate_trace(&openings);
    let rows = args.exits * args.depth as usize;

    let air = MerklePathAir::new(args.depth as usize);
    let cfg = config(Fri {
        log_blowup: args.log_blowup,
        num_queries: args.num_queries,
        query_pow_bits: args.query_pow_bits,
    });

    let start = Instant::now();
    let proof = prove(&cfg, &air, trace, &root).expect("proving failed");
    let prove_seconds = start.elapsed().as_secs_f64();
    verify(&cfg, &air, &proof, &root).expect("proof did not verify");
    let bytes = postcard::to_allocvec(&proof).expect("proof serializes").len();

    // What fits in a block, given the template size nodes actually build and
    // the bytes a transaction spends on its own overhead.
    const TEMPLATE_BYTES: usize = 4_500_000;
    let per_block = TEMPLATE_BYTES / bytes * args.exits;

    if args.tsv {
        println!(
            "{}\t{}\t{}\t{}\t{}\t{:.3}\t{}\t{:.3}\t{}",
            args.depth,
            args.exits,
            rows,
            args.log_blowup,
            args.num_queries,
            prove_seconds,
            bytes,
            bytes as f64 / args.exits as f64 / 1024.0,
            per_block
        );
    } else {
        println!("depth {}, {} exits, {rows} rows, {WIDTH_COLS} columns", args.depth, args.exits);
        println!("FRI: blowup {}, {} queries", args.log_blowup, args.num_queries);
        println!("prove: {prove_seconds:.3} s");
        println!("proof: {bytes} bytes ({:.1} KB)", bytes as f64 / 1024.0);
        println!("per exit: {:.3} KB", bytes as f64 / args.exits as f64 / 1024.0);
        println!("exits per 4.5 MB block: {per_block}");
    }
}
