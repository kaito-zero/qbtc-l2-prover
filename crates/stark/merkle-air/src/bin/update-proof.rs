//! Prove one account update and report what it cost.

use std::time::Instant;

use clap::Parser;
use p3_field::PrimeCharacteristicRing;
use p3_mersenne_31::Mersenne31 as F;
use p3_uni_stark::{prove, verify};
use qbtc_l2_merkle_air::config::{Fri, config};
use qbtc_l2_merkle_air::update::{
    Delta, PATH_LEVELS, ROWS, Update, UpdateAir, WIDTH_COLS, generate_trace, public_values,
};
use qbtc_l2_state::hash::Hasher;
use qbtc_l2_state::state::{Account, StateTree};

#[derive(Parser)]
#[command(about = "Prove one QBTC L2 account update")]
struct Args {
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
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    let id = 12_345u32;
    let mut funded = Account::empty();
    funded.balance = (1 << 30) + 1_000;
    funded.leaf_counter = 4;
    funded.l2_auth_root = core::array::from_fn(|i| F::from_u32(i as u32 + 11));
    funded.l1_owner_pkh = [7u8; 32];
    tree.set(&h, id, funded);
    let old_root = tree.root();

    let mut after = funded;
    after.balance -= 7_513;
    after.leaf_counter += 1;
    let delta = Delta { credit: 0, debit: 7_513, counter_step: 1 };
    let update = Update::read(&tree, id, after, delta);
    let (trace, reached_old, reached_new) = generate_trace(&update);

    tree.set(&h, id, after);
    assert_eq!(reached_old, old_root, "the old path must reach the old root");
    assert_eq!(reached_new, tree.root(), "the new path must reach the new root");

    let public = public_values(old_root, tree.root(), &delta, id);
    let air = UpdateAir::new();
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

    if args.tsv {
        println!(
            "{}\t{}\t{}\t{}\t{:.3}\t{}",
            ROWS, WIDTH_COLS, args.log_blowup, args.num_queries, prove_seconds, bytes
        );
    } else {
        println!("{ROWS} rows, {WIDTH_COLS} columns, depth {PATH_LEVELS}");
        println!("FRI: blowup {}, {} queries", args.log_blowup, args.num_queries);
        println!("prove: {prove_seconds:.3} s");
        println!("proof: {bytes} bytes ({:.1} KB)", bytes as f64 / 1024.0);
    }
}
