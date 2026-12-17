//! Prove a batch of transfers and report what it cost.
//!
//! The signature regions are laid out but not yet constrained, so this is the
//! cost of the state transition plus the rows authorisation will fill, not the
//! cost of a finished transfer proof. The row count is final; the constraint
//! count is not.

use std::time::Instant;

use clap::Parser;
use p3_field::PrimeCharacteristicRing;
use p3_mersenne_31::Mersenne31 as F;
use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
use qbtc_l2_merkle_air::config::{Fri, config};
use qbtc_l2_merkle_air::transfer::{
    PATH_LEVELS, ROWS_PER_TRANSFER, TransferAir, WIDTH_COLS, generate_trace, prepare,
};
use qbtc_l2_state::hash::Hasher;
use qbtc_l2_state::keytree::Signer;
use qbtc_l2_state::wots::Wots;
use qbtc_l2_state::state::{Account, StateTree, Transfer};

/// Bytes a transfer costs L1 as data, from the throughput model.
const L1_BYTES_PER_TRANSFER: usize = 30;

/// Block space a batch can use.
const USABLE_BLOCK_BYTES: usize = 4_430_000;

#[derive(Parser)]
#[command(about = "Prove a batch of QBTC L2 transfers")]
struct Args {
    #[arg(long, default_value_t = 1)]
    transfers: usize,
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
    let transfers = match args.fill {
        Some(height) => TransferAir::batch_filling(height),
        None => args.transfers,
    };

    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    // Every sender needs a key tree, since the circuit checks the signature
    // against the root in its leaf. One key each: every transfer here is the
    // account's first, so it spends leaf zero.
    let signers: Vec<Signer> = (0..transfers as u32)
        .map(|n| {
            let seed = core::array::from_fn(|i| F::from_u32(i as u32 + n + 1));
            Signer::new(&h, Wots::W4, seed, 1)
        })
        .collect();
    // Two accounts per transfer, so no transfer touches another's.
    for n in 0..2 * transfers as u32 {
        let mut account = Account::empty();
        account.balance = 1_000_000 + n as u64;
        account.l1_owner_pkh = [n as u8; 32];
        if (n as usize) < signers.len() {
            account.l2_auth_root = signers[n as usize].root();
        }
        tree.set(&h, n * 7919 + 11, account);
    }
    let old_root = tree.root();

    let batch: Vec<_> = (0..transfers as u32)
        .map(|n| {
            let tx = Transfer {
                sender_id: n * 7919 + 11,
                recipient_id: (n + transfers as u32) * 7919 + 11,
                amount: 100 + n as u64,
                fee: 1,
                nonce: 0,
            };
            prepare(&mut tree, &h, &signers[n as usize], &tx)
        })
        .collect();
    let new_root = tree.root();

    let trace = generate_trace(&batch);
    // The two roots, then the fees the batch took, which is what L1 checks
    // against the fees the posted transactions add up to.
    let fees: u64 = batch.iter().map(|w| w.tx.fee).sum();
    let mut public = old_root.to_vec();
    public.extend_from_slice(&new_root);
    public.push(F::from_u64(fees & ((1 << 30) - 1)));
    public.push(F::from_u64(fees >> 30));

    let air = TransferAir::new(transfers);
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

    let per_transfer = bytes as f64 / transfers as f64;
    let l1_per_transfer = per_transfer + L1_BYTES_PER_TRANSFER as f64;
    let per_block = (USABLE_BLOCK_BYTES as f64 / l1_per_transfer) as usize;
    let core_seconds = prove_seconds * 2.0 / transfers as f64;

    if args.tsv {
        println!(
            "{}\t{}\t{}\t{}\t{}\t{:.3}\t{}\t{:.0}\t{:.0}\t{}\t{:.3}",
            transfers,
            transfers * ROWS_PER_TRANSFER,
            air.height(),
            args.log_blowup,
            args.num_queries,
            prove_seconds,
            bytes,
            per_transfer,
            l1_per_transfer,
            per_block,
            core_seconds
        );
    } else {
        println!(
            "{transfers} transfers, {} rows of work in a {}-row trace, {WIDTH_COLS} columns",
            transfers * ROWS_PER_TRANSFER,
            air.height()
        );
        println!("FRI: blowup {}, {} queries", args.log_blowup, args.num_queries);
        println!("prove: {prove_seconds:.3} s ({core_seconds:.3} core-seconds a transfer)");
        println!("proof: {bytes} bytes ({:.1} KB)", bytes as f64 / 1024.0);
        println!("proof per transfer: {per_transfer:.0} bytes");
        println!("with {L1_BYTES_PER_TRANSFER} bytes of data: {l1_per_transfer:.0} bytes");
        println!("transfers per 4.43 MB block: {per_block}");
    }
}
