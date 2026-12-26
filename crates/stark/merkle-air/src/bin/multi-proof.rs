//! Prove a list of deposits, openings or live exits and report what it cost.

use std::time::Instant;

use clap::Parser;
use p3_field::PrimeCharacteristicRing;
use p3_mersenne_31::Mersenne31 as F;
use qbtc_l2_merkle_air::batch::{
    Opening, prove_deposits, prove_live_exits, prove_openings, verify_batch,
};
use qbtc_l2_merkle_air::update::PATH_LEVELS;
use qbtc_l2_state::hash::Hasher;
use qbtc_l2_state::state::{Account, StateTree};

#[derive(Parser)]
#[command(about = "Prove many QBTC L2 account updates of one kind")]
struct Args {
    /// Updates in the list.
    #[arg(long, default_value_t = 100)]
    updates: u32,
    /// deposit, opening or exit.
    #[arg(long, default_value = "deposit")]
    kind: String,
}

fn main() {
    let args = Args::parse();
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    let ids: Vec<u32> = (0..args.updates).map(|k| k * 977 + 5).collect();
    let auth_root = core::array::from_fn(|i| F::from_u32(i as u32 + 11));
    if args.kind != "opening" {
        for &id in &ids {
            let account = Account {
                balance: (1 << 30) + u64::from(id),
                leaf_counter: 4,
                l2_auth_root: auth_root,
                l1_owner_pkh: [7; 32],
            };
            tree.set(&h, id, account);
        }
    }
    let old_root = tree.root();
    let payouts = [0x42; 32];
    let start = Instant::now();
    let segment = match args.kind.as_str() {
        "deposit" => {
            let list: Vec<_> = ids.iter().map(|&id| (id, 7_500)).collect();
            prove_deposits(&mut tree, &h, &list, &payouts)
        }
        "opening" => {
            let list: Vec<_> = ids
                .iter()
                .map(|&index| Opening { index, amount: 7_500, auth_root, owner: [7; 32] })
                .collect();
            prove_openings(&mut tree, &h, &list, &payouts)
        }
        "exit" => prove_live_exits(&mut tree, &h, &ids, &payouts),
        other => panic!("no kind called {other}"),
    };
    let proving = start.elapsed();
    let bytes = postcard::to_allocvec(&segment.proof).expect("a proof serializes").len();
    let rows = 1usize << segment.proof.degree_bits;
    let start = Instant::now();
    verify_batch(old_root, tree.root(), &payouts, &[segment]).expect("the proof did not verify");
    println!(
        "{} x{}: {rows} rows, {bytes} bytes, {:.0} an update, proved in {:.0?}, checked in {:.0?} (key setup included)",
        args.kind,
        args.updates,
        bytes as f64 / f64::from(args.updates),
        proving,
        start.elapsed(),
    );
}
