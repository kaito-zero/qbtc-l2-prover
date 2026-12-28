//! Write the table of verifying keys that L1 ships.
//!
//! The largest transfer key needs about 8 GB of memory. `--max` leaves out the
//! heights above it, which are then refused until somebody adds them.

use std::path::PathBuf;

use clap::Parser;
use qbtc_l2_merkle_air::verifier::{Circuit, encode_keys, key};

#[derive(Parser)]
struct Args {
    /// Largest height to build, as a logarithm.
    #[arg(long, default_value_t = 20)]
    max: u32,
    /// Keep the keys the current table already has.
    #[arg(long)]
    keep: bool,
    #[arg(long)]
    out: PathBuf,
}

fn main() {
    let args = Args::parse();
    let mut keys = Vec::new();
    for circuit in Circuit::ALL {
        for log_height in circuit.heights() {
            let stored = key(circuit, log_height).filter(|_| args.keep).cloned();
            let entry = match stored {
                Some(key) => Some(key),
                None if log_height <= args.max => Some(circuit.build_key(log_height)),
                None => None,
            };
            println!("{circuit:?} 2^{log_height}: {}", if entry.is_some() { "ok" } else { "left out" });
            keys.push(entry);
        }
    }
    std::fs::write(&args.out, encode_keys(&keys)).expect("cannot write the table");
}
