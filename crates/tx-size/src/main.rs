// Mirrors Q-Jack-core/quantum-btc src/transaction.rs at cf2c93a, so that
// bincode reports the real on-the-wire size of a transaction.
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct TxWitness { signature: Vec<u8>, public_key: Vec<u8> }
#[derive(Serialize, Deserialize)]
struct TxIn { previous_output_hash: [u8; 32], vout: u32 }
#[derive(Serialize, Deserialize)]
struct RecoveryInfo { recovery_hash: [u8; 32], activation_delay: u64 }
#[derive(Serialize, Deserialize)]
struct TxOut { value: u64, public_key_hash: [u8; 32], recovery: Option<RecoveryInfo> }
#[derive(Serialize, Deserialize)]
struct Transaction { inputs: Vec<TxIn>, outputs: Vec<TxOut>, witnesses: Vec<TxWitness> }


/// Block limits from src/config.rs at cf2c93a.
mod limits {
    /// Hard cap a node will accept.
    pub const MAX_BLOCK_SIZE_BYTES: usize = 8 * 1024 * 1024;
    /// Largest block the node builds itself, so this is what the network produces.
    pub const MAX_TEMPLATE_BLOCK_BYTES: usize = 4_500_000;
    /// Kept free for the header and coinbase when packing.
    pub const BLOCK_TEMPLATE_RESERVE_BYTES: usize = 64 * 1024;
    pub const MAX_BLOCK_WEIGHT: u64 = 32_000_000;
    pub const MAX_BLOCK_SIGOPS: usize = 80_000;
    /// ASERT target spacing, seconds.
    pub const BLOCK_SPACING_S: f64 = 600.0;
}

/// Weight units, as Transaction::get_weight() computes them.
fn weight(n_in: usize, n_out: usize, physical: usize) -> u64 {
    ((n_in * 41 + n_out * 40) * 3 + physical) as u64
}

fn tx(n_in: usize, n_out: usize) -> Transaction {
    Transaction {
        inputs: (0..n_in).map(|_| TxIn { previous_output_hash: [0; 32], vout: 0 }).collect(),
        outputs: (0..n_out).map(|_| TxOut { value: 0, public_key_hash: [0; 32], recovery: None }).collect(),
        witnesses: (0..n_in).map(|_| TxWitness {
            signature: vec![0u8; 3309],   // ML-DSA-65, FIPS 204
            public_key: vec![0u8; 1952],
        }).collect(),
    }
}

fn main() {
    println!("QBTC L1 transaction size on the wire (bincode 1.3, as the node serialises it)");
    println!("============================================================================");
    for (i, o) in [(1usize, 2usize), (1, 1), (2, 2)] {
        let full = bincode::serialize(&tx(i, o)).unwrap().len();
        let t = tx(i, o);
        let core = bincode::serialize(&(&t.inputs, &t.outputs)).unwrap().len();
        println!(
            "  {i} in / {o} out: {full:>6} bytes total   core {core:>4}   witness {:>6}",
            full - core - 8
        );
    }

    // On-chain DA for the L2 posts a state diff for each modified account
    // instead of the transaction. A transfer modifies two accounts.
    let l1 = bincode::serialize(&tx(1, 2)).unwrap().len() as f64;
    println!("\nCompression of on-chain DA against a 1-in/2-out L1 transfer:");
    println!("  bytes/account   accounts/transfer   diff bytes   compression");
    for bytes_per_account in [30usize, 35, 40] {
        for accounts in [2usize] {
            let diff = (bytes_per_account * accounts) as f64;
            println!(
                "  {bytes_per_account:>13}   {accounts:>17}   {diff:>10.0}   {:>10.0}x",
                l1 / diff
            );
        }
    }
    println!("\nSo the 80-100x figure holds at the optimistic end of 30-40 bytes per");
    println!("account; across that whole range it is about 68-90x. Note the two sides");
    println!("use different state models (L1 UTXO against an L2 account tree), and a");
    println!("transaction spending more inputs compresses better: a 2-in/2-out transfer");
    println!("is {:.0}x at 35 bytes per account.",
        bincode::serialize(&tx(2, 2)).unwrap().len() as f64 / 70.0);

    throughput(l1 as usize);
}

/// What the compression is worth in transactions per second, and where the
/// ceiling actually sits.
fn throughput(l1_tx_bytes: usize) {
    use limits::*;
    let usable = MAX_TEMPLATE_BLOCK_BYTES - BLOCK_TEMPLATE_RESERVE_BYTES;
    let w = weight(1, 2, l1_tx_bytes);

    println!("\n\nThroughput");
    println!("==========");
    println!("Block limits: {MAX_TEMPLATE_BLOCK_BYTES} bytes built (hard cap {MAX_BLOCK_SIZE_BYTES}),");
    println!("{MAX_BLOCK_WEIGHT} WU, {MAX_BLOCK_SIGOPS} sigops, {BLOCK_SPACING_S:.0} s spacing.");

    println!("\nL1 today, 1-in/2-out transfers ({l1_tx_bytes} bytes, {w} WU, 1 sigop each):");
    let by_bytes = usable / l1_tx_bytes;
    let by_weight = (MAX_BLOCK_WEIGHT / w) as usize;
    println!("  limited by bytes:   {by_bytes:>7} tx/block");
    println!("  limited by weight:  {by_weight:>7} tx/block");
    println!("  limited by sigops:  {MAX_BLOCK_SIGOPS:>7} tx/block");
    let l1_tps = by_bytes.min(by_weight).min(MAX_BLOCK_SIGOPS);
    println!("  -> bytes bind: {l1_tps} tx/block = {:.2} tx/s", l1_tps as f64 / BLOCK_SPACING_S);

    // The L2 posts state diffs instead. There is no data-carrying output in
    // TxOut (value, public_key_hash, recovery), so a diff cannot simply be
    // attached to a transaction: either the node gains a data output, or the
    // diff is carried 32 bytes at a time in public_key_hash fields.
    println!("\nL2 with on-chain DA, 70 bytes of state diff per transfer:");
    for (label, overhead) in [
        ("with a data output (needs a node change)", 1.0),
        ("carried in 32-byte public_key_hash outputs", 41.0 / 32.0),
    ] {
        let bytes_per_tx = 70.0 * overhead;
        let per_block = (usable as f64 / bytes_per_tx) as usize;
        println!(
            "  {label:<42} {per_block:>7} tx/block = {:>6.0} tx/s",
            per_block as f64 / BLOCK_SPACING_S
        );
    }

    // Proving has to keep up with whatever DA allows.
    println!("\nProving, at the measured 13.8 ms/tx on 2 cores:");
    let per_block_2c = (BLOCK_SPACING_S / 0.0138) as usize;
    println!("  {per_block_2c} tx per 600 s block = {:.0} tx/s", per_block_2c as f64 / BLOCK_SPACING_S);
    let da_limited = (usable as f64 / (70.0 * 41.0 / 32.0)) as usize;
    println!(
        "  to fill the DA ceiling of {da_limited} tx/block needs {:.1} cores at that rate",
        2.0 * da_limited as f64 * 0.0138 / BLOCK_SPACING_S
    );
    println!("\n  So DA and proving land within the same order of magnitude, and proving");
    println!("  is the side that needs more cores or a GPU. That is what phase 3 is for.");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bincode 1.3 with the default config: Vec length as u64, fixed-width
    /// integers, Option as a one-byte tag. The sizes below are arithmetic on
    /// that layout, so a change of bincode config would break these first.
    #[test]
    fn sizes_match_the_hand_calculation() {
        // inputs   8 + 1*(32+4)                      =    44
        // outputs  8 + 2*(8+32+1)                    =    90
        // witness  8 + 1*(8+3309 + 8+1952)           = 5,285
        assert_eq!(bincode::serialize(&tx(1, 2)).unwrap().len(), 44 + 90 + 5285);
    }

    #[test]
    fn witness_dominates() {
        let t = tx(1, 2);
        let core = bincode::serialize(&(&t.inputs, &t.outputs)).unwrap().len();
        let total = bincode::serialize(&t).unwrap().len();
        // The signature and public key are over 97% of the transaction.
        assert!((total - core) as f64 / total as f64 > 0.97);
    }
}
