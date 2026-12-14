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
