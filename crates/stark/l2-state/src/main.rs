//! What one L2 transfer costs the circuit, measured by running it.
//!
//! Every hash goes through the instrumented hasher, so the permutation counts
//! below come from execution rather than from arithmetic on paper. Multiply by
//! the microseconds-per-permutation in `results/` for a proving time.

use p3_field::PrimeCharacteristicRing;
use p3_mersenne_31::Mersenne31 as F;
use qbtc_l2_state::hash::{Counts, Digest, Hasher};
use qbtc_l2_state::state::{Account, StateTree, Transfer, apply_transfer};
use qbtc_l2_state::wots::Wots;

/// Microseconds to prove one Poseidon2 permutation, from
/// `results/primitives.tsv` (Mersenne31, Poseidon2 commitments, 2 cores).
///
/// Conservative: phase 1 found BLAKE3 commitments about twice as fast overall,
/// and that measurement has not been redone for a Poseidon2 AIR yet.
const US_PER_PERMUTATION: f64 = 20.3;

/// Permutations a circuit spends moving one account: hash the old leaf, walk
/// the path to check the old root, hash the new leaf, walk the path again to
/// produce the new root.
fn account_update_cost(h: &Hasher, tree: &StateTree, id: u32, after: &Account) -> Counts {
    let before = tree.account(id);
    let path = tree.path(id);
    let start = h.counts();
    let old_leaf = before.hash(h);
    let _ = StateTree::root_from_path(h, id, old_leaf, &path);
    let new_leaf = after.hash(h);
    let _ = StateTree::root_from_path(h, id, new_leaf, &path);
    h.counts().minus(&start)
}

fn row(label: &str, c: Counts) {
    println!(
        "  {label:<38} {:>6} {:>6} {:>7}",
        c.sponge,
        c.compress,
        c.total()
    );
}

fn main() {
    // Thirty, not the thirty-two first proposed: an exit is one record row,
    // the path, and one accumulator row, and that has to come to a power of
    // two rows because the AIR's row-kind markers are periodic with the exit
    // as their period. See crates/stark/merkle-air.
    let state_depth: u32 = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(30);
    let key_depth: u32 = std::env::args()
        .nth(2)
        .and_then(|a| a.parse().ok())
        .unwrap_or(20);

    let h = Hasher::new();
    let mut tree = StateTree::new(&h, state_depth);

    let seed: Digest = h.hash(&[F::from_u32(1)]);
    let wots = Wots::W4;
    let auth_root = wots.public_key(&h, seed);

    let mut sender = Account::empty();
    sender.balance = 1_000_000_000;
    sender.l2_auth_root = auth_root;
    sender.l1_owner_pkh = [0xa5; 32];
    tree.set(&h, 1, sender.clone());

    let tx = Transfer { sender_id: 1, recipient_id: 2, amount: 50_000, fee: 100, nonce: 0 };

    println!("QBTC L2: permutations the circuit spends on one transfer");
    println!("========================================================");
    println!("State tree depth {state_depth}, WOTS+ key tree depth {key_depth}, w={}.", wots.w());
    println!("Measured by running the operations, not estimated.\n");
    println!("  {:<38} {:>6} {:>6} {:>7}", "", "sponge", "compr", "total");

    // 1. The message the signature commits to.
    h.reset();
    let digest = tx.digest(&h);
    let digest_cost = h.counts();
    row("transaction digest", digest_cost);

    // 2. Verifying the one-time signature. A circuit pays the worst case on
    //    every chain, since the trace shape cannot depend on the digits.
    let sig = wots.sign(&h, seed, &digest);
    h.reset();
    let recovered = wots.verify(&h, &sig, &digest);
    assert_eq!(recovered, auth_root, "the reference signature must verify");
    let verify_actual = h.counts().total();
    let verify_cost = wots.verify_circuit_counts();
    row("WOTS+ verify (circuit worst case)", verify_cost);
    println!(
        "  {:<38} {:>6}  (this signature's digits)",
        "  of which actually walked", verify_actual
    );

    // 3. From the one-time public key up to the account's auth root.
    let key_path = Counts { sponge: 0, compress: key_depth as usize };
    row("WOTS+ key tree path", key_path);

    // 4. Moving the accounts.
    let mut sender_after = sender.clone();
    sender_after.balance -= tx.amount + tx.fee;
    sender_after.leaf_counter += 1;
    let sender_cost = account_update_cost(&h, &tree, 1, &sender_after);
    row("state tree: sender", sender_cost);

    let mut recipient_after = tree.account(2);
    recipient_after.balance += tx.amount;
    let recipient_cost = account_update_cost(&h, &tree, 2, &recipient_after);
    row("state tree: recipient", recipient_cost);

    let mut fee_after = tree.account(0);
    fee_after.balance += tx.fee;
    let fee_cost = account_update_cost(&h, &tree, 0, &fee_after);
    row("state tree: fee account", fee_cost);

    let per_tx = Counts {
        sponge: digest_cost.sponge
            + verify_cost.sponge
            + sender_cost.sponge
            + recipient_cost.sponge,
        compress: digest_cost.compress
            + verify_cost.compress
            + key_path.compress
            + sender_cost.compress
            + recipient_cost.compress,
    };
    let with_fee = Counts {
        sponge: per_tx.sponge + fee_cost.sponge,
        compress: per_tx.compress + fee_cost.compress,
    };

    println!();
    row("TOTAL, fee settled once per batch", per_tx);
    row("TOTAL, fee account touched per tx", with_fee);

    println!("\nAt {US_PER_PERMUTATION} us per permutation (one figure for both widths, so
the millisecond columns below overstate the compressions a little):");
    println!(
        "  fee settled per batch   {:>7.1} ms/tx   {:>6.0} tx/s on one core",
        per_tx.total() as f64 * US_PER_PERMUTATION / 1000.0,
        1e6 / (per_tx.total() as f64 * US_PER_PERMUTATION)
    );
    println!(
        "  fee account per tx      {:>7.1} ms/tx   {:>6.0} tx/s on one core",
        with_fee.total() as f64 * US_PER_PERMUTATION / 1000.0,
        1e6 / (with_fee.total() as f64 * US_PER_PERMUTATION)
    );
    println!(
        "\n  Weighted by trace columns, a transfer is {:.0} width-16 permutations",
        per_tx.weighted()
    );
    println!(
        "  ({} sponge perms at {} columns, {} compressions at {} columns).",
        per_tx.sponge,
        qbtc_l2_state::hash::SPONGE_COLUMNS,
        per_tx.compress,
        qbtc_l2_state::hash::COMPRESS_COLUMNS
    );
    println!(
        "\n  Touching the fee account on every transfer costs {:.0}% more.",
        (with_fee.total() as f64 / per_tx.total() as f64 - 1.0) * 100.0
    );

    // What the signature choice is worth, now that the spec is fixed.
    println!("\nWinternitz parameter, with the rest of the transfer held fixed:");
    let fixed = per_tx.total() - wots.verify_circuit_cost();
    for w in [Wots::W4, Wots::W16] {
        let total = fixed + w.verify_circuit_cost();
        println!(
            "  w={:<3} {:>3} chains   {:>5} perms/tx   {:>6.1} ms/tx   signature {:>5} bytes",
            w.w(),
            w.len(),
            total,
            total as f64 * US_PER_PERMUTATION / 1000.0,
            w.signature_bytes()
        );
    }

    // The state tree depth is a direct, linear cost.
    println!("\nState tree depth, with the rest held fixed:");
    for d in [20usize, 24, 32] {
        let total = per_tx.total() + 4 * (d - state_depth as usize);
        println!(
            "  depth {d:<3} {:>5} perms/tx   {:>6.1} ms/tx   capacity {:>12} accounts",
            total,
            total as f64 * US_PER_PERMUTATION / 1000.0,
            1u64 << d
        );
    }

    let apply = {
        let mut t = StateTree::new(&h, state_depth);
        t.set(&h, 1, sender.clone());
        h.reset();
        apply_transfer(&h, &mut t, &tx, key_depth).expect("the reference transfer must apply");
        h.counts()
    };
    println!(
        "\nFor comparison, the sequencer's own cost to apply the transfer: {} permutations.",
        apply.total()
    );
}
