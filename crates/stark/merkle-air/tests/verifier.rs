//! The side L1 runs: stored keys, exit lists and proofs as bytes.

use std::panic::{AssertUnwindSafe, catch_unwind};

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_mersenne_31::Mersenne31 as F;
use qbtc_l2_merkle_air::exit::PATH_LEVELS;
use qbtc_l2_merkle_air::verifier::{
    Circuit, ExitRecord, MAX_PROOF_BYTES, decode_proof, digest_from_bytes, digest_to_bytes,
    encode_proof, key, prove_exits, verify_exits,
};
use qbtc_l2_state::hash::{Digest, Hasher};
use qbtc_l2_state::state::{Account, StateTree};
use rand::rngs::SmallRng;
use rand::{RngExt, SeedableRng};

fn proven(ids: &[u32]) -> (Digest, Vec<ExitRecord>, Vec<u8>) {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    for (n, &index) in ids.iter().enumerate() {
        tree.set(&h, index, Account {
            balance: (n as u64 + 3) << 31 | 77,
            leaf_counter: n as u32 + 1,
            l2_auth_root: core::array::from_fn(|i| F::from_usize(i + n + 3)),
            l1_owner_pkh: [n as u8 + 200; 32],
        });
    }
    let (records, log_height, proof) = prove_exits(&tree, ids);
    assert_eq!(log_height, 7);
    (tree.root(), records, encode_proof(&proof))
}

#[test]
fn the_table_holds_the_keys_it_should() {
    for circuit in Circuit::ALL {
        let heights = circuit.heights();
        assert!(key(circuit, heights.start() - 1).is_none());
        assert!(key(circuit, heights.end() + 1).is_none());
        for log in heights {
            let stored = key(circuit, log).expect("a key is missing");
            assert_eq!(stored.degree_bits, log as usize);
            // The larger ones take too long here; the ignored test has them.
            if log <= 12 {
                same_key(circuit, log);
            }
        }
    }
}

fn same_key(circuit: Circuit, log: u32) {
    let (stored, built) = (key(circuit, log).unwrap(), circuit.build_key(log));
    assert_eq!(stored.width, built.width, "{circuit:?} 2^{log}");
    assert_eq!(stored.degree_bits, built.degree_bits, "{circuit:?} 2^{log}");
    assert!(stored.commitment == built.commitment, "{circuit:?} 2^{log}");
}

#[test]
#[ignore = "takes minutes and up to 8 GB of memory"]
fn every_stored_key_is_what_the_circuit_gives() {
    for circuit in Circuit::ALL {
        for log in circuit.heights() {
            same_key(circuit, log);
        }
    }
}

#[test]
fn an_exit_list_is_checked_against_the_root() {
    let (root, records, bytes) = proven(&[7, 1_000_003]);
    let proof = decode_proof(&bytes).unwrap();
    assert!(verify_exits(&root, &records, 7, &proof));

    let refused = |what: &str, change: &dyn Fn(&mut Vec<ExitRecord>)| {
        let mut list = records.clone();
        change(&mut list);
        assert!(!verify_exits(&root, &list, 7, &proof), "{what}");
    };
    refused("another index", &|l| l[0].index += 1);
    refused("more money", &|l| l[0].balance += 1);
    refused("another counter", &|l| l[1].counter += 1);
    refused("another owner", &|l| l[1].owner[31] ^= 1);
    refused("another order", &|l| l.swap(0, 1));
    refused("one left out", &|l| drop(l.pop()));
    refused("one repeated", &|l| l.push(l[1].clone()));
    refused("no entries", &|l| l.clear());
    refused("too many entries", &|l| *l = vec![l[0].clone(); 4]);
    // The same field elements, written another way.
    refused("a counter past the field", &|l| l[0].counter += F::ORDER_U32);
    refused("an index past the field", &|l| l[0].index += F::ORDER_U32);
    refused("a balance past the field", &|l| l[0].balance += u64::from(F::ORDER_U32) << 30);

    let mut other = root;
    other[0] += F::ONE;
    assert!(!verify_exits(&other, &records, 7, &proof));
    for log in [0, 5, 6, 8, 16, 17, 31, 32, 63, 64, u32::MAX] {
        assert!(!verify_exits(&root, &records, log, &proof), "2^{log}");
    }
}

#[test]
fn a_root_has_one_encoding() {
    let root: Digest = core::array::from_fn(|i| F::from_usize(i * 1_000_003));
    let bytes = digest_to_bytes(&root);
    assert_eq!(digest_from_bytes(&bytes), Some(root));
    let mut alias = bytes;
    alias[..4].copy_from_slice(&F::ORDER_U32.to_le_bytes());
    assert_eq!(bytes[..4], [0; 4]);
    assert_eq!(digest_from_bytes(&alias), None);
}

/// Whether the bytes pass, failing if either step panics. `verify_exits`
/// catches panics, so the hook below counts them.
fn passes(root: &Digest, records: &[ExitRecord], bytes: &[u8]) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        decode_proof(bytes).is_some_and(|p| verify_exits(root, records, 7, &p))
    }))
    .expect("damaged bytes caused a panic")
}

#[test]
fn damaged_proofs_are_refused_without_a_panic() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static PANICS: AtomicUsize = AtomicUsize::new(0);

    let (root, records, bytes) = proven(&[7, 1_000_003]);
    assert!(passes(&root, &records, &bytes));
    let hook = std::panic::take_hook();
    let me = std::thread::current().id();
    std::panic::set_hook(Box::new(move |info| {
        if std::thread::current().id() == me {
            PANICS.fetch_add(1, Ordering::Relaxed);
        }
        hook(info);
    }));

    let rng = &mut SmallRng::seed_from_u64(1);
    for _ in 0..300 {
        let cut = rng.random_range(0..bytes.len());
        assert!(!passes(&root, &records, &bytes[..cut]), "cut at {cut}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(!passes(&root, &records, &longer));
    assert!(!passes(&root, &records, &vec![0; MAX_PROOF_BYTES + 1]));

    let mut decoded = 0;
    let mut check = |damaged: &[u8], what: &str| {
        decoded += usize::from(decode_proof(damaged).is_some());
        assert!(!passes(&root, &records, damaged), "{what}");
    };
    // The start holds the lengths and the commitments, and the end the height.
    let ends = (0..200).chain(bytes.len() - 200..bytes.len());
    let places: Vec<usize> = ends.chain((0..1500).map(|_| rng.random_range(0..bytes.len()))).collect();
    for at in places {
        for flip in [1u8, 0x80, rng.random_range(1..=255)] {
            let mut damaged = bytes.clone();
            damaged[at] ^= flip;
            check(&damaged, &format!("byte {at} xor {flip}"));
        }
    }
    for _ in 0..500 {
        let mut damaged = bytes.clone();
        let from = rng.random_range(0..bytes.len() - 64);
        let len = rng.random_range(1..64);
        if rng.random_bool(0.5) {
            damaged.drain(from..from + len);
        } else {
            let copy = damaged[from..from + len].to_vec();
            damaged.splice(from..from, copy);
        }
        check(&damaged, &format!("{len} bytes at {from} dropped or repeated"));
    }
    println!("{decoded} of the damaged proofs still decoded");
    assert!(decoded > 1000, "the verifier was hardly reached");
    let panics = PANICS.load(Ordering::Relaxed);
    let _ = std::panic::take_hook();
    assert_eq!(panics, 0, "the verifier panicked and only the catch saved it");
}
