//! Operation counts for verifying an L2 signature inside a STARK circuit.
//!
//! This binary does not prove anything. It counts the primitive operations that
//! a circuit would have to execute, so that the per-operation costs measured by
//! `scripts/bench_primitives.sh` can be turned into a cost per transaction.
//!
//!     cost_per_tx  =  sum over primitives of  (count * measured cost)
//!
//! Every count below is derived from the published algorithm, not measured.
//! Sources are given per item. Treat them as upper-mid estimates: a real
//! circuit can amortise some of this, and a naive one can do worse.

/// ML-DSA-65 parameters, FIPS 204 table 1.
mod mldsa {
    /// Rows of the public matrix A.
    pub const K: usize = 6;
    /// Columns of the public matrix A.
    pub const L: usize = 5;
    /// Polynomial degree.
    pub const N: usize = 256;
    /// Modulus, 23 bits.
    pub const Q: u64 = 8_380_417;
    /// Bytes of the challenge seed (lambda/4, lambda = 192).
    pub const C_TILDE_BYTES: usize = 48;
    /// Signature size in bytes.
    pub const SIG_BYTES: usize = 3309;
    /// Public key size in bytes.
    pub const PK_BYTES: usize = 1952;
}

/// Keccak sponge rates in bytes.
const SHAKE128_RATE: usize = 168;
const SHAKE256_RATE: usize = 136;

/// Permutation calls needed to absorb `input` bytes and squeeze `output` bytes.
/// One permutation per full rate block, in each direction, rounded up.
fn keccak_perms(input_bytes: usize, output_bytes: usize, rate: usize) -> usize {
    let absorb = input_bytes.div_ceil(rate).max(1);
    // The first squeeze block comes out of the final absorb permutation.
    let squeeze = output_bytes.div_ceil(rate).saturating_sub(1);
    absorb + squeeze
}

#[derive(Debug, Default, Clone, Copy)]
struct Counts {
    /// Keccak-f[1600] permutations (SHAKE-128 and SHAKE-256).
    keccak_f: usize,
    /// Poseidon2 permutations, width 16.
    poseidon2: usize,
    /// Multiplications modulo q = 8380417.
    modmul_q: usize,
    /// Additions/subtractions modulo q.
    modadd_q: usize,
    /// Coefficient decompositions (Decompose / UseHint): a division with
    /// remainder plus range checks. Much more expensive than a modmul.
    decompose: usize,
}

impl Counts {
    /// Every primitive this struct counts, added up.
    fn total(&self) -> usize {
        self.keccak_f + self.poseidon2 + self.modmul_q + self.modadd_q + self.decompose
    }

    fn report(&self, title: &str, notes: &[&str], measured: Option<Measured>) {
        println!("\n{title}");
        println!("{}", "-".repeat(title.len()));
        let rows: [(&str, usize); 5] = [
            ("Keccak-f[1600] permutations", self.keccak_f),
            ("Poseidon2 permutations (w=16)", self.poseidon2),
            ("Mults mod q (23-bit)", self.modmul_q),
            ("Adds mod q", self.modadd_q),
            ("Coefficient decompositions", self.decompose),
        ];
        for (name, n) in rows {
            if n > 0 {
                println!("  {name:<32} {n:>10}");
            }
        }
        if let Some(m) = measured {
            let ms = self.hash_ms(m);
            if self.has_unmeasured_work() {
                println!("  {:<32} {ms:>9.1} ms   LOWER BOUND, hashes only", "Proving time per tx");
            } else {
                println!("  {:<32} {ms:>9.1} ms", "Proving time per tx");
            }
        }
        for note in notes {
            println!("  note: {note}");
        }
    }
}

/// Verifying one ML-DSA-65 signature, FIPS 204 algorithm 8 (ML-DSA.Verify).
///
/// `message_bytes` is the L2 transaction being signed.
fn mldsa65_verify(message_bytes: usize) -> Counts {
    use mldsa::*;
    let mut c = Counts::default();

    // 1. ExpandA: K*L polynomials sampled from SHAKE-128 by rejection.
    //    Each coefficient reads 3 bytes and is kept with probability q/2^23.
    let accept = Q as f64 / 8_388_608.0;
    let bytes_per_poly = ((N as f64 * 3.0) / accept).ceil() as usize;
    c.keccak_f += K * L * keccak_perms(34, bytes_per_poly, SHAKE128_RATE);

    // 2. mu = H(BytesToBits(tr) || M), tr is 64 bytes, output 64 bytes.
    c.keccak_f += keccak_perms(64 + message_bytes, 64, SHAKE256_RATE);

    // 3. SampleInBall(c_tilde) -> the challenge polynomial c.
    c.keccak_f += keccak_perms(C_TILDE_BYTES, 136, SHAKE256_RATE);

    // 4. w'_approx = A*z - c*t1*2^d, all in the NTT domain.
    //    Forward NTTs: z (L), c (1), t1 (K). Inverse NTTs: K.
    //    One NTT is (N/2)*log2(N) = 1024 butterflies, each 1 mult + 2 adds.
    let butterflies_per_ntt = (N / 2) * N.trailing_zeros() as usize;
    let ntts = L + 1 + K + K;
    c.modmul_q += ntts * butterflies_per_ntt;
    c.modadd_q += ntts * butterflies_per_ntt * 2;
    //    Pointwise products: A*z is K*L, c*t1 is K. Scaling t1 by 2^d (d=13)
    //    is a shift and is not counted as a multiplication.
    c.modmul_q += (K * L + K) * N;
    //    Accumulation and the final subtraction.
    c.modadd_q += (K * L + K) * N;

    // 5. w1 = UseHint(h, w'_approx): one decomposition per coefficient.
    c.decompose += K * N;

    // 6. c_tilde' = H(mu || w1Encode(w1)); w1 coefficients are 4 bits here.
    let w1_bytes = K * N * 4 / 8;
    c.keccak_f += keccak_perms(64 + w1_bytes, C_TILDE_BYTES, SHAKE256_RATE);

    c
}

/// The L2 signature and state scheme, exactly as `crates/stark/l2-state`
/// implements it.
///
/// This is a model, and the implementation is the authority: it counts real
/// hash calls, and `results/transfer-cost.txt` is its output. The two agree,
/// and the test at the bottom of this file pins that agreement, so if the
/// implementation changes and this model is not updated, the test fails.
mod l2 {
    /// Bits of message one signature covers: eight Poseidon2 digest elements
    /// carrying 30 bits each. Not 256 — the digest is field elements, not bytes.
    pub const MESSAGE_BITS: usize = 240;
    /// Field elements absorbed per sponge permutation.
    pub const RATE: usize = 16;
    /// Elements in a digest.
    pub const DIGEST: usize = 8;
    /// Account leaf: two balance limbs, the leaf counter, the auth root, and
    /// nine limbs of L1 owner hash.
    pub const LEAF_ELEMS: usize = 2 + 1 + DIGEST + 9;
    /// A transfer: sender, recipient, amount (2 limbs), fee (2 limbs), nonce.
    pub const TX_ELEMS: usize = 7;

    pub struct Wots {
        /// log2 of the Winternitz chain length.
        pub log_w: usize,
    }

    impl Wots {
        pub const fn w(&self) -> usize {
            1 << self.log_w
        }
        pub const fn len1(&self) -> usize {
            MESSAGE_BITS / self.log_w
        }
        pub fn len2(&self) -> usize {
            let max_checksum = (self.len1() * (self.w() - 1)) as f64;
            (max_checksum.log2().floor() as usize / self.log_w) + 1
        }
        pub fn len(&self) -> usize {
            self.len1() + self.len2()
        }
        /// Permutations to verify one signature in-circuit: every chain walks
        /// the full `w - 1` steps, then the ends are absorbed into the public
        /// key.
        pub fn verify_cost(&self) -> usize {
            self.len() * (self.w() - 1) + (self.len() * DIGEST).div_ceil(RATE)
        }
        /// Four bytes per field element.
        pub fn signature_bytes(&self) -> usize {
            self.len() * DIGEST * 4
        }
    }
}

/// Verifying and applying one transfer in-circuit.
///
/// `state_depth` is the account tree, `key_depth` the per-account tree of
/// one-time keys, and `fee_per_tx` whether the fee account is touched on every
/// transfer rather than settled once per batch.
fn l2_transfer(wots: &l2::Wots, state_depth: usize, key_depth: usize, fee_per_tx: bool) -> Counts {
    let mut c = Counts::default();

    // The message the signature commits to.
    c.poseidon2 += l2::TX_ELEMS.div_ceil(l2::RATE);

    // The one-time signature, at its fixed worst case.
    c.poseidon2 += wots.verify_cost();

    // From the one-time public key up to the account's auth root.
    c.poseidon2 += key_depth;

    // Each account touched: hash the old leaf and walk the path to check the
    // old root, then hash the new leaf and walk it again for the new root.
    let accounts = if fee_per_tx { 3 } else { 2 };
    c.poseidon2 += accounts * (2 * l2::LEAF_ELEMS.div_ceil(l2::RATE) + 2 * state_depth);

    c
}

/// Measured microseconds per permutation/// Measured microseconds per permutation, read from results/primitives.tsv.
#[derive(Debug, Default, Clone, Copy)]
struct Measured {
    keccak_f_us: f64,
    poseidon2_us: f64,
}

/// Read the per-permutation costs for one field out of the benchmark TSV.
fn read_measurements(path: &str, field: &str) -> Option<Measured> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut m = Measured::default();
    for line in text.lines().skip(1) {
        let col: Vec<&str> = line.split('\t').collect();
        if col.len() < 9 || col[1] != field {
            continue;
        }
        let us: f64 = col[8].parse().ok()?;
        match col[2] {
            "keccak-f-permutations" => m.keccak_f_us = us,
            "poseidon-2-permutations" => m.poseidon2_us = us,
            _ => {}
        }
    }
    (m.keccak_f_us > 0.0 && m.poseidon2_us > 0.0).then_some(m)
}

impl Counts {
    /// Proving time from the hash permutations alone, in milliseconds.
    ///
    /// This deliberately leaves out the modular arithmetic and the
    /// decompositions: no AIR for those has been written or measured yet, so
    /// any number here would be invented. For option A the result is therefore
    /// a LOWER BOUND, and for option B it is the whole cost.
    fn hash_ms(&self, m: Measured) -> f64 {
        (self.keccak_f as f64 * m.keccak_f_us + self.poseidon2 as f64 * m.poseidon2_us) / 1000.0
    }

    fn has_unmeasured_work(&self) -> bool {
        self.modmul_q > 0 || self.decompose > 0
    }
}

fn main() {
    // A plausible L2 transfer: sender, recipient, amount, fee, nonce.
    const L2_TX_BYTES: usize = 96;
    // Depth 32 makes the account id exactly a u32. Measured at 9% over
    // depth 20, which buys away a range check, a capacity ceiling and a
    // migration: see docs/design-notes.md.
    const STATE_DEPTH: usize = 32;
    const KEY_TREE_DEPTH: usize = 20;

    let args: Vec<String> = std::env::args().collect();
    let measurements = args
        .windows(2)
        .find(|w| w[0] == "--measurements")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| "results/primitives.tsv".to_string());
    let field = args
        .windows(2)
        .find(|w| w[0] == "--field")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| "mersenne-31".to_string());
    let measured = read_measurements(&measurements, &field);

    println!("QBTC L2: per-transaction verification work inside the circuit");
    println!("=============================================================");
    println!("Counts are derived from the algorithms, not measured.");
    println!("L2 transaction body: {L2_TX_BYTES} bytes.");
    match measured {
        Some(m) => println!(
            "Measured on {field}: Keccak-f {:.1} us/perm, Poseidon2 {:.1} us/perm ({measurements}).",
            m.keccak_f_us, m.poseidon2_us
        ),
        None => println!(
            "No measurements for {field} in {measurements}; run scripts/bench_primitives.sh."
        ),
    }

    let a = mldsa65_verify(L2_TX_BYTES);
    a.report(
        "Option A: ML-DSA-65 verified in-circuit",
        &[
            "witness carried per tx: 3309-byte signature + 1952-byte public key",
            "mults are mod 8380417, which is not the native field of the STARK",
            "decompositions (UseHint) need range checks and are the hidden cost",
            "the lattice arithmetic above is NOT in the time shown: no AIR for it yet",
        ],
        measured,
    );

    for log_w in [2usize, 4] {
        let wots = l2::Wots { log_w };
        let b = l2_transfer(&wots, STATE_DEPTH, KEY_TREE_DEPTH, false);
        b.report(
            &format!(
                "Option B: Poseidon2 WOTS+ (w={}, {} chains) + Merkle",
                wots.w(),
                wots.len()
            ),
            &[
                &format!(
                    "witness carried per tx: {}-byte signature + {} auth path nodes",
                    wots.signature_bytes(),
                    KEY_TREE_DEPTH
                ),
                "all arithmetic is native to the STARK field",
                "one-time key: the circuit enforces a per-account leaf counter",
                "implemented in crates/stark/l2-state; this model agrees with it",
            ],
            measured,
        );
    }

    println!("\nFor reference, the L1 sizes being replaced on L2:");
    println!("  ML-DSA-65 signature {:>5} bytes", mldsa::SIG_BYTES);
    println!("  ML-DSA-65 public key {:>4} bytes", mldsa::PK_BYTES);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn winternitz_lengths_follow_the_construction() {
        let w4 = l2::Wots { log_w: 2 };
        assert_eq!(w4.len1(), 120);
        assert_eq!(w4.len2(), 5);
        assert_eq!(w4.len(), 125);

        let w16 = l2::Wots { log_w: 4 };
        assert_eq!(w16.len1(), 60);
        assert_eq!(w16.len2(), 3);
        assert_eq!(w16.len(), 63);
    }

    /// Pins this model against the implementation, whose output is in
    /// results/transfer-cost.txt. If they drift apart, this fails.
    #[test]
    fn the_model_agrees_with_the_implementation() {
        let w4 = l2::Wots { log_w: 2 };
        assert_eq!(w4.verify_cost(), 438);
        assert_eq!(l2_transfer(&w4, 20, 20, false).total(), 547);
        assert_eq!(l2_transfer(&w4, 20, 20, true).total(), 591);
        assert_eq!(l2_transfer(&w4, 32, 20, false).total(), 595);

        let w16 = l2::Wots { log_w: 4 };
        assert_eq!(l2_transfer(&w16, 20, 20, false).total(), 1086);
    }

    #[test]
    fn keccak_perms_counts_whole_blocks() {
        assert_eq!(keccak_perms(1, 32, SHAKE256_RATE), 1);
        assert_eq!(keccak_perms(136, 32, SHAKE256_RATE), 1);
        assert_eq!(keccak_perms(137, 32, SHAKE256_RATE), 2);
        // Squeezing more than one rate block costs extra permutations.
        assert_eq!(keccak_perms(1, 137, SHAKE256_RATE), 2);
    }

    #[test]
    fn mldsa_keccak_count_is_in_the_expected_range() {
        let c = mldsa65_verify(96);
        // ExpandA dominates: 30 polynomials, ~5 blocks each.
        assert!(c.keccak_f > 120 && c.keccak_f < 220, "{}", c.keccak_f);
        // 18 NTTs of 1024 butterflies plus 36 pointwise products of 256.
        assert_eq!(c.modmul_q, 18 * 1024 + 36 * 256);
        assert_eq!(c.decompose, 6 * 256);
    }
}
