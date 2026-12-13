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

/// Winternitz parameters for a WOTS+ instance over a 256-bit message digest.
struct Wots {
    /// log2 of the Winternitz chain length.
    log_w: usize,
}

impl Wots {
    const fn w(&self) -> usize {
        1 << self.log_w
    }
    /// Message chains: 256 bits split into log_w-bit digits.
    const fn len1(&self) -> usize {
        256usize.div_ceil(self.log_w)
    }
    /// Checksum chains, RFC 8391 section 3.1.
    fn len2(&self) -> usize {
        let max_csum = self.len1() * (self.w() - 1);
        ((max_csum as f64).log2().floor() as usize / self.log_w) + 1
    }
    fn len(&self) -> usize {
        self.len1() + self.len2()
    }
    /// Signature size in bytes at a 32-byte hash output.
    fn sig_bytes(&self) -> usize {
        self.len() * 32
    }
}

/// Verifying one L2 transaction authorised by a WOTS+ leaf under a Merkle root.
///
/// `tree_depth` is the depth of the per-account one-time-key tree.
/// `state_depth` is the depth of the global L2 account tree.
fn wots_verify(wots: &Wots, tree_depth: usize, state_depth: usize) -> Counts {
    let mut c = Counts::default();

    // Each chain is advanced an average of (w-1)/2 steps on verification,
    // worst case w-1. Use the worst case: a circuit pays for the fixed shape.
    let chain_steps = wots.len() * (wots.w() - 1);
    c.poseidon2 += chain_steps;

    // Compress the len chain ends into the leaf (binary tree over len leaves).
    c.poseidon2 += wots.len();

    // Authentication path to the per-account key-tree root.
    c.poseidon2 += tree_depth;

    // Message digest, then the state tree: read the sender and recipient
    // accounts and write both back (two paths, recomputed twice).
    c.poseidon2 += 2;
    c.poseidon2 += 4 * state_depth;

    c
}

/// Measured microseconds per permutation, read from results/primitives.tsv.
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
        let wots = Wots { log_w };
        let b = wots_verify(&wots, KEY_TREE_DEPTH, STATE_DEPTH);
        b.report(
            &format!(
                "Option B: Poseidon2 WOTS+ (w={}, {} chains) + Merkle",
                wots.w(),
                wots.len()
            ),
            &[
                &format!(
                    "witness carried per tx: {}-byte signature + {} auth path nodes",
                    wots.sig_bytes(),
                    KEY_TREE_DEPTH
                ),
                "all arithmetic is native to the STARK field",
                "one-time key: the circuit must enforce a per-account leaf counter",
            ],
            measured,
        );
    }

    if measured.is_none() {
        println!("\nTo turn these into proving cost, measure the per-primitive cost with");
        println!("scripts/bench_primitives.sh and multiply. See docs/benchmark-plan.md.");
    }
    println!("\nFor reference, the L1 sizes being replaced on L2:");
    println!("  ML-DSA-65 signature {:>5} bytes", mldsa::SIG_BYTES);
    println!("  ML-DSA-65 public key {:>4} bytes", mldsa::PK_BYTES);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wots_lengths_match_rfc8391() {
        // RFC 8391 section 5.3: n=32, w=16 gives len = 67.
        let w16 = Wots { log_w: 4 };
        assert_eq!(w16.len1(), 64);
        assert_eq!(w16.len2(), 3);
        assert_eq!(w16.len(), 67);

        // w=4 gives len1 = 128, len2 = 5.
        let w4 = Wots { log_w: 2 };
        assert_eq!(w4.len1(), 128);
        assert_eq!(w4.len(), 133);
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
