# Benchmark plan

What each phase measures, what it needs that does not exist yet, and what result
would change the design.

## Phase 0 — cost per primitive (done)

**Measures:** proving time for one Keccak-f[1600] permutation and one Poseidon2
permutation, on Mersenne31 and BabyBear.

**Why those two:** they are the primitives the two signature options reduce to.
ML-DSA-65 verification is dominated by SHAKE (Keccak) plus lattice arithmetic; a
hash-based L2 signature is Poseidon2 and nothing else.

**Result:** Keccak-f costs about 136x a Poseidon2 permutation on Mersenne31
(2,757 µs vs 20.3 µs). Combined with the operation counts, option A costs at least
441 ms per transaction in hashing alone against 13.8 ms for option B. See the
README for the caveats; the most important is that option A's lattice arithmetic
is not in that number.

**How it was run:** Plonky3's `prove_prime_field_31` example, release build with
`-Ctarget-cpu=native` and the `parallel` feature, 2 CPU cores. Raw logs are in
`results/`.

## Phase 1 — field and hash sweep

**Measures:** the same work across (M31 with the Circle STARK, Goldilocks) x
(Poseidon2, BLAKE3 as the Merkle hash), including extension-field overhead and
memory access patterns.

**What is missing.** Plonky3's example binary only offers BabyBear, KoalaBear and
Mersenne31, and only Poseidon2 or Keccak-f as the Merkle hash. Goldilocks and
BLAKE3-as-Merkle-hash exist as crates (`p3-goldilocks`, `p3-blake3`) but are not
wired into that binary. So phase 1 is not another shell script over the example;
it needs a small harness in this repository that instantiates the STARK config
generically over the field and the hash. That harness is the first real code to
write here.

**What would change the design:**
- If M31 wins clearly, specialise for the Circle STARK and revisit Stwo later.
- If Goldilocks is within noise, prefer it: 64-bit limbs make the ML-DSA modulus
  (23 bits) fit natively in products, which matters if option A is ever revisited,
  and the extension-field arithmetic is simpler.
- If BLAKE3 beats Poseidon2 on the host, the split matters: BLAKE3 is cheap to
  *compute* and expensive to *prove*, so it belongs on the Merkle commitments the
  verifier recomputes, never inside the circuit.

**Keep fixed between runs:** trace length, security bits (the example prints both
proven and conjectured), core count, and the DFT choice. The parser refuses to
record a run whose proof did not verify, and records the security bits in the TSV
so that runs at different settings cannot be compared by accident.

## Phase 2 — minimal batch circuit

**Measures:** proving time and memory for a batch of N transfers with a state-root
update, as a function of N.

**Needs:** the L2 state model and transaction format settled with Jack first; the
circuit shape follows from them. Also the decision from phase 0/1 on which
signature the L2 uses.

**What to watch:** where the time actually goes. The expectation is the DFT and
the Merkle commitment rather than the signature constraints, which is what decides
the CUDA work in phase 3.

## Phase 3 — CUDA

Port only the kernels the phase 2 profile names, most likely NTT/FFT and Merkle
hashing. Compare against the CPU numbers from phase 2 on the same batch.

## Phase 4 — FPGA

Not before the proof parameters are frozen. An FPGA bitstream compiled against a
field, hash and FRI configuration that then changes is wasted work.

## Recording rules

Every run appends a row to `results/primitives.tsv` with the date, the exact
configuration, the measured time, and the security bits. The raw prover log goes
beside it. A number that is not in that file with its log did not happen.

Estimates and measurements are kept apart everywhere in this repository, the same
convention as the miner project: an unmeasured figure is labelled as an estimate
or a bound, never presented as a measurement.
