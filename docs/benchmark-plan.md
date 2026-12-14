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

## Phase 1 — field and hash sweep (done 2026-12-14)

**Measures:** the same AIR proved over (Mersenne31 with the Circle STARK,
BabyBear with FRI, Goldilocks with FRI) x (Poseidon2, BLAKE3 as the Merkle
hash). The workload is held fixed at the Keccak-f[1600] AIR, which is
bit-oriented and so expresses the same constraint system over every field. That
leaves the field and the hash as the only variables.

`crates/stark/field-sweep` is the harness. Plonky3's example binary offers only the
31-bit fields with Poseidon2 or Keccak, so Goldilocks and BLAKE3 are wired up
here. It is its own workspace: the pinned Plonky3 git dependencies take a couple
of minutes to build the first time, and the root workspace's tests should stay
fast.

```
cd crates/stark
cargo run --release --bin field-sweep -- --field mersenne31 --merkle-hash blake3 --header
```

**Result**, microseconds per Keccak-f permutation, 2 cores, `results/field-sweep.tsv`:

| Field | PCS | Merkle hash | 2^14 rows | 2^16 rows | Proof |
|---|---|---|---|---|---|
| Goldilocks | FRI | Poseidon2 | 8,599 | 8,594 | 2.41 MB |
| Goldilocks | FRI | BLAKE3 | 2,504 | 2,894 | 2.42 MB |
| BabyBear | FRI | Poseidon2 | 2,108 | 2,408 | 1.36 MB |
| BabyBear | FRI | BLAKE3 | 1,159 | 1,392 | 1.37 MB |
| Mersenne31 | Circle | Poseidon2 | 1,781 | 1,866 | 1.34 MB |
| **Mersenne31** | **Circle** | **BLAKE3** | **941** | **915** | **1.34 MB** |

The ranking is the same at both trace lengths. Three conclusions.

**BLAKE3 beats Poseidon2 as the Merkle hash, in every field.** By 1.7x on
BabyBear, 2.0x on Mersenne31, 3.0x on Goldilocks, with the proof size unchanged
to within half a percent. This is the opposite of the usual assumption, and the
reason is that the commitment hash is *computed* by the prover on the host and
never *proven* inside the circuit. Poseidon2's algebraic structure only pays off
when a circuit has to verify the hash, which is what happens in recursion. For a
leaf prover that never recurses, Poseidon2 is simply a slower hash function.

The caveat that comes with it: if the L2 ever aggregates proofs, the inner
verifier hashes in-circuit and the trade reverses. One proof per batch posted
straight to L1 needs no recursion, so BLAKE3 is right for now, but the choice is
coupled to whether batches are ever proven in parallel and folded together.

**Goldilocks loses, and not narrowly.** Three to nine times slower than the
31-bit fields, with proofs about 1.8x larger. A 64-bit field packs half as many
lanes into the same SIMD register, and its Poseidon2 runs at width 8 against
width 16/24 for the 31-bit fields. The one thing it would have bought us, a
modulus wide enough to hold products of ML-DSA's 23-bit coefficients natively,
only mattered for the in-circuit ML-DSA route that phase 0 already ruled out.

**Mersenne31 with the Circle STARK is the fastest, so the plan does not change.**

**The honest caveat on all of it:** these rows are not equal-security. The
extension degrees differ (Goldilocks 2, Mersenne31 3, BabyBear 4) while the FRI
parameters are held identical, so the challenge spaces differ and Mersenne31's
is the smallest. Plonky3's own example reports 59 proven and 100 conjectured
bits for Mersenne31 at these settings. Equalising security means different query
counts per field and would narrow the gap; by how much is not measured. The
ranking is firm, the ratios are not.

**Not done:** extension-field overhead and memory access patterns in isolation,
which were part of the original question. Those need profiling rather than
end-to-end timing, and are better answered against the real batch circuit in
phase 2 than against the Keccak AIR.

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
