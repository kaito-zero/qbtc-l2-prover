# QBTC L2 reference prover

An experimental Rust reference prover for a proposed ZK-STARK Layer 2 on
**Quantum Bitcoin (QBTC)**, built on [Plonky3](https://github.com/Plonky3/Plonky3).

> QBTC is developed at [Q-Jack-core/quantum-btc](https://github.com/Q-Jack-core/quantum-btc).
> This repository is research, deliberately **decoupled from consensus**: nothing here
> is part of the node, and no L2 is deployed. It is an independent community
> project, not affiliated with or endorsed by the QBTC core developers.

- Author: Kaito ([@kaito-zero](https://github.com/kaito-zero))
- Status (2026-12-14): **phases 0 and 1 done.** The benchmarks run and the field,
  hash and signature choices are settled by measurement. No circuit, no prover,
  no proof of any L2 state transition yet.
- Mining hardware (a separate track): [kaito-zero/qbtc-asic-miner](https://github.com/kaito-zero/qbtc-asic-miner)

## The question this repository exists to answer

QBTC's proof of work and its signatures are both post-quantum, and the signatures
are the throughput problem: ML-DSA-65 costs **3,309 bytes per signature**, which is
why a block holds roughly 123 transactions instead of 2,700. An L2 that proves
batches of transfers and posts only a validity proof plus compressed state diffs
removes those signatures from the data that L1 must carry.

Measured, so the motivation is not hand-waved: a 1-input/2-output QBTC transfer
is **5,419 bytes on the wire, of which 5,277 is the witness** — over 97%
signature and public key (`cargo run --release --bin tx-size`). Posting state
diffs instead compresses that by **about 68-90x**, depending on where in the
30-40 bytes-per-account range the diff encoding lands.

That leaves one design decision, and it decides the whole prover:

- **Option A — verify ML-DSA-65 inside the circuit.** L2 accounts keep their
  post-quantum keys. The prover has to express SHAKE-256 (Keccak) bit operations
  and lattice polynomial arithmetic in an algebraic trace.
- **Option B — native account abstraction.** ML-DSA-65 stays at the L1 deposit
  and exit boundary, verified natively in Rust by L1 nodes. L2 accounts register
  a STARK-friendly pure-hash key (Poseidon2 WOTS+ over a Merkle tree) for internal
  transfers. Keccak and lattice arithmetic leave the batch prover entirely.

Option B is obviously cheaper in the abstract. The point of phase 0 is to find out
*by how much*, with measurements rather than intuition.

## First result

Two pieces: an operation count derived from the algorithms, and a measured cost
per primitive from Plonky3's own example prover.

```
cargo run --bin cost-model                              # counts x measurements
scripts/bench_primitives.sh ../Plonky3 14               # (re)measure
```

Per L2 transaction, Mersenne31 (Circle STARK), Poseidon2 Merkle hash, 2 CPU cores:

| | Hash primitives per tx | Other work per tx | Proving time |
|---|---|---|---|
| A: ML-DSA-65 in-circuit | 160 Keccak-f[1600] | 27,648 mults mod 8380417, 1,536 decompositions | **≥ 441 ms** |
| B: Poseidon2 WOTS+ (w=4) + Merkle | 682 Poseidon2 | none | **13.8 ms** |
| B: Poseidon2 WOTS+ (w=16) + Merkle | 1,222 Poseidon2 | none | **24.8 ms** |

Measured per-primitive costs behind those numbers (`results/primitives.tsv`):

| Field | Primitive | µs per permutation |
|---|---|---|
| Mersenne31 | Keccak-f[1600] | 2,756.6 |
| Mersenne31 | Poseidon2 (width 16) | 20.3 |
| BabyBear | Keccak-f[1600] | 3,211.1 |
| BabyBear | Poseidon2 (width 16) | 21.2 |

**Read this carefully before quoting it.**

- Option A's figure is a **lower bound that counts only the SHAKE hashing**. The
  27,648 modular multiplications and 1,536 `UseHint` decompositions are not in it,
  because no AIR for them has been written or measured. The real gap is wider than
  32×, by an unknown amount.
- These are two different AIRs measured at the same settings, not an apples-to-apples
  circuit. Nothing here proves an actual signature verification.
- Small traces (2^14 rows) on a 2-core machine, 59 proven / 100 conjectured security
  bits. Not production parameters, and fixed overheads are not amortised the way they
  would be in a real batch.
- The w=16 row is the counter-intuitive one worth keeping: **larger Winternitz
  parameters shrink the signature but cost more hashes.** w=16 halves the witness
  (2,144 vs 4,256 bytes) and nearly doubles the proving time. With on-chain DA that
  trade is worth revisiting, since the witness never reaches L1.

The direction is already clear enough to act on: option B is the one to build first.

## Second result: field and Merkle hash

Same question, one level down. `crates/field-sweep` proves one fixed AIR (Keccak-f,
which is bit-oriented and so means the same thing over every field) across three
fields and two Merkle hashes. Microseconds per permutation at 2^16 rows, 2 cores:

| Field | PCS | Poseidon2 | BLAKE3 |
|---|---|---|---|
| Goldilocks | FRI | 8,594 | 2,894 |
| BabyBear | FRI | 2,408 | 1,392 |
| **Mersenne31** | **Circle** | 1,866 | **915** |

**BLAKE3 beats Poseidon2 as the Merkle hash in every field**, by 1.7x to 3.0x,
with the proof size unchanged. That is the opposite of the usual assumption, and
the reason is that the commitment hash is computed by the prover on the host and
never proven inside the circuit; Poseidon2's structure only pays off when a
circuit has to verify the hash, which is what recursion does. If the L2 ever
aggregates proofs, this reverses.

**Goldilocks loses by three to nine times** and its proofs are about 1.8x larger.
The one thing it would have bought — a modulus wide enough for ML-DSA's 23-bit
coefficient products — only mattered for the route phase 0 already ruled out.

These rows are **not equal-security**: the extension degrees differ (2, 3, 4)
while the FRI parameters are held identical. The ranking is firm; the ratios
would narrow if security were equalised. `docs/benchmark-plan.md` has the detail.

## Layout

```
crates/cost-model/   operation counts per signature scheme, x measured costs
crates/tx-size/      L1 transaction size on the wire, for the DA compression figure
crates/field-sweep/  one AIR proved across fields and Merkle hashes (its own workspace)
scripts/             benchmark driver and its log parser
results/             measurements (TSV) and the raw prover logs behind them
docs/                benchmark plan and open design questions
```

## Plan

1. **Phase 0 — primitive costs.** Done, above. Settles the account-abstraction
   question in order of magnitude.
2. **Phase 1 — field and hash sweep.** Done, below. Mersenne31 with the Circle
   STARK and BLAKE3 commitments is the fastest of the six combinations, and
   Goldilocks is three to nine times slower than the 31-bit fields.
3. **Phase 2 — a minimal batch circuit.** Transfers plus a state-root update.
   Profile a realistic batch.
4. **Phase 3 — CUDA.** Port the hot kernels (NTT/FFT, Merkle hashing) once the
   profile says which they are.
5. **Phase 4 — FPGA.** Only after the proof parameters are frozen.
6. **Phase 5 — L1 state anchoring and verifier integration.** Co-designed with
   the node, once the benchmarks settle the field and hash and the proof spec is
   stable. Depends on the forced-exit question in `docs/design-notes.md`.

`docs/design-notes.md` holds the questions that affect what the circuit proves
rather than how fast it proves it: forced exits when a sequencer disappears,
one-time-key reuse in hash-based signatures, the Winternitz parameter under
on-chain DA, reorg handling, the measured compression figure, and a list of
points that are settled but belong to L1 rather than to this repository.

## Building

```
cargo test                           # unit tests against RFC 8391 / FIPS 204 and the bincode layout
cargo run --bin cost-model           # proving cost per transaction, per option
cargo run --release --bin tx-size    # L1 transaction size and the DA compression

cd crates/field-sweep                # its own workspace, pinned to a Plonky3 commit
cargo run --release -- --field mersenne31 --merkle-hash blake3 --header
```

To re-measure, build Plonky3's example binary first:

```
git clone https://github.com/Plonky3/Plonky3 ../Plonky3
cd ../Plonky3 && RUSTFLAGS='-Ctarget-cpu=native' cargo build --release \
    -p p3-examples --example prove_prime_field_31 --features parallel
cd - && scripts/bench_primitives.sh ../Plonky3 14
```

## License

MIT, see `LICENSE`.
