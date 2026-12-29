# QBTC L2 reference prover

An experimental Rust reference prover for a proposed ZK-STARK Layer 2 on
**Quantum Bitcoin (QBTC)**, built on [Plonky3](https://github.com/Plonky3/Plonky3).

> QBTC is developed at [Q-Jack-core/quantum-btc](https://github.com/Q-Jack-core/quantum-btc).
> This repository is research, deliberately **decoupled from consensus**: nothing here
> is part of the node, and no L2 is deployed. It is an independent community
> project, not affiliated with or endorsed by the QBTC core developers.

- Author: Kaito ([@kaito-zero](https://github.com/kaito-zero))
- Status (2026-12-14): **phases 0 and 1 done, phase 2 in progress.** The field,
  hash and signature choices are settled by measurement, and the L2 state model
  is implemented natively with every hash counted. The AIR itself is next: there
  is still no circuit and no proof of an L2 state transition.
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
| B: Poseidon2 WOTS+ (w=4) + Merkle | 595 Poseidon2 | none | **12.1 ms** |
| B: Poseidon2 WOTS+ (w=16) + Merkle | 1,134 Poseidon2 | none | **23.0 ms** |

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
  36x, by an unknown amount.
- These are two different AIRs measured at the same settings, not an apples-to-apples
  circuit. Nothing here proves an actual signature verification.
- Small traces (2^14 rows) on a 2-core machine, 59 proven / 100 conjectured security
  bits. Not production parameters, and fixed overheads are not amortised the way they
  would be in a real batch.
- The w=16 row is the counter-intuitive one worth keeping: **larger Winternitz
  parameters shrink the signature but cost more hashes.** w=16 halves the witness
  (2,016 vs 4,000 bytes) and nearly doubles the proving time. With on-chain DA that
  trade is worth revisiting, since the witness never reaches L1.
- Option B's figures were an estimate when first written; they are now the output
  of the implementation in `crates/stark/l2-state`, and the model in
  `crates/cost-model` is pinned to agree with it by a test.

The direction is already clear enough to act on: option B is the one to build first.

## Second result: field and Merkle hash

Same question, one level down. `crates/stark/field-sweep` proves one fixed AIR (Keccak-f,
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

## Third result: what a transfer costs the circuit

`crates/stark/l2-state` implements the agreed state model natively, with every
Poseidon2 permutation counted, so this is measured by running it
(`results/transfer-cost.txt`). State tree depth 32, key tree depth 20, w=4:

| | perms |
|---|---|
| Transaction digest | 1 |
| WOTS+ verify, circuit worst case | 438 |
| WOTS+ key tree path | 20 |
| State tree, sender | 68 |
| State tree, recipient | 68 |
| **Total** | **595**, about 12 ms |

**74% of the circuit is the one-time signature.** The state tree is 23%. Tuning
the tree is tuning the wrong thing.

**Tree depth is nearly free: 9% from depth 20 to depth 32.** Four permutations
per level against 438 for the signature. Depth 32 makes the account id exactly a
u32, which removes a range check from every transfer, the capacity ceiling, and
a future migration. The agreed plan was depth 20 or 24 to save hashes; the
saving is not worth those three costs.

**Crediting a fee account on every transfer costs 11%**, so fees need no batch
accounting. Who receives them is still open.

## Fourth result: the exit circuit

`crates/stark/merkle-air`'s `exit` module proves a batch of forced exits against
a public state root and a public digest over the exit list. Thirty-four rows an
exit: two to hash the leaf, one for the record, thirty for the path, one to fold
the record into the batch digest.

The record sits between the leaf's two compressions so that everything it has to
agree with is one row away. Its balance and the first five limbs of its owner
are in the leaf's first block, the row before; the last four are in the leaf's
last block, the row after. Anywhere else those thirteen elements would need
columns of their own.

Hashing the leaf in-circuit rather than taking it as witness is what lets L1
work from the payout output alone, instead of also being handed the leaf counter
and the auth root to recompute the leaf with. Forty bytes an exit, for two
compressions.

Thirty-four is not a power of two, so the row markers are a preprocessed trace
rather than periodic columns, and that turned out to pay twice. With periodic
markers a batch had to be a power of two because the trace height is; now only
the height does, so a batch can be chosen to *fill* one
(`results/exit-batching.tsv`):

| Exits | Work rows | Waste | Prove | Proof | L1 bytes an exit | Exits a block |
|---|---|---|---|---|---|---|
| 1,024 | 34,816 | 47% | 21.4 s | 147.4 KB | 192 | 23,028 |
| 1,927 | 65,518 | 0% | 21.3 s | 147.3 KB | 123 | 35,939 |

Same proof, same time, 88% more exits. Against the first version of this circuit
that is 203 bytes an exit down to 123, and about 21,800 exits a block up to
35,939. One exit on its own got 15% worse, which matters for a single
censorship-forcing exit and is the trade being made.

Its tests run against the state implementation: a trace built from a real tree
has to reach that tree's root, the digest it produces has to equal the one L1
would compute from the records, and accounts from two different trees must not
batch together.

## Fifth result: the WOTS+ chains, and what a transfer batch costs

A transfer spends about 500 of its ~590 permutations verifying one signature,
375 of them hash-chain steps. The `chain` module proves them: one chain is four
rows — three steps and a fold — and with the chain count rounded up to 128 that
is 512 rows holding 500 permutations, a power of two with almost nothing wasted.
Its tests check the trace against the reference implementation: a real
signature's trace has to reach the public key the reference derived from the
seed.

Two things fell out of building it. Chain steps were using the width-24 sponge
when nine elements fit a width-16 compression at the same permutation count;
width 24 needs 452 trace columns against 300, and the switch cut a transfer's
trace area 23%. And the public key is now a chain of compressions rather than a
sponge: the sponge needs 63 permutations against 128, but an AIR pays for a
permutation width in columns on *every* row, so carrying both widths would be
780 columns over 512 rows against 318. **In a circuit, pick the permutation
width you already have, even at a worse permutation count.**

Batched (`results/signature-batching.tsv`):

| Signatures | Prove | Proof | Per signature |
|---|---|---|---|
| 1 | 0.10 s | 73.3 KB | 73.3 KB |
| 32 | 5.83 s | 113.0 KB | 3.5 KB |
| 128 | 22.06 s | 136.0 KB | 1.06 KB |

Against the 30-71 bytes of data a transfer costs on L1, the proof is fifteen
times the data it proves at 128 transfers, and falls to the data's own size at
somewhere near two thousand. Past that it is a rounding error — a block-filling
batch of 49,443 would carry perhaps 200 KB of proof against 4.3 MB of data.
Filling such a block takes about **28 cores for the chains, 36 for whole
transfers**, at the chain's 600-second spacing: an ordinary server.

The digits are now tied to the message, so this is a signature verification
rather than just the chain machinery, and it cost less than expected: **2.7% on
the proof and 73% on the proving time**, no extra rows. The trick is the chain
numbering — an element carries 30 bits, which at w=4 is exactly 15 digits, so
giving each element 16 chain slots (15 digits and one that closes it) puts eight
elements at 128 chains, the count the trace already wanted. The closing slot's
fold row is where the element has been rebuilt and can be compared against the
message.

Constraining that surfaced a real gap in the scheme. It reads 240 bits, thirty
per element, but a Mersenne31 element carries thirty-one and its top bit is set
about half the time — so signing a digest directly dropped a bit per element and
**one signature verified against two different digests**. The reference
implementation could not see it, since it signs and verifies through the same
dropped bit; a circuit has to state the relationship between message and digits
out loud, and a dropped bit makes the statement false. Signing now goes through
a reduced message.

## The circuit is one permutation width, and a transfer is 661 rows

The leaf hash was the last thing reaching for the width-24 sponge; twenty
elements are three chunks and so two compressions, the same count the sponge
charged, at 300 trace columns rather than 452. A test now asserts a transfer
reaches the wider permutation zero times. A transfer is 661 permutations, down
from 813 width-16-equivalents when this started, a 19% cut in trace area.

One permutation per row, so 661 rows. That is not a power of two, and both AIRs
so far take their row-kind markers from periodic columns, whose period has to
divide the trace height. Padding a transfer to 1,024 rows costs 55% more rows,
which the chain sweep prices at roughly double the proving time; a preprocessed
trace holds any pattern and costs about 6% more per query. Proving time is the
binding constraint at batch scale, so the transfer AIR will use a preprocessed
trace, while the exit and signature AIRs keep their periodic columns, whose work
really is a power of two.

## Sixth result: the account-update AIR

`crates/stark/merkle-air`'s `update` module proves one account moving from an
old state root to a new one: the old leaf under the old root at the public
index, the new leaf under the new root at the same index through the *same*
siblings, and a change to the two leaves that only a credit, a debit and a
counter step allow. A transfer is two of these.

Sixty-four rows, interleaved old and new, which is a power of two so the row
markers stay periodic. The interleaving is what makes the shared siblings cheap:
both paths must climb through the same ones or the leaf could be moved between
the trees, and adjacent that is one carried digest rather than thirty.

The balance arithmetic needed a thirty-bit range check on each new limb, or a
prover could claim a low limb of `l - d + 2^30`, take a borrow for it, and mint.
That usually wants a lookup table, and uni-stark has no second table to hold
one. It came free: the sixty bits go one per row into the sixty-four rows the
hashing already needs, accumulated against a periodic column of powers of two.
One boolean column, one accumulator, two markers.

**54.6 KB in 23 ms** at blowup 5, over 64 rows and 331 columns. Its tests run
against the state implementation: a trace built from a real tree and a real
account change has to reach the tree's root before the change and the root it
has after, neither of which the AIR is told.

## Seventh result: the transfer circuit, and what bounds v1

`crates/stark/merkle-air`'s `transfer` module lays out a transfer as 661 rows:
the transaction digest, the sender's account update, the recipient's, the
signature, and the WOTS+ key tree path.

It proves the state transition: both accounts move from the public old root to
the public new root, the sender's balance falls by the amount plus the fee, the
recipient's rises by the amount, and the sender's counter steps by one and
equals the nonce the transaction claims.

It also proves the transfer was authorised. The transaction digest's own digits
say where each of 128 WOTS+ chains starts; the chains are walked to their ends;
the ends fold into a one-time public key; and that key sits at leaf `nonce` of
the key tree whose root is in the sender's account leaf. Since the nonce must
equal the counter and the counter steps, a key signs once, and a second
transfer under it has no satisfying trace rather than a forgeable signature.
Eleven tests build the traces a forger would want -- another transfer's
signature, another account's key, the wrong leaf of the right tree, a raised
message digit with the chain walked forward so the public key never moves --
and require a constraint to refuse each one. Two of them check *which* row
caught the forgery, so they cannot quietly decay into testing something else.

It also bounds the recipient's balance by MAX_MONEY, which the state
implementation enforces and the circuit did not, so the two now agree on what a
valid transition is. Stated as a subtraction with both limbs range-checked,
because a balance is wider than the field; the low limb alone would miss it,
since paying one unit over wraps that limb to a legal value.

And it publishes the fees the batch took. The sender pays amount plus fee and
the recipient receives the amount, so without this the difference vanished and
a batch did not conserve value. Jack settled that fees accumulate across a
batch rather than costing a third account update per transfer; the circuit
carries a running total and exposes it as two public values, and the state
model was changed to match.

The version above had three holes, found later and closed in one change: a
sender could pay more than it had, a transfer could name one account and debit
another, and nothing said who was paid. A transfer now also publishes itself
into a list that L1 checks, on a 662nd row, and all of its amounts are
range-checked. Section 33 of `docs/design-notes.md` has the forgeries. The
measurements below are from before that; the cost barely moved.

Constraining all that cost fourteen columns out of 382 and no rows at all: the
512 signature rows and the 123 extra range bits fitted in the 661 the circuit
already spent (`results/authorisation-cost.txt`). The throughput below is
within one per cent of what it was when the circuit proved none of it.

The measurement that matters is what bounds throughput
(`results/transfer-batching.tsv`):

| Transfers | Trace rows | Blowup | Bytes a transfer | Transfers a block |
|---|---|---|---|---|
| 32 | 32,768 | 5 | 4,628 | 951 |
| 99 | 65,536 | 5 | 1,596 | 2,724 |
| 396 | 262,144 | 1 | 1,298 | 3,336 |

The data model put a 4.5 MB block at 49,443 transfers. The circuit says that is
unreachable without recursion: the per-transfer cost falls with the logarithm of
the batch, but the batch runs into memory first. A 2^18-row trace at blowup 5
aborted here, since the quotient domain is 32 times the trace. Reaching the
data's 30 bytes a transfer would need some 17,000 in one proof, about 11 million
rows, forty times what fits.

So v1 without recursion is about 3,300 transfers a block, 5.5 a second against
L1's 1.4. A four-fold improvement rather than sixty. The sixty is behind
recursion, and that is now a measured claim rather than an assumed one. Proving
is not the constraint: 0.08 core-seconds a transfer.

Details and the two spec questions this leaves are in `docs/design-notes.md`.

## Layout

```
crates/cost-model/   operation counts per signature scheme, x measured costs
crates/tx-size/      L1 transaction size on the wire, for the DA compression figure
crates/stark/        everything that links against Plonky3 (its own workspace)
  field-sweep/       AIRs proved across fields, Merkle hashes and FRI settings
  l2-state/          the L2 state model, natively, with every hash counted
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
   The native state model and its cost are done (below); the AIR and a profiled
   batch are not.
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

cd crates/stark                      # its own workspace, pinned to a Plonky3 commit
cargo test --release                 # the state model's tests
cargo run --release --bin l2-cost    # permutations per transfer
cargo run --release --bin field-sweep -- --field mersenne31 --merkle-hash blake3 --header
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
