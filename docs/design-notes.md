# Open design questions

These are not performance questions. They change what the circuit has to prove,
so they need answers before phase 2.

## 1. Forced exits when the sequencer disappears

The data-availability plan (on-chain compressed state diffs, roughly 30-40 bytes
per modified account) guarantees that anyone can reconstruct the full L2 state
from QBTC blocks alone. The point of that guarantee is that a user can then exit
on L1 without the sequencer's cooperation.

For that to work, an L1 node has to check the exit, and the exit is a claim about
the L2 state: *this account holds this balance under the last proven state root*.
Verifying it means verifying an inclusion proof against that root, which means
**L1 nodes need the L2 state tree's hash function natively** — Poseidon2 over the
chosen field, in Rust, in the node.

Two ways out, both with a cost:

1. **Put Poseidon2 in the node.** A new primitive in consensus code, and the
   parameters (field, width, round constants) are then frozen forever, including
   against any later change of proving field.
2. **Make the exit carry its own proof.** The withdrawal transaction includes a
   small STARK proving the inclusion, and L1 verifies that instead. This keeps the
   state hash out of consensus but puts a STARK verifier in it, which is a much
   larger commitment and makes the verifier's own parameters consensus-critical.

Option 1 is the smaller change, but it couples L1 to the prover's field choice, so
phase 1's field decision has to come first. Worth settling with Jack before the
batch circuit is designed, because an exit path bolted on afterwards tends to be
the part that is subtly wrong.

Separately: whichever route, the **exit authorisation** is the ML-DSA-65 key (the
L1-side key), not the L2 hash-based key. An exit signed only by an L2 key would
let a compromised L2 key drain funds on L1, which defeats the point of keeping
ML-DSA-65 at the boundary.

## 2. One-time keys are stateful

WOTS+ is a one-time signature. Signing twice under the same leaf leaks enough of
the chain preimages to forge a third signature. The usual tree construction (a
Merkle tree of one-time leaves, as in XMSS) is only safe if a leaf is never reused.

The failure mode in practice is not a careless implementation, it is **wallet
backup and restore**: a user restores a wallet from a seed taken before the last N
transactions, the wallet's leaf counter rolls back, and it signs the next
transaction with a leaf it has already used. This is a known and repeatedly
observed problem with stateful hash-based signatures, and it is why NIST's
guidance on LMS/XMSS treats state management as the central operational risk.

Proposal: **the circuit enforces a per-account leaf counter.** The account record
in the L2 state carries the index of the next unused leaf, the transition
constraint requires the signature's leaf index to equal it, and the account's new
state has it incremented. A replayed leaf then produces an unsatisfiable trace
rather than a forgeable signature: the chain refuses the transaction instead of
depending on wallet discipline.

Cost: one extra field element per account and one equality constraint per
transaction. Cheap compared to what it prevents.

This also bounds an account's lifetime to 2^depth transactions, which is why the
cost model uses a key-tree depth of 20 (about a million signatures per account)
rather than something smaller. The depth is a parameter, and the authentication
path grows linearly with it, so it is a real trade: 20 costs 20 Poseidon2
permutations per transaction.

## 3. Winternitz parameter, with on-chain DA

Normally a larger Winternitz parameter is strictly good: w=16 gives a 2,016-byte
signature against 4,000 bytes at w=4. But it costs nearly twice the proving time
(1,134 against 595 Poseidon2 permutations per transfer, measured), because the
chains get longer faster than the number of chains falls.

Under this DA design the L2 signature **never reaches L1** — only the proof and the
compressed state diffs do. So the usual reason to shrink the signature is much
weaker here, and the cheaper-to-prove parameter looks better. The remaining reason
to care about witness size is sequencer bandwidth and prover memory, which phase 2
will measure.

Settled at w=4: section 8 measures the penalty at 1.9x, against a signature that
never reaches L1.

## 4. Reorg handling, to confirm

Agreed with Jack's design: each batch commits to a specific parent L1 block hash
and sequential L2 state root, so a 1-2 block L1 reorg invalidates orphaned
transitions automatically and they re-anchor on the canonical chain. The thing to
check against the node's code is the **exit timelock**: it has to exceed the
deepest plausible reorg by a comfortable margin, and QBTC's history includes
hard-coded checkpoints and a difficulty rescue at block 1938, which suggests the
reorg assumptions should be checked against what the chain has actually done
rather than against theory.

## 5. Data availability: what the compression actually is

Checked rather than assumed, because the figure gets quoted.

`cargo run --release --bin tx-size` serialises the node's own `Transaction`
structure with bincode 1.3, the way `src/transaction.rs` does at `cf2c93a`:

| Transaction | Total | Core (inputs + outputs) | Witness |
|---|---|---|---|
| 1 in / 2 out | 5,419 bytes | 134 | 5,277 |
| 1 in / 1 out | 5,378 bytes | 93 | 5,277 |
| 2 in / 2 out | 10,732 bytes | 170 | 10,554 |

The witness (ML-DSA-65 signature 3,309 + public key 1,952 per input) is over
97% of a transaction. That is the whole case for the L2 in one number.

Against a state diff of 30-40 bytes per modified account, with a transfer
modifying two accounts:

| Bytes per account | Diff per transfer | Compression |
|---|---|---|
| 30 | 60 | 90x |
| 35 | 70 | 77x |
| 40 | 80 | 68x |

So **about 68-90x**, and the 80-100x figure holds only at the optimistic end of
the 30-40 byte range. Two caveats worth carrying: the two sides use different
state models (an L1 UTXO set against an L2 account tree), and a transaction
spending more inputs compresses better, because its witness grows while the
number of modified accounts does not. A 2-in/2-out transfer is 153x at 35 bytes
per account.

None of this changes the conclusion. It only means the number to quote publicly
is 70-90x, not 100x.

## 6. Agreed, and outside this repository

Recorded so that the absence of code for them is visibly deliberate rather than
an oversight. These are L1 and protocol decisions; nothing in this repository
implements or contradicts them.

- **Finality.** Sub-second L2 receipts are soft confirmations only. Settlement
  finality requires the L1 proof transaction to be buried under PoW
  confirmations. Any L2 wallet or exchange integration has to show these as two
  distinct states, or it will mis-report a reorged batch as settled.
- **No ECC anywhere in the trust path.** Lock and withdrawal scripts, and any
  stablecoin issuer keys, must be PQ-native. A classical multisig bridge would
  reintroduce exactly the Shor exposure the chain exists to remove, and it would
  do so at the point where the most value is concentrated.
- **L1 state anchoring and verifier integration.** To be co-designed once the
  benchmarks settle the field and hash and the proof spec is stable. This is
  phase 5 in the README; it depends on the answer to section 1 above, since
  the forced-exit route decides what L1 actually has to verify.
- **Mining hardware is a separate track.** SHA-256 ASIC and FPGA work lives in
  `kaito-zero/qbtc-asic-miner` and shares nothing with the proving stack beyond
  the person doing it.

## 7. There is nowhere to put the state diff

Found while computing what the compression is worth. `TxOut` at `cf2c93a` is:

```rust
pub struct TxOut {
    pub value: u64,
    pub public_key_hash: [u8; 32],
    pub recovery: Option<RecoveryInfo>,
}
```

No script, no data output, no OP_RETURN equivalent. So a batch cannot simply
attach its compressed state diff to a transaction: there is no field that
carries arbitrary bytes. Phase-one on-chain DA needs one of:

1. **A data-carrying output in the node.** A consensus change, but a small and
   well-understood one, and it makes the diff a first-class object that the
   weight accounting can price properly.
2. **Carrying the diff 32 bytes at a time in `public_key_hash` fields.** Works
   today with no node change, at 41 physical bytes per 32 bytes of payload, a
   28% overhead. It also mints unspendable outputs, so it bloats the UTXO set
   permanently unless the node learns to recognise and prune them, which is most
   of the work of option 1 anyway.

What it costs, against the 4,500,000-byte template limit the node actually
builds (`cargo run --release --bin tx-size`):

| | tx per block | tx/s |
|---|---|---|
| L1 today, 1-in/2-out | 818 | 1.4 |
| L2, diff in a data output | 63,349 | 106 |
| L2, diff in `public_key_hash` outputs | 49,443 | 82 |

So the L2 is worth roughly 60-78x in throughput, and the choice above is worth
about 22% of that. Note that the binding limit on L1 today is bytes, not weight
or sigops: a block fills at 818 transfers while the weight limit would allow
5,534. The weight accounting is calibrated for something other than what the
signatures actually cost.

Proving has to keep up. At 12.1 ms per transaction, two cores do 49,586
transactions per 600-second block, which lands almost exactly on the 49,443 the
DA ceiling allows. Two cores and the data budget run out at the same moment,
which is a coincidence of this moment rather than a design, and it means neither
side has headroom: anything that raises DA capacity needs proving hardware
behind it. That is the case for phase 3.

## 8. Phase 2 spec, and three things the measurements changed

The spec is settled: account abstraction with ML-DSA-65 at the L1 boundary only,
Mersenne31 with the Circle STARK, BLAKE3 for the outer commitments, Poseidon2
WOTS+ at w=4 on L2, and a binary Poseidon2 state tree keyed by a u32 account id.
`crates/stark/l2-state` implements it natively, with every hash counted, so the
numbers below come from running it rather than from arithmetic on paper
(`results/transfer-cost.txt`).

**595 permutations per transfer**, at state depth 32 and key-tree depth 20:

| | perms |
|---|---|
| Transaction digest | 1 |
| WOTS+ verify, circuit worst case | 438 |
| WOTS+ key tree path | 20 |
| State tree, sender | 68 |
| State tree, recipient | 68 |
| **Total** | **595** |

About 12 ms per transfer at the 20.3 microseconds per permutation measured in
phase 0, which is conservative: that figure was taken with Poseidon2
commitments, and phase 1 found BLAKE3 commitments roughly twice as fast.

### The signature is the circuit

438 of 595 permutations, **74% of the cost, is verifying the one-time
signature**. The state tree is 23%. Anything spent optimising the tree is
spent in the wrong place; the Winternitz chains are the circuit.

That also settles w=4 for good: w=16 costs 1,134 permutations against 595, a
1.9x penalty, to halve a signature that never reaches L1 anyway.

### Tree depth is nearly free, so take depth 32

The agreed plan was depth 20 or 24, to save hashes against a full depth-32 tree.
Measured, that saving is **9%**:

| Depth | perms/tx | Capacity |
|---|---|---|
| 20 | 547 | 1,048,576 |
| 24 | 563 | 16,777,216 |
| 32 | 595 | 4,294,967,296 |

Four permutations per level, against 438 spent on the signature. For 9% a
depth-32 tree makes the account id exactly a u32, which removes the range check
the circuit would otherwise need on every id, removes the capacity ceiling, and
removes a future migration. Worth taking, and taken: depth 32 is now the default
everywhere in this repository, and the 595 above is at that depth.

### The fee account is cheap enough to settle per transfer

Crediting a fee account on every transfer costs a third leaf update, 68
permutations, **11% more**. That is cheap enough not to bother accumulating fees
and settling once per batch, which would need its own accounting. The fee
recipient is still an open protocol question (see [`FEE_ACCOUNT`]); the
measurement just says the simple answer is affordable.

## 9. Correction to section 1: forced exits

Section 1 called "the exit carries its own small STARK" the larger commitment,
because it puts a verifier into consensus. That was wrong, and Jack's reasoning
is the right way round.

**L1 has to carry a STARK verifier anyway.** Verifying the batch validity proof
is what makes this a validity rollup; the verifier is in consensus from day one.
Given that, having exits carry their own proof costs nothing extra, while the
alternative — L1 computing the state tree's Poseidon2 natively — would freeze
an algebraic hash's parameters into consensus for no benefit. With BLAKE3 outer
commitments the L1 verifier needs only Mersenne31 arithmetic and BLAKE3, and
Poseidon2 stays strictly inside the AIR.

What this does raise is **proof size**, which is now on the critical path for a
feature that matters most when it is used in bulk. The measured proofs in
`results/field-sweep.tsv` are 1.3 MB, which is 29% of a 4.5 MB block, and forced
exits happen precisely when many users leave at once. An exit circuit is tiny,
so it can afford a much higher FRI blowup and far fewer queries than those
benchmark parameters use, which trades proving time for proof size in exactly
the direction this needs. Unmeasured so far; it belongs in phase 2.

## 10. The exit circuit, measured

`crates/stark/merkle-air` is the forced-exit circuit. It proves, against a
public state root and a public digest over the exit list, that the prover knows
a leaf and a path to that root for each exit in a batch, and that each exit's
account index and leaf are the ones the published list says.

This number has now been measured three times, and the first two were estimates
dressed as measurements. The Keccak AIR put an exit at 374 KB; the Poseidon2 AIR
used as a proxy for a path put it at 42.5 KB. The circuit exists now, so this
section is the measurement.

### Shape

An exit is **thirty-two rows**: one record row, thirty path rows, one
accumulator row.

- **record row** — hashes the account index together with the leaf. The leaf is
  the next row's running digest, which is where the path starts, so no column
  has to carry it.
- **path rows** — one width-16 Poseidon2 permutation each, compressing the
  running digest and a sibling. The index is carried *down* and consumed a bit
  per level (`idx == bit + 2*next_idx`, zero by the end), rather than
  accumulated upward, because the record row needs the whole index before any
  bit has been read. That also range-constrains the index for free.
- **accumulator row** — folds this exit's record into a running digest over the
  batch, which is a public value. L1 recomputes it from the exit list it was
  handed and checks the two agree.

The thirty-two is why the tree depth is thirty rather than the thirty-two first
proposed. The trace height must be a power of two, and the row-kind markers are
periodic with the exit as their period, so an exit has to be a power of two
rows. Thirty levels plus the two rows that bind a record is exactly thirty-two.
Depth thirty is 1.07 billion accounts, and the earlier sweep showed depth costs
almost nothing — 20 to 32 was 9% — so there is no reason to fight for the other
two levels.

326 columns: the permutation's 300, plus the running digest, the side bit, the
remaining index, the record and the accumulator.

### The operating point

FRI blowup against query count at roughly constant soundness, one exit
(`results/exit-proof-size.tsv`):

| log blowup | queries | prove | proof | exits per block |
|---|---|---|---|---|
| 1 | 100 | 16 ms | 149.2 KB | 29 |
| 2 | 50 | 15 ms | 83.0 KB | 52 |
| 3 | 34 | 12 ms | 64.9 KB | 67 |
| 4 | 25 | 13 ms | 54.8 KB | 80 |
| 5 | 20 | 15 ms | 51.1 KB | 85 |
| 6 | 17 | 19 ms | 50.0 KB | 87 |
| 8 | 13 | 47 ms | 46.1 KB | 95 |

**Blowup 5 is the operating point: 51.1 KB in 15 ms.** Past it the curve is
flat — blowup 8 buys 10% of the size for three times the proving time.

### Batching

Proving N exits in one trace, at blowup 5 (`results/exit-batching.tsv`):

| Exits | Rows | Prove | Proof | Per exit | Exits per 4.5 MB block |
|---|---|---|---|---|---|
| 1 | 32 | 0.02 s | 51.1 KB | 51.1 KB | 85 |
| 4 | 128 | 0.03 s | 59.9 KB | 15.0 KB | 292 |
| 32 | 1,024 | 0.24 s | 81.2 KB | 2.5 KB | 1,728 |
| 256 | 8,192 | 2.45 s | 102.7 KB | 0.40 KB | 10,752 |
| 1,024 | 32,768 | 10.09 s | 122.2 KB | 0.119 KB | 35,840 |

A thousand-fold more exits cost **2.4x the proof**, because a FRI proof grows
with the logarithm of the trace length while the per-query column openings do
not grow at all. Per exit that is **429 times cheaper**.

For the case the feature exists for — a hundred thousand accounts leaving after
a sequencer disappears:

- one proof per exit: 85 per block, 12,240 a day, **about eight days**
- batched a thousand at a time: 35,840 per block, **three blocks, half an hour**

The exit circuit therefore has to accept a batch, and that has to be settled
before the L1 verifier's interface is fixed in consensus. Anyone can aggregate:
an exit proof asserts only that these accounts held these leaves under this
state root, so no trust and no coordination are needed, and whoever wants out
has every reason to batch themselves with the queue.

### What binding the records cost

Almost nothing where it matters. Against the unbound path-only circuit:

| | path only (309 cols) | with record binding (326 cols) |
|---|---|---|
| one exit | 46.8 KB | 51.1 KB |
| 1,024 exits | 124.6 KB | 122.2 KB |

Two permutations per exit against thirty for the path, so 6% more rows, and at
batch scale the proof is the same size or smaller. The single-exit case pays 9%,
which is the fixed cost of seventeen more columns spread over only
thirty-two rows.

### How close the proxy was

Within 10% on size and identical in shape, which is worth recording because the
ratios were the argument and the ratios held. They come from how FRI scales, not
from any particular circuit.

### What is left to L1

Two checks the circuit deliberately does not make, because L1 can make them
more cheaply from the published list:

- **duplicates.** Nothing stops a batch listing the same account twice. The
  digest commits to the list as given, duplicates included, so L1 sees them.
- **balances and ownership.** The circuit proves a leaf is in the tree; it does
  not interpret it. L1 reads the balance and the owner's public key hash out of
  the leaf preimage, which the exit list carries.

## 11. The WOTS+ chain circuit, and what a transfer batch costs

A transfer spends about 500 of its ~590 permutations inside one signature
verification, and 375 of those are hash-chain steps. `crates/stark/merkle-air`'s
`chain` module proves them.

### Shape

One chain is four rows: three steps, then a row folding the chain's end into a
running digest over all the ends. With the chain count rounded up from the
scheme's 125 to 128, that is **512 rows holding 500 permutations** — a power of
two with nothing wasted but the twelve rows of the three padding chains. The
rounding costs nine permutations and 96 signature bytes, against a preprocessed
column on every row marking where the real chains stop.

Verification walks each chain from the position its digit names to the end, so
the step count varies with the digit while the trace's shape cannot. Every chain
gets all three step rows and a per-row flag says whether that step applies:
`v_{j+1} = active_j ? step(v_j, tweak) : v_j`. The flags are constrained to rise
once and not fall, so the applied steps are the contiguous tail `digit..w-1` the
scheme defines rather than any subset of three. The digit is
`(w - 1) - sum(active)`.

The tweak is `(chain << 8) | step`, which a chain counter column and the step
marker supply as a linear expression — no preprocessed column, and no lookup.

318 columns, against the exit circuit's 326.

### Everything in the circuit is now width 16

Two changes fell out of building this, both worth more than they look.

**Chain steps were using the width-24 sponge.** A step hashes nine elements, the
digest being walked and a tweak, which fits either permutation and costs one of
either. But a width-24 permutation needs **452 trace columns against width 16's
300** — eight more S-boxes in every full round and eight more partial rounds.
Weighted by trace columns, a transfer fell from 813 width-16-equivalent
permutations to 623, a **23% cut in trace area for the same permutation count**.

**The public key is now a chain of compressions, not a sponge.** Absorbing the
128 chain ends into one width-24 sponge is 63 permutations against 128
compressions, so in isolation the sponge wins by 8%. In an AIR it loses badly,
because an AIR pays for a permutation width in columns on *every* row, not only
the rows that use it. A single AIR carrying both widths is about 780 columns
over 512 rows; carrying one is 318 over 512, **two and a half times less trace
area**. The alternative — a second table and a lookup argument tying it to this
one — is a lot of machinery to save 8%.

The general rule, which was not obvious before measuring: **in a circuit, pick
the permutation width you already have, even at a worse permutation count.**

### What a batch costs

Proving N signatures' chains in one trace, at blowup 5
(`results/signature-batching.tsv`):

| Signatures | Rows | Prove | Proof | Per signature |
|---|---|---|---|---|
| 1 | 512 | 0.10 s | 73.3 KB | 73.3 KB |
| 8 | 4,096 | 1.16 s | 97.0 KB | 12.1 KB |
| 32 | 16,384 | 5.83 s | 113.0 KB | 3.5 KB |
| 128 | 65,536 | 22.06 s | 136.0 KB | **1.06 KB** |

The same logarithmic growth as the exits: 128 times the work is 1.9 times the
proof.

### Where the proof stops dominating

Section 8 measured L2 transfer data at 30 to 71 bytes each, which is what sets
the 49,443 transfers a 4.5 MB block holds. Against that, the proof costs 1.06 KB
per transfer at 128 — fifteen times the data it is proving. Each doubling roughly
halves it, so the proof falls to the data's own size at **somewhere near two
thousand transfers in a batch**, and past that it is a rounding error: a
block-filling batch of 49,443 would carry a proof of perhaps 200 KB against 4.3 MB
of transfer data, about 4%.

So batches have to be large, and not for the reason usually given. The proof is
not expensive because proving is expensive; it is expensive *per transfer* only
until the batch is big enough to amortise a fixed ~70 KB.

### What a sequencer needs

128 signatures took 22 seconds on two cores, so 0.345 core-seconds a transfer for
the chains. Filling a 4.5 MB block is 49,443 transfers, or about 4.7 core-hours.
At the chain's 600-second spacing that is **28 cores for the chains alone, and
closer to 36 for a whole transfer** — an ordinary server, not a cluster. Worth
knowing before anyone concludes the sequencer needs exotic hardware.

### Tying the digits to the message

Without this the AIR proves that *some* digits walk the signature to the key,
which is the chain machinery and not a signature check. It turned out to cost
almost nothing, and it did not need the extra region first expected.

The trick is the chain numbering. An element of the message digest carries 30
bits, which at w=4 is exactly 15 digits, so element `e` owns digits `15e..15e+14`
with nothing straddling a boundary. Give each element **16 chain slots** — its 15
digits and one that closes it — and eight elements come to 128 chains, which is
already the count the trace wants. On a closing slot's fold row the element's
digits have been accumulated back into the element, and the constraint is one
comparison against the public message.

Renumbering chains is free: any bijection between digits and chains does, as long
as signer and verifier agree, since the tweak follows the chain index.

The five checksum digits go in the closing slots of the **last** five elements,
because the checksum is not known until every message digit has been read and a
circuit can only compare the two once both are complete. The closing slots of the
first three elements carry no digit. Two accumulators run the length of the
trace — the checksum the message digits imply, which is the sum of the flag
counts, and the checksum the checksum digits spell in base w — and the last row
requires them equal. That is what stops an attacker walking every digit forward.

No bit columns are needed. The digit is `(w - 1)` minus the flag count, a sum of
three booleans, so it is in range with nothing further to constrain, and an
element is rebuilt from `digit * 4^slot` directly.

Four columns and eleven periodic markers, for 322 in all. Measured:

| | proof | prove |
|---|---|---|
| chains only | 71.0 KB | 0.103 s |
| digits tied to the message | 72.9 KB | 0.178 s |

**2.7% on the proof and 73% on the proving time**, which is what a signature
verification costs over the chain machinery alone.

### The digit width has to divide thirty

The layout needs `log_w` to divide [`LIMB_BITS`]. It does for w=4, where two bits
divide thirty. It does not for w=16, where four do not: digits straddle element
boundaries, and a circuit would have to carry a partial digit across, which the
fixed row shape has nowhere to put. One more reason w=4 is the parameter, on top
of the 1.9x in permutations the sweep already measured.

### A gap in the scheme, found by constraining it

Constraining the reconstruction surfaced a real one. The scheme reads
`MESSAGE_BITS` = 240 bits, thirty per element, but a Mersenne31 element carries
**thirty-one**, and its top bit is set about half the time. Signing a digest
directly therefore ignored a bit per element: two digests differing only in those
bits produced the same digits, so **one signature verified against both**.

The fix is to sign a reduced message — the low thirty bits of each element —
rather than the digest, which is what `Wots::message_from_digest` now does, with a
test pinning the behaviour. The 240 bits that remain are a 120-bit collision
bound, which is the security the scheme claims anyway. Whoever checks a signature
has to be checking it against that message.

It would not have shown up in the reference implementation, which signs and
verifies through the same dropped bit and agrees with itself. The circuit has to
state the relationship between the message and the digits out loud, and a dropped
bit makes the statement false.

## 12. The circuit is now one permutation width, and what a transfer costs in rows

The leaf hash was the last thing reaching for the width-24 sponge. A leaf is
twenty elements, which is three eight-element chunks and so two compressions:
the same count the sponge charged it, at 300 trace columns rather than 452. The
transaction digest went the same way. A test now asserts that applying a
transfer reaches the wider permutation zero times, because one straggler would
put a second set of permutation columns on every row of an AIR for the sake of a
handful of them.

Where a transfer's permutations stand, all of them width 16:

| | permutations |
|---|---|
| transaction digest | 1 |
| WOTS+ verification | 512 |
| WOTS+ key tree path | 20 |
| state tree, sender | 64 |
| state tree, recipient | 64 |
| total, fee settled per batch | **661** |
| total, fee account touched per transfer | 725 |

Weighted by trace columns that is 661 width-16-equivalent permutations, against
813 when this started. A **19% cut in trace area**, with no second permutation
width anywhere.

### 661 is not a power of two, and that is the next decision

One permutation per row, so a transfer is 661 rows of work. The trace height has
to be a power of two. Both AIRs so far get their row-kind markers from periodic
columns, which cost nothing to commit but whose period has to divide the height,
so the work per unit has to be a power of two as well. That was arranged for the
exit (32 rows) and for the signature (512). It cannot be arranged for 661.

Two ways out, and the choice is worth stating before the transfer AIR is written
rather than after:

**Pad each transfer to 1,024 rows.** Keeps the periodic markers and costs 363
rows of nothing, 55% more rows than the work needs. The chain sweep measured
what rows cost: 512 rows is 71.0 KB and 1,024 is 80.5 KB, so padding would buy
about 13% on the proof and double the proving time.

**Move the markers to a preprocessed trace.** A preprocessed column can hold any
pattern, so a transfer is 661 rows and a batch of N is 661N padded only up to the
next power of two, which for N in the thousands is a fraction of a percent. The
cost is a second committed trace: the markers are around twenty columns against
the main trace's 322, so every query opens about 6% more.

6% on the proof against 35% of the proving time. Section 11 put a block-filling
batch at 28 to 36 cores, so proving time is the binding constraint and the
preprocessed trace is the answer. Worth noting that the first two AIRs were right
to use periodic columns — their work really is a power of two, and a preprocessed
trace there would have been 6% for nothing.

## 13. The account-update AIR

`crates/stark/merkle-air`'s `update` module is the piece a transfer is built
from twice, once for the sender and once for the recipient. Against a public old
root and new root it proves: the old leaf is at the public index under the old
root; the new leaf is at the same index under the new root, reached through the
same siblings; the two leaves differ only as a credit, a debit and a counter step
allow; and the new balance has not wrapped around the field.

### Interleaving, which is not decoration

Sixty-four rows, a power of two, so the row-kind markers stay periodic:

```
  0  old leaf, first compression      1  new leaf, first compression
  2  old leaf, second compression     3  new leaf, second compression
  4  old path, level 0                5  new path, level 0
 ...                                 ...
 62  old path, level 29              63  new path, level 29
```

Even rows work the old side, odd rows the new. Each row's permutation output
goes to the next row's value for its own side while the other side is carried,
which is what keeps everything one row apart: the old leaf's first compression
is two rows from its second but only one carry hop from it, because the new row
between them leaves the old side alone.

The interleaving earns its keep on the siblings. Both paths have to climb
through the same ones or a prover could move the leaf between the old tree and
the new. Adjacent, that is one carried digest. Thirty rows apart it would have
been thirty.

Changing the balance does not change the siblings, only the nodes above the
leaf, so one set of siblings read from the tree before the update serves both
paths.

The two inputs of each path compression are pinned separately, against the
running digest and against the sibling. An earlier version pinned only their
sum, one constraint an element, and that was unsound: the sibling column is the
prover's to choose, so a prover could hash the tree's real pair while the
running digest was a leaf that had never been in the tree, and put the
difference in the sibling. It let an update start from an invented balance, and
the same form in the key path let a stranger's one-time key stand in for the
account's. The forced-exit circuit reads its path differently and was not
affected. `an_old_leaf_that_is_not_in_the_tree_is_refused`,
`a_sender_leaf_that_is_not_in_the_tree_is_refused` and
`a_strangers_key_cannot_hide_in_the_key_path_sibling` build those forgeries in
full, and all three satisfied every constraint before the change.

### A thirty-bit range check for nothing

Balances are two thirty-bit limbs, so `old + credit = new + debit` needs a borrow
and a range check on the new limbs. Without the check a prover can claim a low
limb of `l - d + 2^30`, take a borrow for it, and mint a billion satoshis.

A thirty-bit range check usually wants a lookup table, and uni-stark has no
second table to put one in. It came free instead: the sixty bits go one per row
into the sixty-four rows the hashing already needs, accumulated against a
periodic column of powers of two and compared against the limb when the
thirtieth arrives. One boolean column, one accumulator, two markers. A test
confirms a balance inflated by a limb scale is refused.

The borrow is in {-1, 0, 1} rather than {0, 1}, since credit and debit both
appear and either side can be the larger. Its constraint is a cubic, which is
why the AIR's degree hint is 4.

### Measured

64 rows, 331 columns, **54.6 KB in 23 ms** at blowup 5.

### What it leaves to its caller

The old balance's limbs are not range-checked here. They are valid inductively:
an empty tree's are zero, and every update that wrote one checked it. Worth
stating because it is an assumption the genesis has to honour.

The counter is not range-checked either, so a caller has to stop it wrapping;
at one step per transfer that is 2^32 transfers from one account.

And the nonce check, that the transaction's nonce equals the sender's counter
before the step, belongs to the transfer rather than to the account, so it is
not here.

### What the transfer AIR still has to do

Join the pieces: the transaction digest, the signature over it, the WOTS+ key
tree path, and two of these updates. That is 1 + 512 + 20 + 64 + 64 = 661 rows,
which section 12 explains wants a preprocessed trace rather than periodic
markers. The digits tie to the digest row's output rather than to a public
value, which is what makes the batch message binding local instead of needing a
public message per signature.

## 14. Splitting a digest element, and the one pair that aliases

The signed message is the low thirty bits of each digest element (section 11),
so a circuit that computes the transaction digest itself has to state the
relationship: `x = low + 2^30 * top`.

That is not quite enough, and the gap is not obvious. Mersenne31's modulus is
`2^31 - 1`, so a canonical element runs to `2^31 - 2`, while `low + 2^30 * top`
runs to `2^31 - 1`, which is zero. Exactly one pair is a second name for an
element the prover does not hold:

```
  low = 2^30 - 1, top = 1   ->   2^31 - 1   ==   0   (mod 2^31 - 1)
```

Left alone, a prover holding a digest element of zero could claim its message
limb is `2^30 - 1`, which is a different message under the same digest.

One pair, so one constraint: when the top bit is set, the low part must have an
inverse after `2^30 - 1` is taken off it, which says it is not that value. The
inverse is a witness column, unconstrained when the top bit is clear. Degree 3.
`crates/stark/merkle-air/src/canonical.rs`, with a test that the forgery is
refused whatever the prover puts in the witness column.

The low part still needs its own thirty-bit range check. Section 13 has the
cheap way: a bit a row, accumulated against a periodic column of powers of two,
in rows the hashing needs anyway.

## 15. What L1 has to be handed per exit

The exit circuit commits each exit as `hash(index, leaf)`, with the leaf taken
as witness. That means L1 has to recompute the leaf to check the digest, so it
needs the whole preimage. Balance and public key hash are already in the payout
output, so the extra is the account id, the leaf counter and the L2 auth root:

| | bytes per exit |
|---|---|
| payout output (value 8, pkh 32, recovery tag 1) | 41 |
| account id, leaf counter, auth root | 40 |
| proof, amortised over 1,024 exits | 122 |
| **total** | **203** |

Against a 4.43 MB usable block that is about **21,800 exits a block**, not the
proof-only figure of 35,840 in section 10, which counted the proof and nothing
else.

### Hashing the leaf inside the circuit is worth 40 bytes an exit

If the circuit hashes the leaf from its preimage and commits
`hash(index, balance, pkh)` instead, L1 reads both from the payout output and
needs nothing beyond the account id. Per exit: 41 + 4 + proof. The cost is two
compressions, since the leaf is twenty elements in three chunks, so an exit goes
from 32 rows to 34 and about 6% more proof.

That comes to roughly **168 bytes an exit, or 26,000 a block**: a fifth better
for 6% more proving.

### 34 is not a power of two either

So the exit circuit joins the transfer AIR in wanting a preprocessed trace
rather than periodic markers (section 12). There is a second prize in that. With
periodic markers the batch size has to be a power of two, because the trace
height is; with a preprocessed trace only the height does, so the batch can be
chosen to *fill* it. 65,536 rows holds 1,927 exits at 34 rows each rather than
1,024 at 64-row periods, which amortises the proof about 1.9 times further,
to somewhere near 112 bytes an exit.

The record row stays one row: `index`, two balance limbs and nine public-key-hash
limbs are twelve elements, which is two chunks and so one compression.

## 16. The exit circuit rebuilt: leaf hashing and a preprocessed trace

Both changes section 15 argued for are in. The circuit now hashes the leaf
itself and commits `hash(index, balance, owner)`, and its row markers come from
a preprocessed trace rather than periodic columns.

Thirty-four rows an exit:

```
  0  leaf, first compression
  1  the exit record: index, balance and owner
  2  leaf, second compression
  3  path, level 0
 ...
 32  path, level 29
 33  fold the record into the batch digest
```

The record sits *between* the leaf's two compressions, which is not an
arbitrary place. Everything it has to agree with is then one row away: its
balance and the first five limbs of its owner are in the leaf's first block, the
row before it, and the last four limbs are in the leaf's last block, the row
after. Anywhere else those thirteen elements would need carrying in columns of
their own.

### Filling the trace is worth more than the batch size

The second prize from the preprocessed trace turned out to be the bigger one.
With periodic markers a batch had to be a power of two, because the trace height
is; now only the height does. Two rows of the sweep
(`results/exit-batching.tsv`), both in a 65,536-row trace:

| Exits | Work rows | Waste | Prove | Proof | L1 bytes an exit | Exits a block |
|---|---|---|---|---|---|---|
| 1,024 | 34,816 | 47% | 21.4 s | 147.4 KB | 192 | 23,028 |
| 1,927 | 65,518 | 0% | 21.3 s | 147.3 KB | **123** | **35,939** |

Same proof, same proving time, 88% more exits. The same thing happens at every
size: 60 exits fill a 2,048-row trace where 32 leave it half empty, for the same
97 KB.

"L1 bytes an exit" is the proof share plus the 45 bytes L1 is handed anyway, 41
for the payout output and 4 for the account id, and "exits a block" divides
Jack's 4.43 MB of usable block space by it.

### Against the circuit it replaces

| | old | new |
|---|---|---|
| rows an exit | 32 | 34 |
| row markers | periodic | preprocessed |
| leaf | witness | hashed in-circuit |
| L1 also needs | counter, auth root (40 bytes) | nothing |
| best batch | 1,024 (a power of two) | 1,927 (fills 2^16) |
| L1 bytes an exit | 203 | 123 |
| exits a block | ~21,800 | **35,939** |

65% more exits a block, and it beats the 25,600 the arithmetic in section 15
predicted, because that assumed a power-of-two batch.

### The single-exit case got slightly worse

One exit is 58.8 KB against the old 51.1 KB: thirty-four rows of work now sit in
a sixty-four row trace, and the preprocessed trace adds openings to every query.
That matters, because Jack's live censorship-forcing path posts exactly one
exit. A 15% regression there against 65% at exodus scale is the right trade, but
it is a trade and not a free lunch.

### What the padding rows do

Every marker is zero past the last exit, so nothing but the permutation is asked
of a padding row: the prover fills one with an honest permutation of zeros and
the batch digest carries through untouched. A test proves three exits in a
128-row trace, with 26 rows of padding, and checks the digest still matches what
L1 would compute.

## 17. The transfer circuit, and what it says about v1 throughput

`crates/stark/merkle-air`'s `transfer` module lays out a transfer as the 661
rows section 12 counted:

```
    0        the transaction digest
    1..64    the sender's account update
   65..128   the recipient's
  129..148   the sender's WOTS+ key tree path
  149..660   the signature
```

### What it proves, and what it does not

The state transition. The two accounts move from the public old root to the
public new root, the sender's balance falls by the amount plus the fee, the
recipient's rises by the amount, the sender's counter steps by one and equals
the nonce the transaction claims, and the digest is the hash of the fields all
of that used.

The signature and key-path regions are constrained too, so the circuit proves
the transfer was authorised and not only that its arithmetic was consistent.
Section 18 covers what they prove and what they cost.

### Roots across a batch

Two updates and three roots a transfer, and each transfer starts where the one
before it finished. The public values bind only the two ends of the batch. In
between, a carried root column advances once a transfer has finished with both
accounts, and the root between a transfer's own two updates is carried
separately, since nothing outside should depend on the sender being done first.
This is what the first version got wrong: it compared every transfer's
recipient path against the public new root, which is only true of the last one.

### The proof, not the data, is what bounds v1

Section 8 put L2 transfer data at 30 bytes and a 4.5 MB block at 49,443
transfers. The circuit says that ceiling is unreachable without recursion
(`results/transfer-batching.tsv`):

| Transfers | Trace rows | Blowup | Prove | Bytes a transfer | Transfers a block | Core-seconds a transfer |
|---|---|---|---|---|---|---|
| 1 | 1,024 | 5 | 0.21 s | 95,298 | 46 | 0.42 |
| 32 | 32,768 | 5 | 9.8 s | 4,628 | 951 | 0.61 |
| 99 | 65,536 | 5 | 20.7 s | 1,596 | 2,724 | 0.42 |
| 198 | 131,072 | 2 | 7.1 s | 1,488 | 2,917 | 0.07 |
| 396 | 262,144 | 1 | 16.5 s | 1,298 | **3,336** | 0.08 |

The query count rises as the blowup falls, so that every row is at a
comparable soundness level: 20 queries at blowup 5, 50 at 2, 100 at 1. Proving
times on a two-core box vary about ten per cent run to run; the proof sizes do
not.

The per-transfer cost falls with the logarithm of the batch, as everywhere else
here, but the batch cannot grow far enough for it to reach the data's 30 bytes.
A 2^18-row trace at a FRI blowup of 5 aborted on this machine: the quotient
domain is 32 times the trace, so 2^18 rows of 368 columns is about 12 GB. Low
blowup with many queries is the way to a large batch, and it is better per
transfer as well, since a bigger trace amortises more.

Reaching 30 bytes a transfer would need roughly 17,000 in one proof, about 11
million rows, some forty times what fits. **That is the case for recursion, and
it is quantified now rather than assumed.**

What v1 is worth without it: about 3,300 transfers a block, which at 600-second
spacing is 5.6 transfers a second against L1's own 1.4. A four-fold improvement
rather than the sixty-fold the data ceiling suggested. The sixty-fold is still
there; it is behind recursion.

Proving is cheap at that size: 0.08 core-seconds a transfer, so a
block-filling batch is about 75 core-seconds, well inside one core.

## 18. Authorisation, and what it cost

The signature and the key path are constrained now, so the circuit proves the
transfer was authorised and not only that the arithmetic was consistent. The
chain of statements runs: the transaction digest is the hash of the fields the
state transition used; 128 WOTS+ chains are walked from the positions that
digest's own digits name; their ends fold into a one-time public key; that key
sits at leaf `nonce` of a key tree; and that tree's root is the one in the
sender's account leaf. The nonce has to equal the counter and the counter
steps, so a key signs once -- a second transfer under the same key has no
satisfying trace rather than a forgeable signature.

Two things hold the digits down, and they are worth separating because they
are usually run together. The element binding does the work for a fixed
message: the fifteen digits of a digest element have to add back up to that
element, so for a given transaction there is no freedom in the digits at all.
A chain walked one step too far is caught there, even when the forger walks it
forward himself so the public key never moves. The checksum is for the other
case, the forger hunting a *different* transfer whose digest dominates this
one's digit by digit; any such digest has a smaller checksum, and reaching a
smaller checksum digit means walking a chain backwards.

What is signed is the low thirty bits of each element, not the element.
Mersenne31 is thirty-one bits and fifteen base-four digits reach thirty, so the
circuit states how the two relate, which is the split from section 14 and the
one place the aliasing pair has to be ruled out. The accumulator needs no range
check of its own: fifteen digits of two bits at weights `4^slot` cannot exceed
`2^30 - 1` whatever the prover puts in them.

The signature region runs before the key path so that the public key the chains
fold up to is the input the path's first row reads, one row later. Carrying it
the other way round would cost eight columns on all 661 rows to move a digest
across a boundary two adjacent rows already share.

### What it cost

Nothing that showed in the throughput. Measured on its own, before the supply
bound of section 19 was added on top:

| | before | after |
|---|---:|---:|
| main trace columns | 368 | 376 |
| preprocessed columns | 19 | 38 |
| rows a transfer | 661 | 661 |
| 396-transfer proof | 510,529 B | 504,217 B |
| transfers a block | 3,358 | 3,399 |

The 512 signature rows and the 20 key-path rows were already in the 661,
running honest permutations with nothing said about them, so their trace area
was already spent. Constraining them added eight carried columns, two witness
columns inside rows the signature already had, and nineteen preprocessed
markers. The per-transfer figures reported before any of this were therefore
not optimistic: authorisation was already paid for in rows, and proving it
changed the headline by about one per cent.

## 19. The supply bound

The recipient's balance is the only one a transfer can grow, so it is the only
one that can pass MAX_MONEY. The sender's can only fall, and the total it pays
is bounded above by what the sender had; so if the state starts within the
supply, checking the recipient keeps it there, and that induction is the whole
argument. (The bound on the total was assumed and not enforced: see section 33.) The state implementation refuses an over-supply balance at
`StateTree::set`, and until this was in the circuit a batch could prove a
transition the state would then refuse to apply.

It is stated as a subtraction rather than a comparison, because a balance is
fifty-one bits and the field is thirty-one. What is left of the supply is
computed limb by limb with a borrow, and both of its limbs are range-checked,
which is what says the subtraction did not go below zero. The recipient's own
high limb is checked too, so the equations cannot be satisfied by reading it as
a field element that wrapped.

The low limb alone would not have done it, and the test says so: paying one
unit over the supply wraps that limb to a perfectly legal thirty-bit value, and
the row that catches the forgery is the one where the high limb's bits are all
in. The test asserts that row, so it cannot quietly start passing for another
reason.

This took the range check from 90 bits to 162, which is 72 more rows of the two
bit columns the circuit already had spare. No row was added. The two new
carried columns are paid on all 661 rows, and that is where the cost sits:

| | before | after |
|---|---:|---:|
| main trace columns | 376 | 378 |
| preprocessed columns | 38 | 41 |
| range-checked bits | 90 | 162 |
| 396-transfer proof | 504,217 B | 521,377 B |
| transfers a block | 3,399 | **3,289** |

About three per cent of throughput for a rule the state implementation already
enforces, which makes the two agree on what a valid transition is.

## 20. The fees

The sender pays the amount and the fee, the recipient receives the amount, and
the fee is the difference. Until it was counted the circuit let it vanish: a
batch moved less value into accounts than it took out and said nothing about
the gap, so it did not conserve value and L1 had no way to know what the
sequencer was owed.

Jack settled where fees go. Not a third account update per transfer, which
would cost 64 rows each, but accumulated across the batch and credited once; or,
as he put it, `total_fees` as a public output. The circuit takes the second
branch, because it is the smaller change and leaves the protocol free to credit
the total however it decides. The state model was changed to match:
`apply_transfer` hands the fee back rather than moving it, and `apply_batch`
adds them up. Crediting `FEE_ACCOUNT` from that total is a protocol step outside
the batch, not yet written on either side.

In the circuit: a batch-level accumulator that enters each transfer holding
what the ones before it took and advances at the transfer's last row, and a
per-transfer running total carried like the new balances so the bit-a-row range
check can reach it. The two are tied on the sender's row by a two-limb addition
with a carry, the carry sitting in the recipient's borrow column, which that
row does not use. The last transfer's running total is what the batch publishes.

There is no freedom in it anywhere, and the tests say where each kind of
tampering is caught. A transfer cannot charge a fee other than the one it
signed: the fee is in the digest and in what the sender pays, so the sender's
arithmetic refuses it one row in. The accumulator chain is isolated by
corrupting its columns directly. And a published total one unit off in either
direction is refused at the end.

Four columns, 51 more range bits in rows the circuit already had, two more
public values. The 396-transfer proof is 513,937 bytes against 521,377, and
throughput 3,336 a block against 3,289: inside the noise. Across all three
additions since the circuit proved only the state transition, the headline
moved from 3,358 to 3,336.

## 21. The counter goes into the exit record

The record is now `hash(index, balance, counter, owner)`, at Jack's request,
before the digest is frozen.

The reason is live forcing. A single exit request on L1 has to carry the
counter the account had at the snapshot, authenticated, so that L1 knows what
value a later batch must advance past to cancel a request that has gone stale
or whose funds were already spent. With the counter in the record, that N=1
request and a frozen batch prove through the same circuit, rather than two
circuits that differ by one field.

The cost is small. The record grows from twelve elements to thirteen, still
under sixteen and so still one compression; the exit stays thirty-four rows and
a 65,536-row trace still holds 1,927 exits. The counter is the third element of
the leaf's first block, one row above the record, so binding it is one more
constraint on that row and no new column. On L1 an exit carries the id and the
counter, eight bytes, so 41 + 8 + about 112 of proof is roughly 161 bytes, or
about 27,000 exits a 4.43 MB block.

The test that matters builds a forged trace in which the record claims a
counter one lower than the leaf holds, with the permutation, the carried
record, the fold and the published digest all recomputed to match the claim.
The digest it produces is exactly what L1 would compute from the forged list,
so nothing downstream can tell. The one constraint linking the record's
counter to the leaf rejects it.

## 22. Paying each account once after the freeze

`crates/stark/l2-state/src/claims.rs` is a reference for the L1 rule, with
tests, so the rule exists in code before it is written in the node.

### Scope

Only the frozen exodus needs it. While batches are still being proven, a live
forced exit is settled or cancelled by the counter (section 21). After the
freeze no counter moves again, the root is fixed for good, and "this account
has been paid" becomes a permanent fact L1 has to keep.

### The rule

An exit batch is valid only if its account ids are strictly increasing, every
id is below 2^30, and none has been claimed before. Connecting the block marks
the ids claimed; disconnecting it in a reorg unmarks them, the same way block
undo data restores spent coins.

Strictly increasing rules out a repeat inside a batch, and it turns both the
check against the claimed set and the mempool conflict test into a merge of two
sorted lists. The circuit does not need to enforce the order: L1 reads the list
natively and recomputes the digest over it in that order.

### The range check is not optional

Inside the circuit the index is safe. The path consumes it one boolean bit per
level and it has to reach zero by the fold row, so it is a unique value below
2^30. But the list L1 reads carries a u32, and a u32 at or above the Mersenne31
modulus becomes the same field element as a small one: 5 and 2^31 + 4 are the
same leaf. A claimed set keyed by the raw u32 would see two accounts where the
proof sees one, and pay the second. The test
`an_id_that_wraps_in_the_field_is_refused` shows the alias and the refusal.

### Racing aggregators steal nothing

Anyone can prove a batch for any accounts, since the record binds each payout
to the owner's public key hash. Two overlapping batches conflict like two spends
of one coin and only one is mined, but either way the owners are paid to their
own keys. A griefer can cost an aggregator a re-prove; they cannot redirect a
payout.

### Storage: a bitmap paged on first claim

Jack's layout, and better than the sorted set this section first proposed. A
flat bit per id over 2^30 is 128 MiB from the first claim; split into 4 KiB
pages of 32,768 ids, each allocated on its first claim, the footprint follows
the ids in use. Registration is sequential, so a million accounts touch 31
pages, about 124 KiB, where a set would hold 4 MB of ids before any database
overhead. The worst case stays bounded at 128 MiB. A page whose last claim a
reorg undoes is freed, so what is stored depends only on which ids are claimed.
The test `a_million_sequential_claims_take_thirty_one_pages` measures the 31.

### Settled with Jack

1. A live request still pending at the freeze. Live requests only pay through
   a batch: filing on L1 starts the forcing timer and nothing more. Paying on
   filing would let a user spend on L2 and then file against the prior root
   before the batch lands, and would break the invariant that the L1 pool
   balance equals the committed L2 root. A request no batch answered stays in
   the final root and is paid once, in the exodus, through the bitmap.
2. Zero-balance exits are refused. The dust limit in QBTC's utxo.rs is relay
   policy, not consensus, so every output a block creates lands in the node's
   unspent set in memory and in its UTXO table on disk; zero-value exits would
   let anyone spam both. `Claims::check_exits` refuses them.
3. The fee account, id 0, exits after a freeze like any other account, to
   leaf 0's key hash, if its balance is above zero. Leaf 0 is set at rollup
   genesis, and in the genesis data availability, from a configured operator
   key hash and auth root; `rollup_genesis` refuses an all-zero key hash,
   since L1 checks that a spend's public key hashes to the output's key hash
   and nothing hashes to zeros. The verifier and the bitmap have no special
   case for id 0, and the L1 pool can drain to zero.

## 23. One verifying key per trace height

Jack's plan is for the L1 verifier to hold preprocessed commitments for a range
of power-of-two heights rather than only 2^18, so an operator with more memory
can prove larger batches before recursion. That needed a change first.

### The commitment depended on the batch size, not just the height

The transfer circuit's preprocessed trace laid out row markers for exactly the
transfers in the batch: rows past the last one were zero, and one column marked
the row where the last transfer reached the public new root. So two and three
transfers, which share a 2,048-row trace, had different preprocessed traces and
different verifying keys. A table keyed by height alone would have needed an
entry for every batch size each height can hold.

### Now every slot is laid out

The preprocessed trace marks every slot the height has room for,
`height / 661` of them, so its commitment is a function of the height and
nothing else. A batch smaller than that fills the rest with a dummy: one
account paying another nothing, on a tree of its own, signed by a key that
exists only for it. A main-trace column, `LIVE`, says which slots are real.
It is boolean, constant across a slot, the live slots come first, and the
first slot is live.

The dummy is a transfer the circuit accepts in every respect. The only thing a
dead slot switches off is its contact with the batch: the sender's old path no
longer has to start from the batch's root, the root does not advance at the
end of the recipient's update, and the fee total does not advance at the end
of the slot. Each of those is one existing constraint multiplied by `LIVE`,
degree three against the circuit's four.

The column marking the last transfer's root row is gone. Root and fee total are
held through dead slots and padding anyway, so the last row of the trace holds
what the last live transfer reached, and the public new root and fee total are
checked there.

### What it costs

Nothing measurable. The dummy rows replace padding rows that were committed
anyway, and building the dummy is one transfer done once. At 16 transfers in
16,384 rows the proof went from 140,514 to 137,154 bytes, one preprocessed
column fewer, and proving time stayed within noise (4.78 against 4.87 s).

### Tests

`tests/heights.rs`. The preprocessed traces for two and three transfers at
2,048 rows are identical, and so are their verifying keys, while 2,048 and
4,096 differ. A batch with an empty slot proves against a verifier built from
the height alone. A batch of two proves at 8,192 rows, twelve slots, as an
operator with more memory would. And the empty slots cannot be abused: making
the dummy slot live is refused because it does not start from the batch's root,
a slot cannot change halfway, and a batch with no live slot is refused.

### For L1

The verifier needs, per accepted height, the preprocessed commitment and
nothing else; `TransferAir::with_height(h)` is the whole circuit description.
Which heights to accept is a policy choice. Each one costs L1 a stored
commitment, and the largest bounds the memory an operator can spend on a
batch.

## 24. The exit circuit, one verifying key per height

The same change as section 23, applied to the exit circuit. Its preprocessed
trace marked rows for exactly the exits in the batch, plus a marker on the
last exit's fold row where the digest was complete, so 2 and 3 exits at 128
rows had different verifying keys.

Now the markers cover every slot the height holds (height / 34), and a
smaller batch fills the rest with a dummy: an empty account read from an empty
tree of its own. A main-trace `LIVE` column cuts those slots off. A dead
slot's path does not have to reach the state root, and its record is not
folded into the batch digest; both are one existing constraint multiplied by
`LIVE`, degree three. The final-fold marker is gone: the digest is held
through dead slots and padding and checked on the last row. `LIVE` is
boolean, constant across a slot, live slots come first, and the first slot is
live.

`tests/exit_heights.rs` checks that 2 and 3 exits give the same preprocessed
trace and verifying key at 128 rows while 128 and 256 differ; that the digest
on the last row is L1's digest over the live exits only; that a batch with an
empty slot proves against `ExitAir::with_height(128)`; that a batch of two
fits at 1,024 rows, thirty slots; and that the dummy slot cannot be switched
live, a slot cannot change halfway, and a batch cannot be all dummies.

## 25. L1 integration (third draft)

A proposal for how the L2 sits inside QBTC consensus, written before any
consensus code is touched. Jack asked for this as section 23; 23 and 24 were
already taken by the verifying-key work, so it is 25.

The first draft was read against a private tree at c0ac03e that had fallen
behind. Since the second, everything is checked against the public
`Q-Jack-core/quantum-btc`, now at 5a18233. This draft carries Jack's review of
the second and third: what he settled is in 25.9 and 25.10.

### 25.1 What the L1 code fixes

From the quantum-btc source and Jack's notes:

- `Block`, `Transaction`, `TxIn`, `TxOut` and `UtxoUndoLog` are serialized
  positionally with bincode in `BLK_`, `WIT_` and `UNDO_` across more than
  30,000 blocks. No fields can be added.
- `TxWitness` is `{ signature: Vec<u8>, public_key: Vec<u8> }`. The TXID is
  SHA-256 of `bincode(inputs, outputs)`, so it covers every `TxOut` field
  including `recovery`, and excludes witnesses.
- `is_well_formed` (one witness per input) is enforced in
  `validate_transaction`, the mempool path, as relay policy. `process_block`
  does not enforce it: a block may carry a transaction with more witnesses
  than inputs, and an extra trailing witness is ignored by every check.
- From height 25,000 witnesses are bound by `commit_merkle_root` and are
  never pruned or stripped in GetData. Weight is `3 x core + physical`, so
  witness bytes count once.
- A spend is accepted if the witness key hashes to the output's
  `public_key_hash` and the ML-DSA-65 signature verifies, or else, if the
  output has `recovery`, once `height > record.height + recovery_delay +
  4,320` and `SHA256(witness.public_key) == recovery_hash`.
- `QuantumMempool` has no RBF and rejects a second spend of an outpoint.
- `MempoolTxResponse` verifies ML-DSA on every input without UTXO context,
  bans the peer on failure, and passes `crypto_pre_verified: true`, which
  seeds `verified_tx_cache` by WTXID (`calculate_witness_hash`).
- `sendrawtransaction` has its own gate in `src/rpc/bitcoind.rs`:
  `decode_raw_tx_bytes` and `broadcast_verified_tx` enforce
  `MAX_WALLET_TX_BYTES`, `is_well_formed`, `DUST_LIMIT` on every output and
  ML-DSA pre-verification. The gossip path has no dust rule.
- The mempool and compact blocks identify a transaction by TXID. The mempool
  keeps the first witness it saw for one, and a compact block is rebuilt from
  that copy, so a different witness gives a block that fails its
  `commit_merkle_root` check and is dropped.
- `ReconcileMempool` and `get_txs_for_mining` look at outpoints only. Any
  other reason a transaction stops being valid is invisible to them.
- `ReconcileMempool` runs only on a tie-breaker or deep reorganisation. A
  normal tip advance in `main.rs`, the orphan cascade and `/api/submit_block`
  in `rpc.rs` run `atomic_sweep` alone. Its snapshot carries inputs and
  outputs, without witnesses or heights.
- `validate_transaction` looks up inputs in `unspent_outputs` only;
  `virtual_utxo_cache` exists in `process_block` alone. The mempool therefore
  does not admit a transaction whose parent is unconfirmed.
- Every relay path refuses a transaction paying less than 1,000 satoshis
  (`exact_fee < 1000` in `main.rs`, `rpc.rs` and `bitcoind.rs`), besides the
  5 sats/WU rate in `blind_box.rs`.
- State reaches RocksDB three ways: `commit_state_transition` per block,
  `commit_state_batch` for up to 30 blocks or 8 MB during deep sync, and
  `--rescan`, which writes `UTXO_` chunks directly.
- `MAX_TEMPLATE_BLOCK_BYTES` 4.5 MB, GetData batching stops at 1.8 MB,
  `MIN_RELAY_FEE_RATE` 5 sats/WU, `MAX_BLOCK_WEIGHT` 32,000,000.

### 25.2 Sentinel outputs, and the recovery trap

L1 custody uses two sentinel key hashes:

    POOL_PKH   = SHA256("QBTC-L2/v1/pool")
    TICKET_PKH = SHA256("QBTC-L2/v1/ticket")

No ML-DSA key hashes to either, so on today's rules a sentinel output can
never be spent through the primary path. It falls through to the recovery
branch, and that is the trap. The natural place for a 32-byte commitment in
the TXID is `recovery.recovery_hash`, which is where the hash of a recovery
key goes. The recovery branch wants a key hashing to it and a signature by
that key, so the public preimage of an honest commitment does not open it.
But whoever makes a sentinel output could put the hash of their own key there
instead, and with a small `recovery_delay` take the output 4,320 blocks
later. Earlier drafts said the preimage alone was enough; the node also
checks the signature.

So every sentinel output carries

    recovery = Some(RecoveryInfo { recovery_hash: commitment,
                                   recovery_delay: RECOVERY_NEVER })
    RECOVERY_NEVER = 2^62

`height + 2^62 + 4,320` is never reached and never overflows, so the recovery
branch is dead for sentinels on every node, upgraded or not. Upgraded nodes
also reject, as a consensus rule from activation, any transaction that
creates a sentinel output with a different `recovery_delay`, or with
`recovery` absent, and they route every sentinel input to L2 validation
before the ML-DSA and recovery paths are consulted. The public tree adds the
three terms with `saturating_add`, so `u64::MAX` would be safe there too, but
2^62 is safe under plain addition as well and does not depend on it.

Only outputs the L2 rules created count. From activation, creating a sentinel
output outside a valid QL2 transaction is a consensus error, so the only
fakes are outputs made before activation. The live pool outpoint and the open
FORCE tickets are listed in `L2Meta`. DEPOSIT tickets are not, which keeps the
snapshot and the undo records small: spending a DEPOSIT ticket requires its
`UtxoRecord.height >= L2_ACTIVATION_HEIGHT`, which is enough to refuse a
pre-activation `TICKET_PKH` output.

### 25.3 One envelope for every L2 transaction

Every L2 transaction is an ordinary `Transaction` with one extra witness at
the end: `witnesses.len() == inputs.len() + 1`.

    envelope.signature  = "QL2" | version u8 | kind u8 | log_height u8 | payload
    envelope.public_key = data availability bytes (may be empty)

Witnesses for ordinary inputs are ML-DSA as today. Witnesses for sentinel
inputs are empty (both vectors zero length); the envelope carries what L2
validation needs. Upgraded relay policy accepts exactly one trailing witness
when it starts with `QL2`. Because `process_block` already tolerates extra
witnesses, the kinds that spend no sentinel (deposit and forcing tickets) are
valid in blocks for nodes that have not upgraded; the kinds that spend the
pool are not, which makes L2 activation a hard fork at a fixed height, as
`CONSENSUS_HARDFORK_V2_HEIGHT` was. The new rules on FORCE below only narrow
what is valid, so they do not change that.

The envelope is committed in the TXID. The TXID leaves witnesses out, so
without a rule the envelope is the one part of an L2 transaction nobody
signs. A relay could swap a FORCE proof for another valid one, or for bytes
that fail, under the same TXID, and the nodes that saw the swapped copy first
would hold it in the mempool and fail to rebuild the compact block carrying
the real one. So the sentinel output each kind creates includes

    env = SHA256(envelope.signature length | envelope.signature |
                 envelope.public_key)

in its commitment. ML-DSA on the ordinary inputs then covers the envelope
too, and a copy with a different envelope is refused by one hash before any
proof is verified. It is not circular, because no proof depends on that
output's commitment. A ticket commits to the `env` of the transaction that
created it, so a BATCH or REFUND that reveals its preimage reveals that value
too.

REFUND creates no sentinel output, so nothing commits to its envelope. Its
envelope is therefore fixed by rule: `log_height == 0`, empty `public_key`,
and a payload exactly as long as the preimage. The ticket's `recovery_hash`
then fixes every byte of the REFUND envelope.

Fees for the pool-spending kinds. EXODUS has nothing to pay the miner with
(`pool_in == new_pool + sum(record balances)`), and neither does a BATCH with
no transfer fees and no forfeited bond, such as the first batch of deposits
or one that only pays an honest FORCE exit. Both would fall under the
1,000-satoshi relay floor. BATCH and EXODUS may therefore carry trailing
ordinary inputs, signed with ML-DSA as usual, after the pool and the tickets.
EXODUS may also carry at most one trailing change output after its payouts;
a BATCH's change is one of `outputs[1..]` and so already inside the payout
hash below. A copier can take an EXODUS proof and pay the fee from its own
coins, but the payouts are fixed by the exit records, so nothing is gained.

The kinds:

| kind | spends | creates | envelope payload |
|---|---|---|---|
| GENESIS | operator UTXOs | the first pool output | leaf 0's pkh and auth root |
| DEPOSIT | user UTXOs | one ticket | the ticket's commitment preimage |
| FORCE | a UTXO of the account's owner, then any | one ticket | N=1 ExitAir proof, root, exit record, refund pkh |
| BATCH | pool, tickets, then fee inputs | new pool, payouts (change included) | proofs, public values, swept-ticket list, DA |
| EXODUS | pool, then fee inputs | new pool, payouts, at most one change output | ExitAir proof, sorted exit records |
| REFUND | one ticket | an ordinary output | the preimage alone (canonical envelope); the ticket witness is ML-DSA of the refund key |

### 25.4 Pool and tickets

There is one live pool output per L2 instance, and only BATCH and, after a
freeze, EXODUS spend it, always as input 0, always re-creating it as output 0.
Its value is the L2's custody, and its `recovery_hash` commits to

    SHA256("pool" | new_root | batch_no | frozen flag | env)

which puts the committed root in the TXID. Consecutive batches can spend each
other's pool output inside one block; `blind_box.rs` DAG ordering and the
UTXO actor's `virtual_utxo_cache` already handle that chaining.

Users never spend the pool. Two users spending it at once would collide in
the mempool, and a sequencer could censor a forcing request by keeping the
pool output pinned. Instead a user spends their own UTXOs into a ticket:

- DEPOSIT ticket, value v, commitment `SHA256("deposit" | account id or new
  | l1_owner_pkh | l2_auth_root | refund_pkh | expiry_height | env)`. A batch
  that sweeps it reveals the preimage, adds v to the pool, and credits v to
  the account in the proven state transition.
- FORCE ticket, value FORCE_BOND = 350,000 satoshis, commitment `SHA256("force" | account id |
  snapshot counter | refund_pkh | env)`. Filing starts the forcing timer and
  pays nothing: live requests pay only through a batch.
- REFUND: a DEPOSIT ticket unswept after `expiry_height`, or any ticket
  unswept when the L2 freezes, can be spent by the refund key. The ticket's
  witness is an ML-DSA signature by a key hashing to `refund_pkh`, and the
  envelope reveals the preimage.

#### Admitting a FORCE ticket

The first draft let anyone file against any
account id, with nothing proven. Jack found what that allows: forcing a
stranger out of the L2 for the cost of a bond that comes back, or naming an
account that was never allocated, whose counter can never move and whose zero
balance can never be paid, and so freezing the L2 for free. FORCE therefore
carries an ExitAir proof for the one account, and L1 accepts it only if

1. the L2 is not frozen, and the proof verifies at an accepted height with
   exactly one exit;
2. its root is the committed root, or was the committed root at the end of one
   of the last ROOT_WINDOW = 288 blocks;
3. the proven balance is above zero;
4. input 0 spends an output whose `public_key_hash` is the leaf's
   `l1_owner_pkh`, and does so through the primary path: the witness key
   itself must hash to it. A recovery spend of such an output does not count,
   because it shows the recovery key and not the owner's;
5. the account has no open FORCE ticket.

The proven counter becomes the ticket's snapshot counter. The payout address
is the leaf's owner, which no transition can change, so L1 already holds
everything it needs to pay the exit later.

Block-end roots are used so that a sequencer cannot flush the window by
chaining batches inside a block. An older root is safe to accept because a
balance only falls when the counter moves: an account still at the snapshot
counter holds at least the proven balance.

#### Clearing a FORCE ticket

A batch does one of two things.

- It pays. The leaf is at the snapshot counter; the batch debits its whole
  balance, pays that to the owner, returns the bond to `refund_pkh`, and
  steps the leaf's counter by one. The step is needed because older roots
  remain usable: without it, an account that had just been paid could file
  again from a root where it still had a balance, and that ticket could
  neither be paid nor shown stale. An account that has used its last one-time
  key can still be forced out; the step only takes its counter one past the
  end of its key tree, where it could not sign anyway.
- It shows the counter has passed the snapshot, with an ExitAir record of the
  account under one of the roots the batch proves. The bond is then forfeited
  to the batch. This record is evidence and pays nothing, so the zero-balance
  refusal of section 22 must not be applied to it: an account that spent
  everything after the snapshot has a balance of zero.

An honest user can lose a bond in one way. A sequencer that has been sitting
on a signed transfer can include it once the ticket is filed, which moves the
counter. There can be only one such transfer, since the next needs the next
counter, so it costs one bond and the second filing holds.

If a FORCE ticket is still unswept FORCE_WINDOW blocks after it was mined, the
L2 is frozen at its last committed root.

#### Value

Fees leave through the pool, as Jack proposed, instead of being
credited to leaf 0:

    pool_out = pool_in + swept deposits - live exits - total_fees

so the pool always equals the sum of the L2 balances, a batch of transfers
needs no extra segment, and the fees can pay the miner. Leaf 0 stays an
ordinary account.

#### Payouts have to be tied to the proof

Crediting leaf 0 named the receiver
of the fees inside the state. Releasing them on L1 does not: `total_fees`,
and any forfeited bonds, go to whichever outputs the batch transaction
happens to have. The proofs and the DA are public once the batch is relayed,
so a miner could take them, build the same batch with its own address, and
collect the fees. An operator signature on the transaction does not stop
that, because the copy is a different transaction. So every segment proof in
a batch takes nine more public values, the limbs of

    payouts = SHA256("payouts" | bincode(outputs[1..]))

No constraint reads them. The transcript absorbs every public value, so a
proof made for one set of payouts does not verify for another. Output 0 is
left out because the rules fix its value and commitment already, and the
inputs are left out so that a batch need not be proven again when a reorg
changes the pool outpoint. `tests/payout.rs` proves an exit with the extra
values and checks that a different hash is refused. EXODUS does not need it:
its payouts are fixed by the exit records.

#### An empty pool

The first pool output holds zero, and a live L2 whose
accounts have all left does too; BATCH re-creates it regardless, since the
next batch has to spend something. EXODUS re-creates it too, at 0 satoshis,
even when it pays the last of the pool. The second draft left it out, and
Jack found the cost: output 0 is the only sentinel output an EXODUS makes, so
without it nothing commits to its envelope, and the last exits could be
proven again at a larger log_height under the same TXID, which breaks the
witness commitment of a compact block. Frozen and at zero, the output can
never be spent, and 25.5 already exempts it from the dust rule.

After a freeze no batch is valid. EXODUS spends the pool and pays each record
to its key hash, under the rules of section 22: ids strictly increasing and
below 2^30, no zero balance, none already claimed, digest equal to the proof's
public digest, root equal to the frozen root. Accounts with unanswered FORCE
tickets are paid here, once, through the bitmap.

### 25.5 Verification path in the node

`MempoolTxResponse` must not pre-verify an L2 transaction: its sentinel
inputs have empty witnesses, and pre-verification would fail and ban an
honest peer. `broadcast_verified_tx` needs the same branch, or
`sendrawtransaction` would refuse every L2 transaction at `is_well_formed`;
the branch also has to skip `DUST_LIMIT` for the outputs the L2 rules
dictate, because a pool at zero or an exit of a few satoshis is not the
sender's choice. A transaction whose last witness starts with `QL2` goes to the
UTXO actor with `crypto_pre_verified: false`. The actor verifies the ML-DSA
witnesses of its ordinary inputs itself, with UTXO context, and only then the
STARK proofs, and inserts the WTXID into `verified_tx_cache` only after both
pass.

A cache hit covers signatures and proofs, which depend on the transaction
alone. It never covers what depends on the chain, and `process_block` runs
these checks for every transaction, hit or not: the rules on sentinel
outputs, the old root against the committed one, the root window, open
tickets, claimed ids, the freeze.

The mempool needs the same distinction. An L2 transaction can go stale with
all its outpoints unspent: a FORCE whose root has left the window, a second
FORCE for one account, a DEPOSIT past its expiry, anything filed before a
freeze. `get_txs_for_mining` would pack them and the miner's own block would
be refused. Today a normal tip advance only runs `atomic_sweep`, and
`ReconcileMempool` sees neither witnesses nor heights (25.1). So every tip
advance, orphan cascades and `/api/submit_block` included, runs an L2
reconciliation over the mempool's QL2 transactions with their envelopes and
the new height, and the template admits one open FORCE per account.

Two limits for v1. The mempool does not admit a child of an unconfirmed
parent, so over gossip a pool output is spent by one BATCH per block; chained
batches in one block remain possible for a miner who builds them itself.
And `sendrawtransaction` refuses anything over `MAX_WALLET_TX_BYTES`
(2.5 MB) today; for QL2 transactions the cap is lifted to the template limit
(25.9, item 14).

Peer banning stays for malformed envelopes (bad magic, unknown kind,
log_height outside the table, undecodable proof). A batch that fails only
because its old root is no longer the committed one, which a reorg or a
competing batch can cause, is dropped without a ban.

### 25.6 L2 state under the UTXO actor

L2 state lives in `UtxoActor` beside the UTXO set:

- `L2Meta`: committed root, batch number, pool outpoint, frozen height if
  any, open FORCE tickets (account id, snapshot counter, owner, deadline),
  and the root window. Small; cloned with the snapshot.
- The root window stores a root only when it changes, with the height of the
  last block it closed. A root is accepted while that height is within
  ROOT_WINDOW of the tip, which is the same rule as one entry per block and
  costs nothing while the L2 is idle.
- The claimed-id bitmap: 4 KiB pages held as `Arc<Page>` in a map, so
  `GetSnapshot` copies pointers, not pages, and a write uses
  `Arc::make_mut`, copying only the page it touches.
- `L2Undo` per block: the `L2Meta` before the block and the previous contents
  of every page the block changed (or their absence, for pages it created).
  The pages to write are taken from the `L2Undo` entries themselves, as the
  union over every block in a write, not from a dirty flag reset per block.
  That gives the same answer for `commit_state_transition` (one block) and
  `commit_state_batch` (up to 30).

`DisconnectBlock` applies the block's `L2Undo` alongside the UTXO undo, before
txs are resurrected into the mempool. RocksDB keys `L2M_` (meta), `L2P_` +
page index (4,096 bytes each, dirty pages only) and `L2U_` + big-endian height
+ block hash, the layout `UNDO_` uses, go in the
same `WriteBatch` as the UTXO changes, and `rollback_chain` deletes and
restores them in the same loop. `--rescan` wipes `L2M_`, `L2P_` and `L2U_` with
`UTXO_`, replays from the activation height with witnesses loaded, because
every L2 rule reads the envelope, and writes `L2M_`, `L2P_` and `L2U_` beside
its `UTXO_` chunks.

### 25.7 Accepted heights

Measured peak memory of the transfer prover: 1.06 GB at 2^14 rows, 4.20 GB
at 2^16. That is about 64 KB a row, and it scales linearly, so by
extrapolation (not measured):

| log_height | transfers | prover memory | proof time, extrapolated |
|---:|---:|---:|---:|
| 16 | 99 | 4.2 GB (measured) | 22 s (measured) |
| 18 | 396 | about 17 GB | about 1.5 min |
| 20 | 1,586 | about 67 GB | about 6 min |
| 21 | 3,172 | about 134 GB | about 13 min |

Agreed tables: ExitAir `6..=16` (1 to 1,927 exits), TransferAir `10..=20`
(1 to 1,586 transfers). 2^20 already needs a large server; 2^21 would put the
largest batch out of reach of any ordinary operator before recursion.
Proofs are 140 to 165 KB, so at 5 sats/WU a single proof costs about
0.008 QBTC in fees, and a 4.5 MB template holds about 25 of them. An N=1 exit
proof at 2^6 is 59,616 bytes, 298,080 satoshis at 5 sats/WU on its own. With
the ticket input, the preimage, the public values and the payout and refund
outputs, the extra fee of paying one FORCE exit comes to just over 301,500
satoshis, so FORCE_BOND is 350,000.

### 25.8 The batch circuits

A BATCH changes the root in more ways than the transfer circuit proves:
deposits credit an account or open one, and a live N=1 exit takes an account
to zero and steps its counter. Clearing a ticket by an advanced counter needs
no new circuit, since it is an ExitAir record, and the fee total needs none
since 25.4. Section 27 describes what was built; in short:

- The update AIR takes a kind. `Plain` is the old circuit and serves a
  deposit into an existing account. `LiveExit` also constrains the new balance
  to zero, the credit to zero and the counter step to one, and makes the
  counter before the step public. `Create` constrains the old leaf to the
  empty leaf, debit and counter step to zero, and the new leaf's key tree root
  and owner to public values.
- A BATCH proves a chain of roots: deposits and openings, then at most one
  transfer batch, then live exits, each segment with its own proof and public
  old and new roots. L1 checks that they chain from the committed root to the
  new one, and every proof carries the payout hash.

### 25.9 Settled with Jack

1. The trailing envelope witness. `process_block` loops over the inputs and
   never calls `is_well_formed`, while the witness hash, the weight and
   `WIT_` cover the full list.
2. FORCE_WINDOW 2,016 blocks, deposit expiry 4,320 blocks, FORCE_BOND
   350,000 satoshis.
3. `total_fees` is released from the pool, not credited to leaf 0, and the
   payouts hash goes into every segment's public values, rather than a fixed
   operator key hash in `L2Meta`.
4. TransferAir `10..=20`, ExitAir `6..=16`.
5. FORCE carries an N=1 proof against a recent root, with the owner check, no
   duplicates, the counter step on a live exit, and the bond forfeited when
   the counter has moved.
6. `env` in every sentinel commitment, including the creating transaction's
   `env` inside a ticket; a canonical envelope on REFUND.
7. ROOT_WINDOW 288 blocks, stored sparsely with heights.
8. EXODUS always re-creates output 0, at 0 satoshis if the pool is empty.
9. Trailing ML-DSA fee inputs on BATCH and EXODUS, and at most one trailing
   change output on EXODUS.
10. DEPOSIT tickets stay out of `L2Meta`; a height check refuses
    pre-activation fakes.
11. L2 reconciliation on every tip advance; one BATCH per block over gossip
    for v1.
12. Pages to write come from the union of `L2Undo` entries; `--rescan` writes
    the L2 keys.
13. The key prefixes end in an underscore.
14. `sendrawtransaction` takes QL2 transactions up to
    `MAX_TEMPLATE_BLOCK_BYTES - BLOCK_TEMPLATE_RESERVE_BYTES` (4,434,464
    bytes), so an external prover can submit a full batch over RPC.
    `decode_raw_tx_bytes`, which runs before witnesses are looked at and is
    shared with `decoderawtransaction`, decodes up to that cap;
    `broadcast_verified_tx` keeps `MAX_WALLET_TX_BYTES` for everything else.
    The rest of the path has room: about 8.9 MB of hex under the 16 MiB body
    limit in `rpc.rs`, about 8.4 MB of CBOR under the 16 MiB Yamux window and
    the 64 MiB `wide_cbor` response cap.

### 25.10 Settled since

1. One fork height covers both the L2 and `ASERT_CUBIC_FIX_HEIGHT`, set once
   the L1 patch is wired up.
2. An opening's index is the next unused one, and L1 requires it.
3. The multi-slot update circuit goes into v1 before the verifying keys are
   frozen. It is built: section 28.
4. MultiAir heights are `7..=16`, up to 1,008 deposits or live exits, or 992
   openings, in one proof.

## 26. The owner's last four limbs were not held

Found while reading the update AIR for 25.8, fixed in the same commit.

A leaf is twenty elements: two balance limbs, the counter, the eight-element
L2 key tree root and the nine limbs of the L1 owner's key hash. The first
compression takes elements 0 to 15, and the second takes the first one's
digest with elements 16 to 19, which are owner limbs 5 to 8. Both the update
AIR and the transfer AIR checked that an update leaves the account's other
fields alone with a loop over the first block only, `COUNTER + 1..WIDTH`.
Nothing tied the last block of the old leaf to the last block of the new.

So a proof could change the last four limbs of the owner of any account a
transfer touched, sender or recipient, and still verify. A probe test showed
both AIRs accepting a flipped last byte. Taking money that way is out of
reach: an attacker would need an ML-DSA key whose hash agrees with the
victim's in its first five limbs. But writing in a value nobody holds is
enough to break the escape hatch. FORCE requires the filer to spend an
output whose key hash is the leaf's owner, so the victim could no longer
file, and the exodus would pay the account's balance to a key that does not
exist. A sequencer could freeze any account it routed a transfer through.

The exit AIR was not affected: it reads owner limbs 5 to 8 from the leaf's
last block into the exit record explicitly (section 21).

The fix is four degree-2 transition constraints in each AIR, on the old
side's second-compression row, whose next row is the new side's: the four
tail elements are equal. No column, row or preprocessed value changes, so the
verifying keys stay as they were. `the_owner_tail_cannot_change` and
`neither_owner_can_change` flip owner bytes in the last block and the first,
for both accounts of a transfer, and check that every variant is refused.

The lesson for 25.8: every "this field does not change" constraint has to be
stated over all twenty elements, which for this leaf means over both blocks.

## 27. The batch circuits, built

`merkle-air/src/update.rs` and `merkle-air/src/batch.rs`, tests in
`merkle-air/tests/batch.rs`.

### Three kinds of update

The update AIR now takes a `Kind`, fixed when the AIR is built, so the key a
verifier checks against says which rules the proof obeyed. The plain kind is
the circuit of section 13 unchanged.

| Kind | Extra constraints | Extra public values |
|---|---|---|
| `Plain` | none | none |
| `LiveExit` | new balance limbs 0, credit 0, counter step 1, old counter equals the public value | the counter before the step |
| `Create` | old leaf all twenty elements 0, debit 0, counter step 0, new key tree root and owner equal the public values | key tree root (8), owner limbs (9) |

`LiveExit` needs no constraint on the debit: with the new balance zero and no
credit, the balance equation leaves the old balance as the only debit that
satisfies it. `Create` replaces the "nothing else changes" checks of both
blocks by "the old leaf is empty and the new one is what the ticket named".
An account emptied by an exit is not the empty leaf, since its owner and
counter stay set, so an opening cannot take it over; a test checks that.

### The chain

`verify_batch(committed_root, new_root, payouts, segments)` is the check L1
runs. It refuses a batch whose segments are out of order (deposits and
openings, then at most one transfer batch, then exits), whose roots do not
chain, that does not end at the claimed root, that is empty, whose proofs do
not verify for exactly the step they claim, or that opens an account for the
all-zero owner. It returns what L1 has to move: deposits, exits, fees, and the
live exits with their snapshot counters. The honest test checks
`L2 sum after + exits + fees = L2 sum before + deposits`, which is the pool
equation of 25.4.

Every segment AIR is wrapped in `Bound`, which appends the nine payout limbs
to its public values without constraining them (25.4).

### Measured

One batch of a deposit, an opening, one transfer and a live exit, blowup 5:

| Segment | Proof |
|---|---:|
| Deposit (`Plain`) | 57,764 bytes |
| Opening (`Create`) | 55,748 bytes |
| One transfer at 1,024 rows | 96,210 bytes |
| Live exit (`LiveExit`) | 56,356 bytes |

At 5 sats/WU an update segment costs about 0.0028 QBTC. That is acceptable
for v1 but grows linearly with deposits and exits per batch. Section 28
replaces these segments with one proof per kind.

### Left to L1

The circuits do not see tickets. L1 still has to check that a deposit's index
and amount are the ticket's, that an opening's index, key tree root and owner
are the ticket's, that a live exit's index and old counter are the open FORCE
ticket's, and that an opening's index is the next unused one (any empty leaf
is sound; this one keeps the claimed-id bitmap dense, 25.10).

## 28. Many updates in one proof

`merkle-air/src/multi.rs`, tests in `merkle-air/tests/multi.rs`. It replaces
the single-update segments of section 27 in `batch.rs`: a batch step is now a
kind (`Deposit`, `Opening`, `LiveExit`), a height and a list of records.

### Shape

A slot is the single update's sixty-four rows with one fold row between the
leaves and the paths, or two for an opening, so 65 or 66 rows. The markers are
preprocessed and cover every slot the height holds, so there is one verifying
key per kind and height. `LIVE` cuts the empty slots off, as in sections 23
and 24. A `ROOT` column runs through the slots: a live slot's old path has to
end on it, and its new path replaces it.

### The list is bound by a digest

Public values per account would make the key depend on the batch, so the
circuit folds a record per slot into a running digest and publishes the last
one:

```text
acc = compress(acc, [index, amount low, amount high, old counter, 0, 0, 0, 0])
acc = compress(acc, new leaf digest)                        openings only
```

The new leaf's digest stands for the key tree root and the owner. L1 has both
from the ticket and hashes the leaf itself.

### What L1 checks before it folds

The circuit sees field elements. An index or a counter raised by the field's
order folds to the same digest, so L1 refuses a record whose index is not under
2^30, whose counter is not under 2^31 - 1, or whose amount is not under 2^60.
The single-update segments did not check the index or the counter either.
`an_entry_that_aliases_in_the_field_is_refused` shows the aliases and that
they are refused.

### Tests

Each of the 51 constraint statements was removed in turn, and every removal
makes a test fail. The tests that do it build whole forgeries, consistent
everywhere except at the one rule they break, including the sibling forgery of
section 13.

### Measured

Blowup 5, two CPU cores, times include the preprocessed setup. A verifier that
stores its keys does not pay that part.

| Updates | Rows | Proof | Per update | Proved in |
|---:|---:|---:|---:|---:|
| 1 deposit | 128 | 68,790 bytes | 68,790 | 43 ms |
| 15 deposits | 1,024 | 89,850 bytes | 5,990 | 0.34 s |
| 100 deposits | 8,192 | 122,974 bytes | 1,230 | 4 s |
| 1,008 deposits | 65,536 | 156,770 bytes | 156 | 28 s |
| 100 openings | 8,192 | 121,502 bytes | 1,215 | 3 s |
| 1,008 live exits | 65,536 | 152,226 bytes | 151 | 27 s |

One update alone costs about 13 KB more than the single-update circuit did.
From two on the list is smaller.

`batch.rs` accepts heights `7..=16` for updates, settled in 25.10.

## 29. The L1 patch, first piece

`src/l2.rs` in a branch of quantum-btc holds the transaction format of 25.2 to
25.4 and nothing else: the two custody key hashes, the envelope, the ticket
preimages, the pool commitment and the payout hash. `L2_ACTIVATION_HEIGHT` is
unscheduled and no consensus code calls the module.

What the format settles beyond section 25:

- Integers are little-endian and every ticket field has a fixed width, 149
  bytes for a deposit and 80 for a forced exit. Tags are padded to eight
  bytes. A preimage has one encoding: a deposit to an existing account carries
  zeros where the owner and the key tree root would be, and a reader refuses
  anything else.
- The kind byte is 0 to 5 in the order of the table in 25.3, and the envelope
  version is 1.
- An envelope is recognised only when there is exactly one witness more than
  inputs. Any other surplus stays an ignored surplus, as today.
- An index past 2^30, a counter or a key tree root element past the field's
  order, and a new account with the all-zero owner are refused when the ticket
  is read, before any proof sees them.

## 30. The L1 patch, second piece

`src/l2/state.rs` holds the state of 25.6, and `storage.rs` writes, undoes and
loads it. No consensus rule calls it yet.

- A block works on a copy, which replaces the state only if the whole block is
  valid. What a block changed travels in the UTXO undo log, in a field that
  serialization skips, so `ApplyBlock`, `DisconnectBlock`, both commit paths
  and `rollback_chain` carry it without a new parameter and the `UNDO_`
  records keep their bytes.
- 25.6 has the pages to write come from the union of the undo entries, read
  from the final state. Instead each change holds the values after the block
  too, as pointers, and the blocks of a batch are written in order. The result
  on disk is the same and it does not depend on which snapshot the caller took.
- A forced exit may be answered up to and including block `mined + 2,016`. The
  L2 freezes at the start of the next one, before its transactions.
- A root that only existed inside a block, between two chained batches, never
  enters the window.
- The window is pruned only when a root is added, so an idle L2 writes nothing.
- A damaged `L2M_`, `L2P_` or `L2U_` record stops the node with a message to
  rescan, rather than being skipped.

The storage test drives commits, batches, rollbacks and a second branch, and
restarts after each to compare the disk with memory. Rescan is only covered as
far as which keys it wipes; replaying L2 blocks can be tested once the rules
exist.

## 31. The L1 patch, third piece

The node links the verifier and reads the payloads that carry proofs. No
consensus rule calls it yet. In this repository `verifier.rs` is the side L1
runs; in the node `src/l2/proof.rs` reads and writes the payloads.

### Verifying keys

A key is a commitment to the preprocessed trace of one circuit at one height.
Until now the code here rebuilt it for every proof. That does not carry over to
a node: the transfer key takes 0.9 s at 2^14, 5 s at 2^16 and 52 s with 3.8 GB
of memory at 2^19, and 2^20 did not fit in 7 GB without swap. The 52 keys L1
accepts ship as `keys.bin`, 13,625 bytes. The `keys` tool writes the file, a
test rebuilds the keys up to 2^12 on every run, and an ignored test rebuilds
all of them. Jack should run that one, or the tool, before activation, since a
wrong key is a wrong circuit.

### Untrusted bytes

- A proof is at most 256 KB, and has to encode back to the bytes it was read
  from. The field's decoder already refuses non-canonical elements.
- Counts are checked against the bytes that are left before anything is
  allocated, and a batch holds at most 16 proofs.
- The verifier returns errors on bad input. A panic is caught as well and
  counts as a refusal. In about 6,500 damaged proofs, 5,354 of which still
  decoded, none panicked.
- `verify_batch` now refuses a fee total past two limbs, and adds with a check
  for overflow. The first could have stood for a smaller total in the field.
  The pool equation would have refused it, because the difference is far more
  than the supply, but a check should not lean on a later one.

### Payloads

Integers are little-endian, a root is eight canonical elements, and a proof is
its length in four bytes and then its bytes.

| kind | payload |
|---|---|
| FORCE | root, exit record, refund key hash, proof |
| EXODUS | count, exit records sorted by index without repeats, proof |
| BATCH | step count, steps, and optionally the moved accounts |

An exit record is index, balance, counter and owner, 48 bytes. A step is its
type (0 deposits, 1 openings, 2 transfers, 3 live exits), its height, its new
root, then its records or its fee total, then its proof. A step's old root is
not written: it is the one before.

Two choices the earlier sections left open:

- The proof that a FORCE ticket is stale (25.4) is always against the root the
  batch ends at. Counters never go back, so one root serves for every ticket,
  and one proof covers them all.
- A batch may carry that proof and no step. A ticket can be filed under a root
  from before its account's last transfer, so it can be stale from the start.
  If nothing else happens on the L2, the sequencer still has to be able to
  answer it, or the L2 would freeze for nothing. No step proof binds the
  payouts of such a batch, so whoever publishes it first gets the bond.

## 32. The L1 patch, fourth piece

`src/l2/rules.rs` in the node holds the rules for the six kinds, and
`process_block` calls it from `L2_ACTIVATION_HEIGHT`, which is still not
scheduled. The rules that depend on the chain run first, then the signatures,
then the proofs. One test takes an L2 from genesis through deposits, a transfer,
a forced exit, a stale one, a freeze and the last exit, tries to cheat at each
step, and then disconnects every block and compares the state.

What this changes in the format of sections 25 and 31:

- The payload of a DEPOSIT is the ticket's preimage without its last field. That
  field is the hash of the envelope, and the envelope cannot contain it.
- BATCH and EXODUS start with the root they were proven against. Whether the
  proofs hold then depends on the transaction alone, so the result can be
  cached, and a batch that came too late can be told from an invalid one.
- A BATCH lists the preimages of the tickets it sweeps, in the order of its
  inputs. Deposits, openings, live exits and moved accounts have to come in the
  same order as their tickets.
- A paid FORCE ticket makes two outputs, the balance to the owner and the bond
  to the refund key, in ticket order right after the pool.
- `L2Meta` holds the next unused index. A deposit into an account that is not
  open yet is refused, both as a ticket and as a step.
- A deposit's expiry is between the block it is mined in and 4,320 blocks later.
  It can be swept up to and including that height and refunded after it.

### Two gaps in the transfer circuit

Both come from the same place: a transfer batch publishes its two roots and its
fee total, and nothing about who was paid.

1. Nothing ties the published data to the proof. L1 stores the data field of a
   batch without being able to check it. A sequencer can publish wrong data, or
   none, with a valid proof. Nobody else can then rebuild the tree, and without
   the tree nobody can prove an exit, before a freeze or after it.
2. A transfer can credit an account that was never opened. The leaf is then no
   longer empty, so no opening can use its index, and since indices are opened
   in order, no account can be opened again. Reproduced: a transfer of 1 satoshi
   to an unopened index passes `verify_batch`, and the opening of that index
   after it does not verify.

Section 33 closes both.

## 33. Three holes in the transfer circuit

The two above, and a worse pair found while closing them. In all cases the
whole forgery was built first and passed every constraint. `tests/forgeries.rs`
keeps them.

1. A sender could pay more than it had. Section 19 says the total a sender pays
   is bounded by what it had, and nothing enforced that. The low limb of its new
   balance was range-checked and the high limb was not, so an account with 1,000
   satoshis could pay 7 * 2^30: its own balance became a large field element, and
   the recipient held real, withdrawable money. The amount and the fee were left
   for L1 to bound, and L1 never saw them. A negative amount would have debited a
   recipient who signed nothing.
2. A transfer could name one account and debit another. The sender's path
   consumed thirty bits of the index and did not check that nothing was left,
   and in the field something always can be. The recipient's path was safe only
   because the row after it happens to hold a zero in that column. The exit
   circuit and the multi-slot update circuit both have the check.
3. Nothing about the transfers was published (section 32).

What changed:

- Both limbs of the sender's new balance, the amount and the fee are
  range-checked, 123 more bits in rows that were already there.
- Both paths check that their last bit is all that is left of the index.
- A last row, the 662nd, folds sender, recipient, amount and fee into a digest
  over the batch, which is a public value. A step of transfers now carries the
  list, 24 bytes an entry, and `verify_batch` computes the digest and the fee
  total from it. The nonce is not in it, because the sender's counter gives it.
- On L1 a transfer whose sender or recipient is not below the next unused index
  is refused, and the envelope's data field has to be empty. What a batch
  publishes is in its payload, where the proofs hold it. A test rebuilds the
  state from those records alone and reaches the same root after every step.

| | before | after |
|---|---:|---:|
| rows a transfer | 661 | 662 |
| main trace columns | 383 | 391 |
| proof, 1 transfer | 94,161 bytes | 100,026 bytes |
| proof, 24 transfers | 138,882 bytes | 136,394 bytes |
| proving, 24 transfers | 3.5 s | 3.4 s |

Proof sizes vary by a few thousand bytes from one witness to the next. The
largest batches lose a little: 98 transfers instead of 99 at 2^16 and 1,583
instead of 1,586 at 2^20. The eleven transfer keys in `keys.bin` are new and the
other 41 are unchanged.

## 34. The L1 patch, fifth piece

The mempool, the relay and the RPC, as 25.5 planned them, with these
differences.

- The proofs run outside the UTXO actor. 25.5 had the actor verify them, which
  would hold up the chain for as long as they take. `src/l2/pool.rs` asks the
  actor whether the transaction fits the chain, checks the fee, verifies the
  signatures and proofs on a blocking thread, two transactions at a time, and
  then asks the actor again.
- The parts have to say together what a block would say. The test chain now runs
  every transaction it mines or refuses through the mempool's checks too. That
  found a hole while it was being written: with the signatures checked apart, a
  valid signature by a key that does not own the input would have been let into
  the mempool. Blocks were never affected.
- A peer is penalised for a transaction that cannot be read or whose signature or
  proof is wrong, and for nothing else.
- Every new tip is followed by a reconciliation before the next template is
  built: a block from a peer or from the miner, an orphan cascade, a tie-break, a
  deep reorganisation and `/api/submit_block`. A transaction that was on its way
  in while the tip moved is checked once more after it is in the pool.
- Two transactions can exclude each other without sharing an input: two forced
  exits of one account, or two starts of the L2. The mempool keeps both and a
  template takes one.
- An ordinary transaction that creates or spends a custody output is refused by
  the mempool at every height, before the activation too, since the money would
  be lost.
- `sendrawtransaction` and `decoderawtransaction` read up to 4,434,464 bytes.
  Dust is allowed only where the rules dictate the amount.
- `signrawtransactionwithwallet` keeps the envelope, leaves custody inputs
  unsigned and signs a refund with the key its ticket names.
- `getl2info` returns the committed root, the batch number, the next unused
  index, the pool, open forced exits and recent roots. `getl2claimed` says which
  accounts were already paid after a freeze.

Not covered by a test: the calls in `main.rs`, which need several running nodes.
That is the sixth piece.

One limit to keep in mind for v1: the mempool has no replacement, so the first
valid batch a node sees holds the pool output until it is mined or dropped, even
if its fee is low.

## 35. The L1 patch, sixth piece

Three nodes on one machine, connected over the real network code, with the
release build. A driver files transactions at one node and mines at another, and
after every block compares all three with a state it keeps itself. For the test
only, the L2 starts at block 5, a forced exit has 12 blocks to be answered, and
blocks are easy to find. It ran through four times without a difference:

1. genesis, two deposits, and a batch that opens both accounts;
2. a forced exit filed twice, of which one is mined and the other dropped
   everywhere;
3. one batch with a deposit, a transfer and the forced exit's payout;
4. a stale forced exit, answered with evidence only;
5. a deposit that expires before it is mined, which leaves every mempool;
6. a node killed and restarted, and one started with `--rescan`;
7. two branches: one node mines a forced exit alone while the others mine two
   blocks without it. It moves to the longer branch, undoes the exit, returns it
   to its mempool and mines it later;
8. no answer within the window, the freeze, the last exit and both refunds, mined
   by the node's own miner;
9. `--rescan` over the whole chain, frozen state and claims included.

Times on two cores, from the RPC call to the answer: 1 ms for a deposit, 15 to
17 ms for one exit proof, 50 to 60 ms for a batch of 242 KB with four proofs. The
other nodes had the transaction after 0.15 to 0.4 s, or about 2.2 s when the
first request came too early and the relay's retry fetched it.

Two more runs on the same network:

- Large batches. 100 deposits reached every node in 2.6 s and went into one
  block. One batch opened 100 accounts and made 48 transfers: 13.6 s to prove,
  295 KB, 44 ms to accept. After a freeze all 100 accounts left in one exit:
  0.9 s to prove, 119 KB, 21 ms to accept.
- A hostile node that skips every proof check. It relayed a batch that gives the
  pool to a stranger, and both honest nodes refused it and banned the peer. It
  came back under a new identity and mined the batch into a block. The honest
  node that fetched the block refused it, the other never got it, and both stayed
  on their chain and went on.

The code is the `l2-testnet` branch of kaito-zero/quantum-btc: the L1 patch plus
the settings of the test network, which must not go to the main network. A fresh
clone of it builds with `--locked` and passes the run above.

What it does not cover: nodes that are far apart, a hostile majority of peers or
hash rate, batches at the largest heights (2^20 needs about 67 GB to prove), and
mixed versions, since the L2 rules are a hard fork.

## What is still missing

Recursion, which section 17 made the quantified case for.
