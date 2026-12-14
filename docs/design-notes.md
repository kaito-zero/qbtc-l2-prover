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

## 10. Exit proof size, measured on the real circuit

Section 9 put proof size on the critical path for forced exits. The first pass
measured it on the Keccak AIR, which is about 2,600 columns wide, and warned
that a narrow exit circuit would be much smaller. It is: **135 KB rather than
1.18 MB** at the same FRI parameters.

An exit proves a Merkle path, which is one Poseidon2 permutation per level, so
depth 32 is a 32-row trace of the Poseidon2 AIR over Mersenne31, 300 columns
wide, committed with BLAKE3. Sweeping the FRI blowup against the query count at
roughly constant soundness (`results/exit-proof-size.tsv`):

| log blowup | queries | prove | proof |
|---|---|---|---|
| 1 | 100 | 9 ms | 135 KB |
| 2 | 50 | 15 ms | 74 KB |
| 3 | 34 | 18 ms | 58 KB |
| 4 | 25 | 26 ms | 48 KB |
| 5 | 20 | 21 ms | 44 KB |
| 8 | 13 | 53 ms | 41 KB |

Blowup 5 is the operating point: **44 KB in 21 milliseconds**. The curve is flat
past that, so there is nothing to gain by grinding harder.

### Batching exits is worth 354x, not the 2x one might guess

The argument in the previous revision was that one proof per exit does not scale
and the circuit should take many exits at once. That was right, and the size of
the effect is larger than it looked. Proving N exits in one trace
(`results/exit-batching.tsv`, blowup 5, 20 queries):

| Exits | Rows | Prove | Proof | Per exit | Exits per 4.5 MB block |
|---|---|---|---|---|---|
| 1 | 32 | 0.02 s | 42.5 KB | 42.5 KB | 101 |
| 4 | 128 | 0.03 s | 53.6 KB | 13.4 KB | 322 |
| 32 | 1,024 | 0.19 s | 74.2 KB | 2.3 KB | 1,867 |
| 256 | 8,192 | 1.64 s | 101.3 KB | 0.40 KB | 10,949 |
| 1,024 | 32,768 | 8.20 s | 123.1 KB | 0.12 KB | 36,052 |

A thousand-fold more exits cost **2.9x the proof**, because a FRI proof grows
with the logarithm of the trace length while the per-query column openings do
not grow at all. Per exit that is 354 times cheaper.

What it means for the case the feature exists for. A hundred thousand accounts
leaving after a sequencer disappears:

- one proof per exit: 101 per block, 14,544 a day, **about seven days**
- batched a thousand at a time: 36,052 per block, **three blocks, half an hour**

Seven days of a chain doing nothing but exits, with an exit timelock that would
have to exceed it, against half an hour. And the proving cost is trivial either
way: eight seconds for a thousand exits, on two cores.

This is why the exit circuit has to accept a batch, and why it has to be
specified before the L1 verifier's interface is fixed in consensus. Anyone can
aggregate, since an exit proof asserts only that these accounts held these
balances under this state root; no trust and no coordination are needed, and
whoever wants out has every reason to batch themselves with the queue.

### What is still an underestimate

These are the Poseidon2 permutations alone. A real exit AIR adds columns for the
path index bits, the running digest, and the account fields being claimed, plus
the constraints tying them together. Against 300 columns of permutation that
plumbing is small, but it is not nothing, and the number will move when the AIR
exists. The ratios above will not: they come from how FRI scales, not from this
particular circuit.

