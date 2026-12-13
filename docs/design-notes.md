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

Normally a larger Winternitz parameter is strictly good: w=16 gives a 2,144-byte
signature against 4,256 bytes at w=4. But the phase 0 numbers show it costs nearly
twice the proving time (1,222 against 682 Poseidon2 permutations), because the
chains get longer faster than the number of chains falls.

Under this DA design the L2 signature **never reaches L1** — only the proof and the
compressed state diffs do. So the usual reason to shrink the signature is much
weaker here, and the cheaper-to-prove parameter looks better. The remaining reason
to care about witness size is sequencer bandwidth and prover memory, which phase 2
will measure.

Tentative: start at w=4 and revisit after phase 2.

## 4. Reorg handling, to confirm

Agreed with Jack's design: each batch commits to a specific parent L1 block hash
and sequential L2 state root, so a 1-2 block L1 reorg invalidates orphaned
transitions automatically and they re-anchor on the canonical chain. The thing to
check against the node's code is the **exit timelock**: it has to exceed the
deepest plausible reorg by a comfortable margin, and QBTC's history includes
hard-coded checkpoints and a difficulty rescue at block 1938, which suggests the
reorg assumptions should be checked against what the chain has actually done
rather than against theory.
