# starknet-l1-probe

Can a Cairo verifier check a Starknet L1 authorization proof? Yes, with three small changes
to StarkWare's own Cairo circuit verifier. This directory holds the changes, the scripts that
apply them, and the proof the result was measured on.

Starknet L1 is StarkWare's post-quantum proof-of-work base layer for STRK
([starkware-libs/starknet-l1](https://github.com/starkware-libs/starknet-l1), public since
2026-12-08, unaudited, devnet only). Its nodes fold the signatures of whole ranges of blocks
into one recursive Stwo proof, the "authorization proof". Everything here is pinned to
starknet-l1 commit `3de81e7` and to the revision of
[starkware-libs/proving](https://github.com/starkware-libs/proving) it pins, `3a396f5`. Both
will change.

## Result (2026-12-11)

The proof is `insecure_test_two_signatures.proof`, the vector Starknet L1 commits for its own
verifier tests: a fold proof over two SLH-BLAKE2s-128s signatures, in the insecure test format
(4 FRI queries, 10 bits of grinding, a 2^19-row trace).

| Run | Outcome |
|---|---|
| Patched verifier, with the QM31 opcode | accepts; 495,605 steps |
| Patched verifier, without the QM31 opcode | accepts; 1,013,187 steps |
| Upstream channel, Starknet L1 constants | rejects: "Interaction Proof Of Work verification failed" |
| One felt of the proof changed | rejects: "Merkle Verification Error: Root Mismatch" |
| Verifier built for the standard format, test proof | rejects: "unexpected proof fri config" |

The verifier's output is `blake2s(circuit_hash || output)`. For this proof it is
`0c4d3c2b…93f2fe28`, which equals `blake2s(fold_circuit_hash || list_output)` computed from the
fold circuit hash Starknet L1 pins for the format (`cc9ea676…34f6c288`) and the output its own
verifier derives for the two entries (`dedc4592…5e634a3a`). So a consumer that knows the
format's circuit hash and the entries it expects can check that one hash and nothing else.

The first row uses Scarb's `proving` profile; the second uses the default profile.

## The three changes

1. **The channel** (`m31-channel.patch`). Starknet L1 proves with stwo's `Blake2sM31Channel`,
   which reduces every word of every channel hash output modulo the M31 prime. The Cairo
   verifier speaks the plain channel. The patch adds the reduction in three places: after
   every mix, on every draw, and in both hashes of the proof-of-work check. Merkle hashing is
   the same in both and is not touched.
2. **The constants** (`gen_consts.py`). The Cairo verifier hardcodes one circuit layout: the
   FRI config, each component's size, and the order of the 45 preprocessed columns, which is
   sorted by size. The script renders those sections for a Starknet L1 format. It reproduces
   upstream's own production layout when given upstream's sizes.
3. **The floors, for the test format only.** Upstream refuses less than 96 bits of FRI
   security and less than 20 bits of grinding. The insecure test format has 14 and 10, so
   `setup.sh` lowers both. The standard format (153 queries, 27 bits) clears both floors and
   needs neither change.

## The proof's layout

A proof travels between Starknet L1 nodes in the layout its in-circuit verifier reads: one
full Merkle path per query. The Cairo verifier reads stwo's own layout, with the paths of all
queries merged. The fixture here was written by the prover itself:
`starknet-l1-dump-cairo-proof.patch` makes Starknet L1's prover also write each proof in the
Cairo layout. Its wire bytes are identical to the committed vector (compared byte for byte).

**Not built:** converting a proof taken from the network into the Cairo layout without the
prover. The wire layout holds everything the Cairo layout needs, so it is a mechanical
conversion, but nothing here does it.

## What it would take on chain

Not measured: the standard format. Proving one needs about 29 GB of memory by Starknet L1's
own figures, and no standard-format proof is published.

Estimates, from this repo's lane-1 registry (70 queries on a 2^23-row trace, about 3.8M
steps without the QM31 opcode, verified on Sepolia in two phases):

- **Compute.** The standard format has 153 queries on the same trace size, so roughly twice
  lane 1: 7M to 8M steps without the QM31 opcode. That is about four phases with the
  resumable verifier in `contracts/stwo_verifier_phases`, against lane 1's two.
- **Data.** A standard proof is 1,185,676 bytes on the wire. Packed seven 32-bit words to a
  felt that is at most 42,000 felts, about nine transactions of calldata. The Cairo layout is
  smaller, by how much is not measured.

The QM31 opcode halves the compute (first two rows above) but is not available to declared
contracts on Sepolia; see `tools/qm31-gate-probe`.

A contract would also have to pin the format's fold circuit hash and learn the expected output
from somewhere it trusts, since the output only says which list of (transaction, key hash)
entries was signed. It is not a proof of execution or of state, and Starknet L1 has no state
root yet.

## Reproduce

Needs Scarb (2.18.0 is upstream's pin; 2.22.0 also works) and Python 3.

```bash
tools/starknet-l1-probe/setup.sh insecure-test
tools/starknet-l1-probe/run.sh insecure-test
```

To regenerate the fixture: clone starknet-l1 at `3de81e7`, apply
`starknet-l1-dump-cairo-proof.patch`, and in `prover/` run

```bash
mkdir /tmp/dump
SPQ_DUMP_CAIRO_DIR=/tmp/dump cargo test -p circuit_proofs --test authorization_proof \
  test_the_committed_proof_vector_is_the_proof_of_its_signatures -- --ignored
```

It writes three proofs (two leaves, then the fold). The fold is the one whose `.wire` file
equals `crates/starknet-pq-proof-verifier/tests/vectors/insecure_test_two_signatures.proof`;
its `.felts.json` is the fixture. About 90 seconds on a 14-core laptop, most of it the build.

`setup.sh standard` builds the verifier for the standard format. It compiles and rejects the
test proof; it has not been run on a standard proof.
