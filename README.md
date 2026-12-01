# stwo-starknet-verifier

Two things live here:

1. **Research into verifying Stwo proofs on Starknet.** Stwo is StarkWare's
   Circle-STARK prover. This repo works out what it takes to check its proofs
   inside a Starknet contract, and ships a working registry that does it.
2. **zkmsg**, an application built on that work: a private dead drop on
   Starknet with no server. You leave an encrypted message on chain; only the
   recipient can find and read it, and nothing on chain says who left it.

Everything here runs on Starknet Sepolia. It is research-grade software and
has not been audited.

## zkmsg in one minute

- **No server, no operator.** The contract has no owner. Messages are
  events on chain; clients read them directly.
- **The sender is hidden.** A send is published by a shared pool contract,
  not by your account. A zero-knowledge proof, made on your own machine,
  shows that you are a registered member without saying which one.
- **The recipient is hidden.** Messages carry no address. Each recipient
  scans the log and recognises their own (stealth-address style).
- **Fees don't give you away.** You buy single-use tickets ahead of time;
  the pool pays for the send out of a ticket, and the proof shows the ticket
  is valid without saying which one. The desktop client refuses to send
  when too few accounts could have paid for it.
- **Post-quantum encryption.** Content is sealed with a hybrid of ML-KEM-768
  and elliptic-curve Diffie-Hellman, padded to fixed sizes.
- **Optional Tor.** The desktop client can route everything through an
  embedded Tor client.

There is a desktop client (CLI and GUI, in Rust) in [`tools/zkmsg`](./tools/zkmsg)
and an iOS app in a separate repository. A send takes two to three minutes,
most of it a deliberate delay so sends are harder to time.

Start with [`tools/zkmsg/README.md`](./tools/zkmsg/README.md).

## The verifier research

The question was whether a Starknet contract can verify a Stwo proof of an
arbitrary Cairo program. Short answers:

- **Yes, through recursion.** A small "circuit" verifier fits in one
  transaction (about 38% of the per-transaction limit). A registry built on
  it has been live on Sepolia since July 2026 and verified the first Stwo
  fact on chain. Other contracts ask it `is_valid(fact)`.
- **The full verifier is too big for one transaction**, in both code size
  and compute. Most of the work in this repo went into splitting it across
  many transactions and measuring each piece. That route works on a local
  devnet and is waiting on a Starknet feature before it can go live.
- **zkmsg does not use either route today.** It uses SNIP-36, Starknet's
  built-in support for client-side proofs, which is cheaper and takes one
  transaction. The registry routes remain the way to verify arbitrary Cairo
  programs.

The measurements and the reasoning are in [`docs/`](./docs):
[how it works](./docs/how-it-works.md),
[architecture](./docs/architecture.md), and the full dated
[status log](./docs/status-log.md).

## What to know before relying on it

- Nothing here is audited, and it runs on a testnet.
- A SNIP-36 proof is checked by Starknet's sequencer and validators. It is
  not re-checked when Starknet settles to Ethereum.
- The registry routes publish the whole proof on chain and add no
  zero-knowledge blinding, so they must not be given long-lived secrets.
  The SNIP-36 route does blind its proof, but that blinding is heuristic,
  not proven.
- Privacy depends on how many other people use the pool. With a handful of
  members, an observer's guess is a short list.

## Layout

| Path | What it is |
|---|---|
| `tools/zkmsg/` | The zkmsg desktop client: core library, CLI, GUI, Tor |
| `contracts/zkmsg_pool_v4/` | The zkmsg pool contract (current) |
| `contracts/stwo_*` | Verifier and registry contracts from the research |
| `contracts/messagezk_store*` | Earlier zkmsg contracts, kept for the record |
| `vendor/stwo_cairo_verifier/` | StarkWare's verifier, vendored unmodified |
| `docs/` | Results, designs and the deployment record |

Contracts build with [Scarb](https://docs.swmansion.com/scarb/); the pool
needs 2.22. The client builds with Cargo from `tools/zkmsg`.

## License

**Apache-2.0** (see [LICENSE](./LICENSE)) for all original code in this
repository — Copyright (C) 2026 modus (see [NOTICE](./NOTICE)).
Redistribution must retain the copyright notices, license, and NOTICE
file (Apache-2.0 §4) — build on this freely, but don't republish it as
your own.

**Exception — `vendor/stwo_cairo_verifier/`:** vendored from
[starkware-libs/stwo-cairo](https://github.com/starkware-libs/stwo-cairo)
for build/measurement purposes. Upstream currently ships **no license
file** (its sibling `stwo` repo is Apache-2.0); all rights to that code
remain with StarkWare Industries Ltd., and this repository's license
does **not** apply to that directory. The `.prover/` proving stack is
not part of this repository (fetched by `scripts/setup-prover.sh`).
