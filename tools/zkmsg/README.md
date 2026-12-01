# zkmsg

A private dead drop on Starknet, with no server.

You leave an encrypted message on chain. Only the person it is for can tell
it is theirs, and nothing on chain says who left it. There is no operator,
relay or proving service: your machine does the cryptography and talks to
the chain directly.

This is the desktop client (macOS, Apple Silicon): a command-line tool and
a native GUI. It runs on Starknet Sepolia and has not been audited.

## How a send works

1. **You register once.** Your account publishes a handle and public keys.
2. **You buy tickets ahead of time.** One ticket pays for one send. Buying
   is public; which ticket a send later uses is not.
3. **You write a message.** The client encrypts it for the recipient and
   builds a zero-knowledge proof, on your machine, that you are a registered
   member holding an unspent ticket. The proof does not say which member or
   which ticket.
4. **A shared pool contract publishes it.** The transaction comes from the
   pool, not from your account, and the pool pays the fee out of the ticket.
5. **The recipient scans the chain.** Their client checks every message and
   decrypts the ones addressed to them.

A send takes two to three minutes. Most of that is a deliberate, randomised
delay so the time you pressed Send is not visible.

## Getting started

You need:

- Rust, to build the client.
- `sncast` (Starknet Foundry) with a funded Sepolia account. It pays for
  registration and tickets, never for a send.
- The prover binary, built once. See
  [`tools/snip36-phone-ffi/README.md`](../snip36-phone-ffi/README.md), "Desktop".

```sh
cd tools/zkmsg && cargo build --release
alias zkmsg=$PWD/target/release/zkmsg

zkmsg init --account <your-sncast-account>   # make your keys
zkmsg register <your-handle>                 # about 0.3 STRK
zkmsg buy-tickets 2                          # 12 STRK each
zkmsg send <their-handle> "hello"            # spends one ticket
zkmsg inbox                                  # read what is addressed to you
```

The first command asks you to choose an app PIN. `zkmsg status` and
`zkmsg tickets` show where you stand, and `zkmsg --help` lists everything.

For the GUI:

```sh
cargo run --release -p zkmsg-gui
```

## What the client does for you

- **Profiles.** Keep several identities side by side and switch between
  them. Create a new one, funded and registered, in one step.
- **A guard against being counted.** With few ticket buyers, an observer
  can sometimes work out which purchase paid for a send. The client checks
  this before every send and refuses unless at least 3 accounts could have
  paid and your ticket is a couple of hours old.
- **Decoys.** `zkmsg decoy new` creates an ordinary-looking member that
  buys a ticket and throws the secret away, which permanently widens the
  set of accounts that could have paid for anyone's send.
- **Tor.** `zkmsg tor on` routes all traffic through an embedded Tor
  client, with separate circuits for reading, buying and publishing.
- **Secrets at rest.** Keys and tickets are encrypted on disk under a key
  in the macOS Keychain, unlocked by your app PIN.
- **Delete and panic wipe.** Remove one identity, or everything at once.
  Ten wrong PINs in a row wipes the machine's zkmsg data.
- **Resumable sends.** If a send is interrupted after its proof is made,
  `zkmsg resume` finishes it without paying twice.

## What is private, and what is not

**Hidden:**

- The content, encrypted with both ML-KEM-768 (post-quantum) and
  elliptic-curve Diffie-Hellman. An attacker has to break both.
- The recipient. Messages carry no address.
- Which member sent a message, and which ticket paid for it.

**Public:**

- Who is registered: handles and public keys, each tied to an account.
- Which accounts bought tickets, how many and when.
- That some member sent a message, when, and roughly how long it is
  (messages are padded to one of three sizes).

**Limits you should know:**

- Your privacy is only as good as the crowd. On a pool with a handful of
  members, "one of them" is a short list. The guard and decoys help with
  the ticket side of this; they do nothing about timing.
- If your keys are stolen, past messages to you can be read. There is no
  forward secrecy yet.
- The proof is checked by Starknet's sequencer and validators, and is not
  re-checked when Starknet settles to Ethereum.
- Without Tor, your RPC provider sees your IP address alongside your
  requests.

## More detail

- [`docs/reference.md`](./docs/reference.md): how each part works, with
  measurements and history.
- [`../../docs/zkmsg-deployment.md`](../../docs/zkmsg-deployment.md):
  contract addresses and every live test.
- [`../../contracts/zkmsg_pool_v4`](../../contracts/zkmsg_pool_v4): the pool
  contract.
