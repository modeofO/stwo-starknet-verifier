//! The ticket anonymity guard: before a send is proven, count who could
//! have paid for it, the way anyone watching the chain can.
//!
//! What the chain shows (red team 2026-10-08, "ticket counting names the
//! sender"):
//!
//!   * every ticket purchase, in order, and the account that made it;
//!   * every send, and in its calldata the `ticket_root` it was proven
//!     against — which pins how many tickets existed at its base block;
//!   * that each send burns exactly one ticket, and never which.
//!
//! So an observer assigns sends to tickets: send j used some ticket below
//! its snapshot size, no two sends the same one. A ticket is a POSSIBLE
//! payer of a send if some complete assignment gives it that send. When
//! every possible ticket of a send was bought by one account, that account
//! paid for it — and the buyer is, in practice, the sender.
//!
//! The guard runs that count for the send about to be made (`Ledger::
//! exposure`) and refuses it while fewer than `Policy::min_payers` distinct
//! accounts could have paid. It also refuses a ticket younger than
//! `Policy::min_age_blocks`: a purchase right before a send points at the
//! buyer whatever the count says.
//!
//! A ticket that is never spent stays a possible payer of every later send:
//! that is what a decoy's ticket is for (`decoy`).
//!
//! The reads are the same for every sender: all purchases, all sends, and
//! the transaction behind each of them. None is chosen by who is sending.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use starknet_types_core::felt::Felt;

use crate::chain::{Chain, felt_hex, felt_to_u64, snkeccak};
use crate::config::store_deploy_block;
use crate::tickets::TicketTree;

/// Distinct accounts that must be possible payers of a send.
pub const MIN_PAYERS: usize = 3;
/// How old (in blocks, at the proof's base block) a ticket must be before it
/// is spent: one epoch, ≈2.4 h.
pub const MIN_TICKET_AGE_BLOCKS: u64 = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub min_payers: usize,
    pub min_age_blocks: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self { min_payers: MIN_PAYERS, min_age_blocks: MIN_TICKET_AGE_BLOCKS }
    }
}

/// Why the guard refuses a send. Nothing was taken: no quota slot, no ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Too few accounts could have paid for this send.
    Traceable { payers: usize, need: usize, tickets: usize },
    /// Every usable ticket was bought too recently.
    TicketTooYoung { blocks_left: u64, need: u64 },
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Traceable { payers, need, tickets } => write!(
                f,
                "this send would be traceable to its ticket purchase: on the public record only \
                 {payers} account(s) could have paid for it ({tickets} possible ticket(s)); the \
                 guard needs {need}. It clears once other accounts hold unspent tickets \
                 (`zkmsg decoy new` adds one). `--allow-traceable` sends anyway."
            ),
            Refusal::TicketTooYoung { blocks_left, need } => write!(
                f,
                "your ticket was bought too recently: a ticket is spent only once it is {need} \
                 blocks old, {blocks_left} blocks from now (about {}). A purchase right before a \
                 send points at the buyer. `--allow-traceable` sends anyway.",
                crate::txpolicy::wait_label(*blocks_left)
            ),
        }
    }
}

impl std::error::Error for Refusal {}

/// Who could have paid for a send proven on this tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exposure {
    /// The tickets some complete assignment gives the send.
    pub tickets: Vec<u32>,
    /// The distinct accounts that bought them.
    pub payers: usize,
}

impl Exposure {
    pub fn check(&self, policy: &Policy) -> Result<(), Refusal> {
        if self.payers < policy.min_payers {
            return Err(Refusal::Traceable { payers: self.payers, need: policy.min_payers, tickets: self.tickets.len() });
        }
        Ok(())
    }

    /// One line for a status display.
    pub fn summary(&self, policy: &Policy) -> String {
        format!(
            "{} account(s) could have paid for a send now ({} possible ticket(s)); the guard needs {}",
            self.payers,
            self.tickets.len(),
            policy.min_payers
        )
    }
}

/// The public record a send is judged against: who bought each ticket of the
/// tree it is proven on, and how many tickets each earlier send could choose
/// from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    /// `buyers[i]`: the account whose transaction bought ticket i.
    pub buyers: Vec<Felt>,
    /// Per published send, its snapshot: the ticket-tree size its
    /// `ticket_root` commits to.
    pub sends: Vec<usize>,
}

impl Ledger {
    /// Reads the record for a send proven on `tree` (the ticket tree at the
    /// proof's base block, from `TicketTree::fetch`): the transaction behind
    /// every purchase in it, and every send the pool has published so far.
    pub fn fetch(chain: &Chain, store: &str, tree: &TicketTree) -> Result<Self> {
        let pool = Felt::from_hex(store).context("store address")?;
        // One read per purchase transaction, in ticket order.
        let mut by_tx: BTreeMap<String, Felt> = BTreeMap::new();
        let mut buyers = Vec::with_capacity(tree.len());
        for index in 0..tree.len() as u32 {
            let purchase = tree
                .purchase(index)
                .with_context(|| format!("ticket {index}: the purchase event names no transaction"))?;
            let buyer = match (purchase.buyer, by_tx.get(&purchase.tx_hash)) {
                // The pool's event names the buyer: nothing more to read.
                (Some(buyer), _) => buyer,
                (None, Some(buyer)) => *buyer,
                (None, None) => {
                    let (buyer, _) = chain
                        .transaction(&purchase.tx_hash)
                        .with_context(|| format!("reading ticket purchase {}", purchase.tx_hash))?;
                    by_tx.insert(purchase.tx_hash.clone(), buyer);
                    buyer
                }
            };
            buyers.push(buyer);
        }

        // Every send, to the head: all of them are public by the time this
        // one is. A pool whose purchase events name the buyer also publishes
        // a `TicketSpent` [ticket_root, tree_size] per send.
        if tree.len() > 0 && tree.purchase(0).is_some_and(|p| p.buyer.is_some()) {
            let key0 = felt_hex(&snkeccak("TicketSpent"));
            let events = chain
                .event_records(store, &key0, store_deploy_block(store), None)
                .context("reading the pool's spent tickets")?;
            let mut sends = Vec::with_capacity(events.len());
            for event in &events {
                ensure!(event.data.len() == 2, "TicketSpent has {} data felts, expected 2", event.data.len());
                let root = Felt::from_hex(&event.data[0]).context("ticket root")?;
                let size = felt_to_u64(&Felt::from_hex(&event.data[1]).context("tree size")?)? as usize;
                // A root newer than this tree: counted as this whole tree
                // (see below).
                sends.push(tree.size_at_root(&root).unwrap_or(size.min(tree.len())));
            }
            return Ok(Self { buyers, sends });
        }
        let key0 = felt_hex(&snkeccak("MessageSent"));
        let events = chain
            .event_records(store, &key0, store_deploy_block(store), None)
            .context("reading the pool's sends")?;
        let mut seen = BTreeSet::new();
        let mut sends = vec![];
        for event in &events {
            let tx_hash = event.tx_hash.as_deref().context("a MessageSent event names no transaction")?;
            if !seen.insert(tx_hash.to_string()) {
                continue;
            }
            let (sender, calldata) =
                chain.transaction(tx_hash).with_context(|| format!("reading send {tx_hash}"))?;
            ensure!(sender == pool, "send {tx_hash} was not published by the pool");
            let root = send_ticket_root(&pool, &calldata).with_context(|| format!("send {tx_hash}"))?;
            // A root newer than this tree (a send proven on a later base):
            // it could choose from at least every ticket here. Counting it as
            // exactly this tree only ever shrinks the set computed below.
            sends.push(tree.size_at_root(&root).unwrap_or(tree.len()));
        }
        Ok(Self { buyers, sends })
    }

    /// Who could have paid for one more send, proven on the whole tree.
    pub fn exposure(&self) -> Exposure {
        let tickets: Vec<u32> = feasible(&self.sends, self.buyers.len()).into_iter().map(|i| i as u32).collect();
        let payers: BTreeSet<[u8; 32]> = tickets.iter().map(|i| self.buyers[*i as usize].to_bytes_be()).collect();
        Exposure { payers: payers.len(), tickets }
    }
}

/// The `ticket_root` argument of a pool publish: `__execute__` calldata
/// `[1, pool, send_message, len, commitment, ephemeral, merkle_root,
/// nullifier, ticket_root, …]`.
pub fn send_ticket_root(pool: &Felt, calldata: &[Felt]) -> Result<Felt> {
    ensure!(calldata.len() > 8, "calldata has {} felts", calldata.len());
    ensure!(
        calldata[0] == Felt::ONE && calldata[1] == *pool && calldata[2] == snkeccak("send_message"),
        "not a single send_message call on the pool"
    );
    Ok(calldata[8])
}

/// The tickets a new send with snapshot `n` (tickets `0..n` exist) could have
/// spent, given the snapshots of the sends already published.
///
/// Ticket i is possible iff the other sends can still each take a distinct
/// ticket below their own snapshot once i is gone. Their choices are nested
/// prefixes `0..c`, so Hall's condition is: sorted ascending, the r-th
/// smallest remaining capacity is at least r.
pub fn feasible(others: &[usize], n: usize) -> Vec<usize> {
    let mut caps: Vec<usize> = others.to_vec();
    caps.sort_unstable();
    (0..n)
        .filter(|i| {
            // Removing ticket i costs one choice to every send that had it.
            // (Order is kept: c > i ≥ c' implies c − 1 ≥ c'.)
            caps.iter().enumerate().all(|(r, c)| c - usize::from(*c > *i) >= r + 1)
        })
        .collect()
}

/// Blocks until a ticket bought at `bought` is `min_age` old at `base`
/// (0: old enough).
pub fn blocks_until_aged(bought: u64, base: u64, min_age: u64) -> u64 {
    (bought + min_age).saturating_sub(base)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Brute force: every assignment of sends to distinct tickets.
    fn brute(others: &[usize], n: usize) -> Vec<usize> {
        fn assign(caps: &[usize], used: &mut Vec<bool>) -> bool {
            let Some((c, rest)) = caps.split_first() else { return true };
            for t in 0..*c.min(&used.len()) {
                if !used[t] {
                    used[t] = true;
                    let ok = assign(rest, used);
                    used[t] = false;
                    if ok {
                        return true;
                    }
                }
            }
            false
        }
        (0..n)
            .filter(|i| {
                let mut used = vec![false; n.max(others.iter().copied().max().unwrap_or(0))];
                used[*i] = true;
                assign(others, &mut used)
            })
            .collect()
    }

    /// A pool whose events name the buyer and each send's tree size: the
    /// ledger is two event queries, and no transaction is read.
    #[test]
    fn a_pool_that_publishes_buyers_and_sizes_needs_no_transaction_reads() {
        use serde_json::json;
        let leaves: Vec<Felt> = (1..=4u64).map(Felt::from).collect();
        // Tickets 0,1 bought by 0xa, 2 by 0xb, 3 by 0xc.
        let buyers = [0xau64, 0xa, 0xb, 0xc];
        let bought: Vec<_> = leaves
            .iter()
            .zip(buyers)
            .enumerate()
            .map(|(i, (leaf, buyer))| {
                json!({"keys": [felt_hex(&snkeccak("TicketBought"))],
                       "data": [felt_hex(leaf), format!("{i:#x}"), format!("{buyer:#x}")],
                       "transaction_hash": format!("0xb{i}"), "block_number": 10 + i})
            })
            .collect();
        let tree = {
            let records: Vec<crate::chain::EventRecord> = bought
                .iter()
                .map(|e| crate::chain::EventRecord {
                    keys: vec![e["keys"][0].as_str().unwrap().into()],
                    data: e["data"].as_array().unwrap().iter().map(|d| d.as_str().unwrap().into()).collect(),
                    tx_hash: e["transaction_hash"].as_str().map(String::from),
                    block: e["block_number"].as_u64(),
                })
                .collect();
            TicketTree::from_records(&records).unwrap()
        };
        // Two sends proven on the 2-ticket root: tickets 0 and 1 are used up.
        let root2 = {
            let two: Vec<_> = leaves[..2].iter().enumerate().map(|(i, l)| (vec![String::new()], vec![felt_hex(l), format!("{i:#x}")])).collect();
            TicketTree::from_events(&two).unwrap().root()
        };
        let spent = json!({"keys": [felt_hex(&snkeccak("TicketSpent"))], "data": [felt_hex(&root2), "0x2"],
                           "transaction_hash": "0x5e", "block_number": 20});
        let asked = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
        let log = asked.clone();
        let transport: crate::chain::Transport = std::sync::Arc::new(move |method, _| {
            log.lock().unwrap().push(method.to_string());
            Ok(json!({"events": [spent.clone(), spent.clone()]}))
        });
        let chain = Chain::with_transport("http://x", "a", transport);
        let ledger = Ledger::fetch(&chain, "0x5", &tree).unwrap();
        assert_eq!(ledger.sends, [2, 2]);
        let exposure = ledger.exposure();
        assert_eq!(exposure.tickets, [2, 3]);
        assert_eq!(exposure.payers, 2, "0xa's tickets are both spent: 0xb or 0xc paid for the next send");
        assert_eq!(*asked.lock().unwrap(), ["starknet_getEvents"]);
    }

    #[test]
    fn feasible_matches_brute_force() {
        let cases: &[(&[usize], usize)] = &[
            (&[], 0),
            (&[], 3),
            (&[1], 1),
            (&[1], 2),
            (&[3, 3, 3], 4),
            (&[3, 3, 3, 4], 5),
            (&[2, 4, 4], 5),
            (&[1, 2, 3], 6),
            (&[5, 5], 5),
            (&[3, 1, 6, 2], 6),
            (&[4, 4, 4, 4], 4),
        ];
        for (others, n) in cases {
            assert_eq!(feasible(others, *n), brute(others, *n), "others {others:?}, n {n}");
        }
    }

    /// The live pool as the red team found it (2026-10-08): buyers by ticket
    /// index, and each send's snapshot.
    #[test]
    fn reproduces_the_red_team_count() {
        let [carol, mode, mode2, mode3, mode4] = [1u64, 2, 3, 4, 5].map(Felt::from);
        let buyers = vec![carol, carol, mode, mode2, carol, mode3, mode4, mode4, mode4];
        // Live send #3: three earlier sends on a 3-ticket tree, itself on 4.
        let ledger = Ledger { buyers: buyers[..4].to_vec(), sends: vec![3, 3, 3] };
        assert_eq!(ledger.exposure(), Exposure { tickets: vec![3], payers: 1 }, "mode2's ticket, nobody else's");
        // Sends #0–#2 narrow to carol or mode.
        let ledger = Ledger { buyers: buyers[..3].to_vec(), sends: vec![3, 3] };
        assert_eq!(ledger.exposure().payers, 2);
        // After six sends: whoever sends next spent one of mode4's.
        let ledger = Ledger { buyers: buyers.clone(), sends: vec![3, 3, 3, 4, 5, 6] };
        assert_eq!(ledger.exposure(), Exposure { tickets: vec![6, 7, 8], payers: 1 });
        assert_eq!(
            ledger.exposure().check(&Policy::default()),
            Err(Refusal::Traceable { payers: 1, need: 3, tickets: 3 })
        );
    }

    /// A ticket nobody spends is a possible payer of every later send.
    #[test]
    fn decoy_tickets_keep_the_set_open() {
        let [me, decoy_a, decoy_b] = [1u64, 2, 3].map(Felt::from);
        let mut ledger = Ledger { buyers: vec![decoy_a, decoy_b, me], sends: vec![] };
        for round in 0..5 {
            let e = ledger.exposure();
            assert_eq!(e.payers, 3, "round {round}");
            e.check(&Policy::default()).unwrap();
            // I spend my ticket, then buy the next.
            ledger.sends.push(ledger.buyers.len());
            ledger.buyers.push(me);
        }
        // Without the decoys the same history is fully attributed.
        let ledger = Ledger { buyers: vec![me, me], sends: vec![1] };
        assert_eq!(ledger.exposure(), Exposure { tickets: vec![1], payers: 1 });
    }

    #[test]
    fn ticket_age() {
        assert_eq!(blocks_until_aged(100, 5_100, 5_000), 0);
        assert_eq!(blocks_until_aged(100, 5_099, 5_000), 1);
        assert_eq!(blocks_until_aged(100, 100, 5_000), 5_000);
        assert_eq!(blocks_until_aged(200, 100, 0), 100, "bought after the base");
    }

    #[test]
    fn send_calldata_is_parsed_strictly() {
        let pool = Felt::from(0x9001u64);
        let mut calldata = vec![Felt::ONE, pool, snkeccak("send_message"), Felt::from(9u64)];
        calldata.extend((10..20u64).map(Felt::from));
        assert_eq!(send_ticket_root(&pool, &calldata).unwrap(), Felt::from(14u64));
        assert!(send_ticket_root(&Felt::from(1u64), &calldata).is_err());
        calldata[2] = snkeccak("transfer");
        assert!(send_ticket_root(&pool, &calldata).is_err());
        assert!(send_ticket_root(&pool, &calldata[..8]).is_err());
    }
}
