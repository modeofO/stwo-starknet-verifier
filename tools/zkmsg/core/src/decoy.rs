//! Decoys: members that exist only to hold unspent tickets.
//!
//! The ticket guard (`guard`) refuses a send unless several accounts could
//! have paid for it. With few real members that never happens on its own. A
//! decoy is a complete, ordinary-looking member — its own account, a
//! registered handle with real keys, a ticket purchase under the shared
//! transaction policy — whose tickets are never spent. A ticket nobody
//! spends stays a possible payer of every later send, so each decoy adds one
//! account to every sender's set, for good.
//!
//! What makes a decoy worth anything:
//!
//!   * **Funding.** An observer who can tie the decoy's account to yours
//!     (you funded it) counts the two as one. So a decoy is funded from
//!     outside: by default this module only WAITS for a deposit to the new
//!     address (a faucet on Sepolia). `fund_from` transfers from one of your
//!     accounts instead and draws exactly that edge — for tests.
//!   * **Nothing left behind.** Once the purchase is in the ticket tree the
//!     decoy's profile is wiped (keys, ticket secrets, account key): a seized
//!     machine cannot tell which members were decoys, and the tickets can
//!     never be spent. Whatever STRK is left in the account is abandoned,
//!     as with any deleted profile. `keep` skips the wipe.
//!   * **An ordinary handle.** It is public forever, so it is drawn from
//!     common first names, never from a "decoy" pattern.
//!
//! A decoy costs its owner the account deploy, the registration and
//! `tickets` × the ticket price. The pool pays nothing.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::app;
use crate::chain::Chain;
use crate::config::{Home, SEPOLIA_POOL_V4, SEPOLIA_V4_TICKET_PRICE_FRI};
use crate::profiles::PROFILE_PREFIX;
use crate::registry::Registry;
use crate::setup::{self, FundMode, SetupEvent, SetupRunner, SetupState};
use crate::wipe::{self, WipeOptions};

const PLAN_FILE: &str = "decoy.json";
const FRI_PER_STRK: u128 = 1_000_000_000_000_000_000;

#[derive(Debug, Clone)]
pub struct DecoyOptions {
    /// Tickets the decoy buys (1..=`txpolicy::MAX_TICKETS_PER_PURCHASE`).
    pub tickets: usize,
    /// Fund by a transfer from this sncast account instead of waiting for
    /// an outside deposit. Links the decoy to that account on chain.
    pub fund_from: Option<String>,
    /// The handle to register; `None` draws an unused first name.
    pub handle: Option<String>,
    /// Keep the profile (and its ticket secrets) instead of wiping it.
    pub keep: bool,
}

/// `decoy.json` in the decoy's profile directory, until it is wiped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyPlan {
    pub tickets: usize,
    pub keep: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecoyOutcome {
    /// Parked: the new address does not hold the target yet. Deposit, then
    /// `resume`.
    AwaitingDeposit { name: String, address: String, target_strk: u64, balance_fri: u128 },
    Done(DecoyReport),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoyReport {
    pub name: String,
    pub handle: String,
    pub address: Option<String>,
    pub tickets: usize,
    /// The profile directory is gone.
    pub wiped: bool,
    /// The account key left sncast's accounts file.
    pub account_key_removed: bool,
}

/// `decoy-<6 hex>`: the local profile name. Never on chain.
fn decoy_name() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 3];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("decoy-{}", hex::encode(bytes))
}

fn profile_dir(root: &Path, name: &str) -> PathBuf {
    root.join(format!("{PROFILE_PREFIX}{name}"))
}

/// Common first names: what a person registers.
const NAMES: [&str; 64] = [
    "adam", "alex", "amy", "andre", "anna", "ben", "beth", "carl", "chris", "clara", "dan", "dana",
    "dave", "diego", "ed", "elena", "emma", "eric", "eva", "finn", "frank", "gabe", "gina", "greg",
    "hana", "ivan", "jack", "jade", "jane", "jay", "jess", "joel", "jon", "juan", "kai", "kate",
    "ken", "kim", "lars", "lea", "leo", "lily", "liz", "luca", "maria", "mark", "max", "mia",
    "nick", "nina", "noah", "olga", "omar", "paul", "rita", "rob", "sam", "sara", "tara", "theo",
    "tom", "vera", "will", "zoe",
];

/// A first name, sometimes with a short number, that `taken` does not hold.
pub fn random_handle(taken: &dyn Fn(&str) -> bool) -> Result<String> {
    use rand::Rng;
    let mut rng = rand::rngs::OsRng;
    for _ in 0..200 {
        let name = NAMES[rng.gen_range(0..NAMES.len())];
        let handle = match rng.gen_range(0..5) {
            0 => format!("{name}{}", rng.gen_range(1..10)),
            1 => format!("{name}{}", rng.gen_range(10..100)),
            _ => name.to_string(),
        };
        if !taken(&handle) {
            return Ok(handle);
        }
    }
    // Unlucky draws (or a crowded store): the first free one, in order.
    let numbered = (1..100).flat_map(|n| NAMES.iter().map(move |name| format!("{name}{n}")));
    NAMES
        .iter()
        .map(|name| name.to_string())
        .chain(numbered)
        .find(|handle| !taken(handle))
        .context("no free handle found — pass one with --handle")
}

/// What the new account needs: the setup transactions and `tickets` tickets.
pub fn funding_strk(prices: Option<(u128, u128, u128)>, tickets: usize) -> u64 {
    let one = prices.map(setup::recommended_funding_strk).unwrap_or(setup::FALLBACK_FUNDING_STRK);
    one + (tickets.saturating_sub(1) as u128 * SEPOLIA_V4_TICKET_PRICE_FRI).div_ceil(FRI_PER_STRK) as u64
}

/// Starts a decoy: a fresh account, parked until it is funded (or funded by
/// `fund_from`), then deployed, registered, made to buy its tickets, and
/// wiped. Returns where it stopped.
pub fn create(
    root: &Path,
    rpc_url: &str,
    repo_root: &Path,
    opts: &DecoyOptions,
    sink: &mut dyn FnMut(String),
) -> Result<DecoyOutcome> {
    let max = crate::txpolicy::MAX_TICKETS_PER_PURCHASE;
    ensure!((1..=max).contains(&opts.tickets), "a decoy buys 1..={max} tickets");
    let chain = Chain::new(rpc_url, "");
    let handle = match &opts.handle {
        Some(handle) => {
            app::short_string_felt(handle)?;
            handle.clone()
        }
        None => {
            // All registrations, matched locally: no request names the handle.
            let registry = Registry::fetch(&chain, SEPOLIA_POOL_V4, None)?;
            random_handle(&|h| registry.get(h).is_ok())?
        }
    };
    let name = decoy_name();
    let dir = profile_dir(root, &name);
    ensure!(!dir.exists(), "{} already exists", dir.display());
    let fund_strk = funding_strk(chain.gas_prices().ok(), opts.tickets);
    let account = format!("zkmsg-{name}");
    let mut state = SetupState::new_plan(
        name.clone(),
        handle,
        account,
        fund_strk,
        opts.fund_from.clone().unwrap_or_default(),
    );
    if opts.fund_from.is_none() {
        state.fund_mode = FundMode::External;
    }
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    fs::write(dir.join(PLAN_FILE), serde_json::to_string_pretty(&DecoyPlan { tickets: opts.tickets, keep: opts.keep })?)?;
    state.save(&dir)?;
    run(root, &name, rpc_url, repo_root, sink)
}

/// Continues a decoy from its first unfinished step.
pub fn resume(
    root: &Path,
    name: &str,
    rpc_url: &str,
    repo_root: &Path,
    sink: &mut dyn FnMut(String),
) -> Result<DecoyOutcome> {
    run(root, name, rpc_url, repo_root, sink)
}

/// Decoys still on this machine (parked, unfinished or kept).
pub fn list(root: &Path) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().join(PLAN_FILE).exists())
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.strip_prefix(PROFILE_PREFIX)).map(String::from))
        .collect();
    out.sort();
    out
}

fn run(
    root: &Path,
    name: &str,
    rpc_url: &str,
    repo_root: &Path,
    sink: &mut dyn FnMut(String),
) -> Result<DecoyOutcome> {
    let dir = profile_dir(root, name);
    let plan: DecoyPlan = serde_json::from_str(
        &fs::read_to_string(dir.join(PLAN_FILE)).with_context(|| format!("'{name}' is not a decoy on this machine"))?,
    )?;
    let mut state = SetupState::load(&dir)?;

    let mut parked = None;
    SetupRunner { rpc_url, profile_dir: &dir, repo_root }.run(&mut state, &mut |event| match event {
        SetupEvent::StepStarted { index, total, kind } => sink(format!("step {}/{total}: {kind:?}", index + 1)),
        SetupEvent::TxSubmitted { kind, tx_hash } => sink(format!("{kind:?} tx {tx_hash}")),
        SetupEvent::StepCompleted { kind, note, .. } => {
            sink(format!("{kind:?} done{}", note.map(|n| format!(" ({n})")).unwrap_or_default()))
        }
        SetupEvent::AwaitingDeposit { address, target_strk, balance_fri } => {
            parked = Some((address, target_strk, balance_fri))
        }
        SetupEvent::Completed => {}
    })?;
    if let Some((address, target_strk, balance_fri)) = parked {
        return Ok(DecoyOutcome::AwaitingDeposit { name: name.to_string(), address, target_strk, balance_fri });
    }
    ensure!(state.next_pending().is_none(), "setup stopped before it finished");

    let home = Home::new(dir.clone());
    let mut config = home.load_config()?;
    if !config.decoy {
        config.decoy = true;
        home.save_config(&config)?;
    }

    // The purchase, once: a wallet that already holds tickets (a resumed
    // run) is only settled against the chain.
    let wallet = crate::tickets::Wallet::load(&home, &config.store)?;
    let counts = if wallet.tickets.is_empty() {
        sink(format!("buying {} ticket(s)", plan.tickets));
        let purchase = app::buy_tickets(&home, plan.tickets)?;
        sink(format!("approve + buy tx {}", purchase.buy_tx));
        purchase.counts
    } else if let Some(purchase) = app::rebuy_unsubmitted(&home)? {
        // An earlier run minted the tickets but no node took its purchase.
        sink(format!("approve + buy tx {} (retried)", purchase.buy_tx));
        purchase.counts
    } else {
        app::sync_tickets(&home)?
    };
    ensure!(
        counts.unspent == plan.tickets,
        "the purchase is not in the ticket tree yet ({} of {} ticket(s) seen) — \
         `zkmsg decoy resume {name}` re-checks; nothing was wiped",
        counts.unspent,
        plan.tickets
    );

    let mut report = DecoyReport {
        name: name.to_string(),
        handle: state.handle.clone(),
        address: state.address.clone(),
        tickets: plan.tickets,
        wiped: false,
        account_key_removed: false,
    };
    if !plan.keep {
        // The tickets are in the tree; from here the decoy is only its
        // on-chain record. Its secrets go, so the tickets stay unspent.
        let wiped = wipe::wipe_profile(root, &dir, WipeOptions { delete_account_key: true })?;
        report.wiped = true;
        report.account_key_removed = wiped.account_key_removed.is_some();
    }
    Ok(DecoyOutcome::Done(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_look_like_names_and_avoid_taken_ones() {
        for _ in 0..200 {
            let h = random_handle(&|_| false).unwrap();
            assert!(!h.contains("decoy") && !h.contains('-'), "{h}");
            assert!(h.is_ascii() && h.len() <= 31 && h.chars().next().unwrap().is_ascii_lowercase(), "{h}");
            let name: String = h.chars().take_while(|c| c.is_ascii_lowercase()).collect();
            assert!(NAMES.contains(&name.as_str()), "{h}");
            assert!(h[name.len()..].chars().all(|c| c.is_ascii_digit()) && h.len() - name.len() <= 2, "{h}");
        }
        // Everything but one handle is taken: that one is found.
        assert_eq!(random_handle(&|h| h != "zoe").unwrap(), "zoe");
        assert!(random_handle(&|_| true).is_err());
    }

    #[test]
    fn local_names_are_random_and_never_the_handle() {
        let (a, b) = (decoy_name(), decoy_name());
        assert!(a.starts_with("decoy-") && a.len() == 12);
        assert_ne!(a, b);
    }

    #[test]
    fn funding_covers_every_ticket() {
        // 20 Gfri: 16 STRK for one ticket (`setup::recommended_funding_strk`).
        let prices = Some((0, 20_000_000_000, 0));
        assert_eq!(funding_strk(prices, 1), 16);
        assert_eq!(funding_strk(prices, 3), 40);
        assert_eq!(funding_strk(None, 2), setup::FALLBACK_FUNDING_STRK + 12);
    }

    #[test]
    fn list_finds_only_decoy_profiles() {
        let root = std::env::temp_dir().join(format!("zkmsg-decoy-list-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for (name, decoy) in [("carol", false), ("decoy-aa11bb", true)] {
            let dir = profile_dir(&root, name);
            fs::create_dir_all(&dir).unwrap();
            if decoy {
                fs::write(dir.join(PLAN_FILE), "{}").unwrap();
            }
        }
        assert_eq!(list(&root), vec!["decoy-aa11bb".to_string()]);
        assert!(resume(&root, "carol", "fake://", Path::new("/r"), &mut |_| {}).is_err());
        fs::remove_dir_all(&root).unwrap();
    }
}
