//! zkmsg — private messages on Starknet, proven on your own machine. A send
//! is one transaction: the zkmsg statement (sender membership in the
//! registered-user tree, a per-epoch quota nullifier, a spent fee ticket,
//! plus the hybrid ML-KEM + ECDH envelope) runs in StarkWare's virtual
//! Starknet OS here, and the S-two proof of that run rides in an invoke that
//! the v4 POOL publishes and pays for — never your own account (SNIP-36,
//! core/src/virtual_send.rs).
//!
//! Specs: docs/superpowers/specs/2026-10-07-zkmsg-v4-pool-tickets-design.md,
//! 2026-10-01-zkmsg-desktop-snip36-pq-design.md and
//! 2026-10-01-zkmsg-pq-hybrid-kem-design.md.

use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};

use zkmsg_core::app;
use zkmsg_core::chain::{Chain, felt_hex};
use zkmsg_core::config::{Home, is_current_store};
use zkmsg_core::inbox;
use zkmsg_core::state::SendState;

fn default_home() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_default();
    PathBuf::from(home).join(".zkmsg")
}

/// The repo this binary was built from — the default prover binary path.
fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().unwrap_or_else(|_| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
    })
}

#[derive(Parser)]
#[command(name = "zkmsg", about = "Private messages on Starknet, proven on your machine")]
struct Cli {
    /// zkmsg home directory (config, keys, send state).
    #[arg(long, global = true)]
    home: Option<PathBuf>,

    /// Route this run through Tor, whatever `zkmsg tor` says.
    #[arg(long, global = true, conflicts_with = "no_tor")]
    tor: bool,

    /// Connect directly for this run, whatever `zkmsg tor` says.
    #[arg(long, global = true)]
    no_tor: bool,

    #[command(subcommand)]
    command: Command,
}

impl Cli {
    fn home_dir(&self) -> PathBuf {
        self.home.clone().unwrap_or_else(default_home)
    }
}

#[derive(Subcommand)]
enum Command {
    /// Generate the scan keypair, the ML-KEM seed, the membership secret and
    /// a default config
    /// (refuses to overwrite).
    Init {
        /// sncast account name to send transactions from.
        #[arg(long, default_value = "funded-deployer")]
        account: String,
        /// Store address (defaults to the v4 pool).
        #[arg(long)]
        store: Option<String>,
    },
    /// Register a handle on-chain (one tx, from the profile's account).
    Register { handle: String },
    /// Prove + publish a private message: one transaction, published and
    /// paid by the pool, spending one of your tickets. Your account is not
    /// involved.
    ///
    /// Refused while it would be traceable to your ticket purchase: fewer
    /// than 3 accounts could have paid for it on the public record, or your
    /// ticket is under one epoch (5,000 blocks) old. `zkmsg tickets` shows
    /// where you stand.
    Send {
        handle: String,
        text: String,
        /// Send even when the ticket guard refuses. The purchase that paid
        /// for this send can then be told from the chain.
        #[arg(long)]
        allow_traceable: bool,
    },
    /// Buy single-send tickets (12 STRK each, at most 8 per purchase) from
    /// the profile's account, in one transaction.
    /// The secrets are saved to tickets.json (0600) before anything is sent.
    BuyTickets {
        #[arg(default_value_t = 1)]
        count: usize,
    },
    /// The ticket wallet (unspent / reserved / spent / pending) and what
    /// the ticket guard would say about a send made now.
    Tickets,
    /// Decoys: ordinary-looking members that buy tickets and never spend
    /// them, so more accounts could have paid for every real send.
    Decoy {
        #[command(subcommand)]
        action: DecoyCommand,
    },
    /// Resume an interrupted send (its proof is saved; Publish is retried).
    Resume { id: String },
    /// Scan MessageSent events and decrypt the ones addressed to you.
    Inbox,
    /// Config, balance, deployed addresses.
    Status,
    /// Point a profile at the v4 pool (accountless, ticket-paid sends).
    /// Registration is per store: the handle is cleared and you register
    /// again, with a FRESH scan key, ML-KEM seed and membership secret (the
    /// old keys are overwritten — back the profile up first).
    MigrateStore {
        /// Profile name under the profile root (default: the current one).
        profile: Option<String>,
        /// sncast account to register and buy tickets from (default: keep).
        #[arg(long)]
        account: Option<String>,
    },
    /// Delete a profile (live or archived) from this machine: shred its
    /// Keychain key, remove its account key from sncast's file and its
    /// directory. Nothing on chain changes; the account's balance is NOT
    /// moved (a sweep would link the accounts) and is lost with the key.
    /// Wipe EVERY identity on this machine at once, offline: all profile
    /// keys and the app lock in the Keychain, the profiles' account keys in
    /// sncast's accounts file, and zkmsg's files under the profile root.
    /// The app PIN is the confirmation (a wrong one counts as an attempt).
    PanicWipe,
    /// Change the app PIN (asks the current one first; that attempt counts).
    ChangePin,
    /// Route all traffic through Tor (embedded), or not: `on`, `off`, or
    /// `status`. Applies to every profile on this machine. `check` connects
    /// to Tor and times a request to each endpoint on each kind of circuit.
    Tor {
        #[arg(value_parser = ["on", "off", "status", "check"])]
        action: String,
    },
    DeleteProfile {
        /// Profile name under the profile root.
        name: String,
        /// The profile is an archived one (under `archive/`).
        #[arg(long)]
        archived: bool,
        /// Move unspent tickets to this profile first (same pool).
        #[arg(long)]
        move_tickets_to: Option<String>,
        /// Keep the account's entry in sncast's accounts file.
        #[arg(long)]
        keep_account_key: bool,
        /// The handle (or, without one, the profile name), instead of typing
        /// it at the prompt.
        #[arg(long)]
        confirm: Option<String>,
    },
}

#[derive(Subcommand)]
enum DecoyCommand {
    /// Create a decoy: a fresh account that waits for a deposit, then
    /// deploys, registers a first-name handle, buys its tickets and is wiped
    /// from this machine. You pay for all of it; the tickets are never spent.
    New {
        /// Tickets the decoy buys (12 STRK each, never spent).
        #[arg(long, default_value_t = 1)]
        tickets: usize,
        /// Fund it by a transfer from this sncast account instead of waiting
        /// for an outside deposit. This LINKS the decoy to that account on
        /// chain, which defeats it against anyone following the money.
        #[arg(long)]
        fund_from: Option<String>,
        /// Register this handle instead of a random first name.
        #[arg(long)]
        handle: Option<String>,
        /// Keep the decoy's profile on this machine instead of wiping it.
        #[arg(long)]
        keep: bool,
    },
    /// Continue a decoy that was waiting for its deposit (or was interrupted).
    Resume { name: String },
    /// Decoys still on this machine (waiting, interrupted or kept).
    List,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let root = zkmsg_core::profiles::profile_root(&cli.home_dir());
    if let Command::PanicWipe = &cli.command {
        return cmd_panic_wipe(&root);
    }
    if let Command::Tor { action } = &cli.command {
        if action == "check" {
            return cmd_tor_check(&root);
        }
        return cmd_tor(&root, action);
    }
    gate(&root)?;
    // Kept alive for the whole run: it carries every request.
    let _tor = start_network(&root, &cli)?;
    if let Command::ChangePin = &cli.command {
        return cmd_change_pin(&root);
    }
    if let Command::Decoy { action } = &cli.command {
        return cmd_decoy(&root, action);
    }
    if let Command::MigrateStore { profile: Some(name), account } = &cli.command {
        let dir = cli.home_dir().join(format!("{}{name}", zkmsg_core::profiles::PROFILE_PREFIX));
        ensure!(dir.join("config.json").exists(), "no profile '{name}' at {}", dir.display());
        return cmd_migrate_store(&Home::new(dir), account.as_deref());
    }
    if let Command::DeleteProfile { name, archived, move_tickets_to, keep_account_key, confirm } =
        &cli.command
    {
        return cmd_delete_profile(
            &cli.home_dir(),
            name,
            *archived,
            move_tickets_to.as_deref(),
            *keep_account_key,
            confirm.as_deref(),
        );
    }
    let dir = zkmsg_core::profiles::resolve_cli_home(&cli.home_dir())?;
    let home = Home::new(dir);
    // Profiles written before the vault: seal their secret files now.
    if home.config_path().exists() && zkmsg_core::vault::has_plaintext(&home)? {
        let n = zkmsg_core::vault::seal_profile(&home)?;
        eprintln!("sealed {n} file(s) of {} under its Keychain profile key", home.dir.display());
    }

    match cli.command {
        Command::Init { account, store } => cmd_init(&home, account, store),
        Command::Register { handle } => cmd_register(&home, &handle),
        Command::Send { handle, text, allow_traceable } => cmd_send(&home, &handle, &text, allow_traceable),
        Command::Resume { id } => cmd_resume(&home, &id),
        Command::BuyTickets { count } => cmd_buy_tickets(&home, count),
        Command::Tickets => cmd_tickets(&home),
        Command::Inbox => cmd_inbox(&home),
        Command::Status => cmd_status(&home),
        Command::MigrateStore { account, .. } => cmd_migrate_store(&home, account.as_deref()),
        Command::DeleteProfile { .. }
        | Command::PanicWipe
        | Command::ChangePin
        | Command::Tor { .. }
        | Command::Decoy { .. } => {
            unreachable!("handled before the home resolves")
        }
    }
}

fn cmd_delete_profile(
    root: &std::path::Path,
    name: &str,
    archived: bool,
    move_tickets_to: Option<&str>,
    keep_account_key: bool,
    confirm: Option<&str>,
) -> Result<()> {
    use zkmsg_core::wipe;
    let plan = wipe::plan_delete(root, name, archived)?;
    let opts = wipe::WipeOptions { delete_account_key: !keep_account_key };
    println!("delete profile '{name}'{}", if plan.archived { " (archived)" } else { "" });
    println!("  directory : {}", plan.dir.display());
    println!("  handle    : {}", plan.handle.as_deref().unwrap_or("(none)"));
    if let Some(account) = &plan.account {
        let address = plan.account_address.as_deref().unwrap_or("address unknown");
        println!("  account   : {account} ({address})");
        println!("  balance   : any STRK left is NOT moved (a sweep would link the accounts on chain); `zkmsg status` shows it");
        if plan.removes_account_key(&opts) {
            println!("  its private key is removed from sncast's accounts file: the balance is lost");
        } else if plan.account_address.is_none() {
            println!("  its key is not in sncast's accounts file");
        } else if !plan.account_shared_with.is_empty() {
            println!("  its key stays: also used by {}", plan.account_shared_with.join(", "));
        } else {
            println!("  its key stays in sncast's accounts file (--keep-account-key)");
        }
    }
    let tickets = plan.movable_tickets;
    match move_tickets_to {
        Some(target) => println!("  tickets   : {tickets} move to '{target}'"),
        None if tickets > 0 => println!(
            "  tickets   : {tickets} unspent ABANDONED (--move-tickets-to <profile> keeps them{})",
            if plan.ticket_targets.is_empty() {
                String::new()
            } else {
                format!("; candidates: {}", plan.ticket_targets.join(", "))
            }
        ),
        None => {}
    }
    if plan.tickets_in_flight > 0 {
        println!("  {} ticket(s) reserved by a submitted send are not moved", plan.tickets_in_flight);
    }
    if plan.incomplete_sends > 0 {
        println!("  {} incomplete send(s) are abandoned", plan.incomplete_sends);
    }
    if !plan.key_shared_with.is_empty() {
        println!(
            "  its Keychain key is NOT shredded: copies of this directory share it ({})",
            plan.key_shared_with.join(", ")
        );
    }
    println!("  on chain  : nothing changes; messages to this handle become unreadable to everyone");

    let typed = match confirm {
        Some(c) => c.to_string(),
        None => {
            print!("type '{}' to delete: ", plan.confirm_text());
            use std::io::Write;
            std::io::stdout().flush()?;
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            line.trim_end_matches(['\n', '\r']).to_string()
        }
    };
    let (moved, report) = wipe::delete_profile(root, &plan, &typed, move_tickets_to, opts)?;
    if let Some(m) = moved {
        println!(
            "moved {} ticket(s){}",
            m.moved,
            if m.already_there > 0 { format!(" ({} already there)", m.already_there) } else { String::new() }
        );
    }
    println!(
        "deleted '{name}': {}",
        if report.shredded { "profile key shredded, directory removed" } else { "directory removed (no key shredded)" }
    );
    if let Some(account) = report.account_key_removed {
        println!("removed account '{account}' from sncast's accounts file");
    }
    match report.new_current {
        Some(Some(next)) => println!("current profile is now '{next}'"),
        Some(None) => println!("no profiles left"),
        None => {}
    }
    Ok(())
}

/// The app PIN: `ZKMSG_PIN` if set (scripts), else asked without echo.
fn read_pin(prompt: &str) -> Result<String> {
    if let Ok(pin) = std::env::var("ZKMSG_PIN") {
        return Ok(pin);
    }
    rpassword::prompt_password(prompt)
        .context("no terminal to ask for the app PIN on (scripts can set ZKMSG_PIN)")
}

/// Every command but `panic-wipe` runs unlocked: on first use it sets the
/// app PIN, after that it asks for it.
fn gate(root: &std::path::Path) -> Result<()> {
    use zkmsg_core::applock::{self, LockState, MAX_ATTEMPTS, Unlock};
    match applock::state()? {
        LockState::Unlocked => Ok(()),
        LockState::NotSet => {
            eprintln!(
                "first use: set an app PIN (at least {} characters). It unlocks every profile on \
                 this machine; {MAX_ATTEMPTS} wrong entries in a row wipe them all.",
                applock::MIN_PIN_LEN
            );
            let pin = read_pin("new app PIN: ")?;
            applock::validate_pin(&pin)?;
            if std::env::var("ZKMSG_PIN").is_err() {
                ensure!(read_pin("again: ")? == pin, "the two entries differ — nothing was set");
            }
            let wrapped = applock::set_pin(&pin, root)?;
            eprintln!("app PIN set ({wrapped} profile key(s) now behind it)");
            Ok(())
        }
        LockState::Locked { wait_secs, .. } if wait_secs > 0 => {
            anyhow::bail!("too many wrong PINs: try again in {}", wait_label(wait_secs))
        }
        LockState::Locked { .. } => match applock::unlock(&read_pin("app PIN: ")?, root)? {
            Unlock::Unlocked => Ok(()),
            Unlock::Wait { secs } => anyhow::bail!("too many wrong PINs: try again in {}", wait_label(secs)),
            Unlock::Wrong { attempts_left, wait_secs } => anyhow::bail!(
                "wrong PIN — {attempts_left} attempt(s) left; the last one wipes every identity here{}",
                if wait_secs > 0 { format!(" (next try in {})", wait_label(wait_secs)) } else { String::new() }
            ),
            Unlock::Wiped { errors } if errors.is_empty() => {
                anyhow::bail!("{MAX_ATTEMPTS} wrong PINs in a row: every identity on this machine was wiped")
            }
            Unlock::Wiped { errors } => anyhow::bail!(
                "{MAX_ATTEMPTS} wrong PINs in a row: the wipe ran but is INCOMPLETE: {}",
                errors.join("; ")
            ),
        },
    }
}

fn wait_label(secs: u64) -> String {
    if secs >= 60 { format!("{} min", secs.div_ceil(60)) } else { format!("{secs} s") }
}

/// Starts Tor and routes every request through it, if this run uses Tor
/// (`--tor` / `--no-tor`, else `zkmsg tor`'s setting).
fn start_network(root: &std::path::Path, cli: &Cli) -> Result<Option<zkmsg_tor::Tor>> {
    use zkmsg_core::net::{self, NetSettings};
    let on = if cli.tor {
        true
    } else if cli.no_tor {
        false
    } else {
        NetSettings::load(root).tor
    };
    if !on {
        return Ok(None);
    }
    eprintln!("connecting to Tor…");
    let tor = zkmsg_tor::Tor::start(&root.join(net::TOR_DIR))?;
    tor.wait_ready(std::time::Duration::from_secs(120))?;
    {
        let rotate = tor.rotator();
        net::use_tor(|role| tor.proxy_url(role.name()), move |role| rotate(role.name()))?;
    }
    eprintln!("Tor ready");
    Ok(Some(tor))
}

/// Connects to Tor and asks each endpoint for the head block, three times
/// per role: shows whether an endpoint answers Tor exits at all, and how
/// slowly.
fn cmd_tor_check(root: &std::path::Path) -> Result<()> {
    use zkmsg_core::config::{SEPOLIA_PROVER_RPC, SEPOLIA_RPC_DEFAULT};
    use zkmsg_core::net::{self, Role};
    eprintln!("connecting to Tor…");
    let started = std::time::Instant::now();
    let tor = zkmsg_tor::Tor::start(&root.join(net::TOR_DIR))?;
    tor.wait_ready(std::time::Duration::from_secs(180))?;
    {
        let rotate = tor.rotator();
        net::use_tor(|role| tor.proxy_url(role.name()), move |role| rotate(role.name()))?;
    }
    println!("Tor ready in {:.1} s", started.elapsed().as_secs_f64());
    let mut failures = 0;
    for (role, url) in [
        (Role::Read, SEPOLIA_RPC_DEFAULT),
        (Role::Account, SEPOLIA_RPC_DEFAULT),
        (Role::Prove, SEPOLIA_PROVER_RPC),
        (Role::Publish, SEPOLIA_PROVER_RPC),
    ] {
        let chain = Chain::new(url, "").with_role(role);
        for attempt in 1..=3 {
            let t = std::time::Instant::now();
            match chain.rpc("starknet_blockNumber", serde_json::json!([])) {
                Ok(head) => println!("{:<8} {url}  #{attempt}: block {head} in {:.1} s", role.name(), t.elapsed().as_secs_f64()),
                Err(e) => {
                    failures += 1;
                    println!("{:<8} {url}  #{attempt}: FAILED after {:.1} s: {e:#}", role.name(), t.elapsed().as_secs_f64());
                }
            }
        }
    }
    ensure!(failures == 0, "{failures} request(s) failed through Tor");
    Ok(())
}

fn cmd_tor(root: &std::path::Path, action: &str) -> Result<()> {
    use zkmsg_core::net::NetSettings;
    let mut settings = NetSettings::load(root);
    match action {
        "on" | "off" => {
            settings.tor = action == "on";
            settings.save(root)?;
            println!("Tor {action} for every profile under {}", root.display());
        }
        _ => println!("Tor is {}", if settings.tor { "on" } else { "off" }),
    }
    if settings.tor {
        println!(
            "with Tor on, sends publish through JSON-RPC (StarkWare's gateway refuses Tor exits); \
             set \"publish_via_rpc\": false in a profile's config.json to override"
        );
    }
    Ok(())
}

fn cmd_change_pin(root: &std::path::Path) -> Result<()> {
    use zkmsg_core::applock::{self, Unlock};
    let old = read_pin("current app PIN: ")?;
    let new = rpassword::prompt_password("new app PIN: ")?;
    applock::validate_pin(&new)?;
    ensure!(rpassword::prompt_password("again: ")? == new, "the two entries differ — nothing changed");
    match applock::change_pin(&old, &new, root)? {
        Unlock::Unlocked => println!("app PIN changed"),
        other => anyhow::bail!("PIN not changed: {other:?}"),
    }
    Ok(())
}

fn cmd_panic_wipe(root: &std::path::Path) -> Result<()> {
    use zkmsg_core::applock::{self, LockState};
    use zkmsg_core::wipe::{self, PanicAttempt};
    let pin = if applock::state()? == LockState::NotSet {
        // No PIN was ever set: nothing is behind one; a plain confirmation.
        print!("wipe EVERY identity on this machine ({}), for good? type 'wipe': ", root.display());
        use std::io::Write;
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        ensure!(line.trim() == "wipe", "not confirmed — nothing was touched");
        String::new()
    } else {
        eprintln!("panic wipe: EVERY identity on this machine ({}), for good", root.display());
        read_pin("app PIN to confirm: ")?
    };
    let r = match wipe::panic_wipe_with_pin(root, &pin)? {
        PanicAttempt::Wiped(r) => r,
        PanicAttempt::Wrong { attempts_left, .. } => anyhow::bail!(
            "wrong PIN — nothing was wiped; {attempts_left} attempt(s) left (the last one wipes anyway)"
        ),
        PanicAttempt::Wait { secs } => anyhow::bail!("too many wrong PINs: try again in {}", wait_label(secs)),
    };
    println!(
        "wiped: {} profile(s), {} profile key(s) shredded, the app lock, {} account key(s){}",
        r.profiles,
        r.keys_shredded,
        r.account_keys_removed.len(),
        if r.account_keys_removed.is_empty() { String::new() } else { format!(" ({})", r.account_keys_removed.join(", ")) }
    );
    for e in &r.errors {
        eprintln!("NOT done: {e}");
    }
    ensure!(r.errors.is_empty(), "the panic wipe was incomplete (see above)");
    Ok(())
}

fn cmd_init(home: &Home, account: String, store: Option<String>) -> Result<()> {
    let scan_pub = app::init_identity(home, &account, store, &repo_root())?;
    let config = home.load_config()?;

    println!("zkmsg home: {}", home.dir.display());
    println!("scan pubkey: {}", zkmsg_core::chain::felt_hex_grouped(&felt_hex(&scan_pub)));
    println!("account: {}", config.account);
    if config.store.is_empty() {
        println!("NOTE: no MessageStore address configured yet (set it in config.json)");
    }
    Ok(())
}

fn cmd_register(home: &Home, handle: &str) -> Result<()> {
    let leaf_index = match app::register(home, handle)? {
        app::RegisterOutcome::Registered { tx_hash, leaf_index } => {
            println!("register tx {tx_hash}");
            leaf_index
        }
        app::RegisterOutcome::AlreadyRegistered { leaf_index } => {
            println!("handle already registered to this scan key — syncing local state");
            leaf_index
        }
    };
    println!("registered '{handle}' at leaf {leaf_index}");
    Ok(())
}

fn cmd_decoy(root: &std::path::Path, action: &DecoyCommand) -> Result<()> {
    use zkmsg_core::decoy::{self, DecoyOptions, DecoyOutcome};
    let rpc = zkmsg_core::config::SEPOLIA_RPC_DEFAULT;
    let mut sink = |line: String| println!("[decoy] {line}");
    let outcome = match action {
        DecoyCommand::List => {
            let names = decoy::list(root);
            if names.is_empty() {
                println!("no decoys on this machine (a finished decoy is wiped)");
            }
            for name in names {
                println!("{name}  (`zkmsg decoy resume {name}` continues it)");
            }
            return Ok(());
        }
        DecoyCommand::New { tickets, fund_from, handle, keep } => {
            if let Some(account) = fund_from {
                println!(
                    "NOTE: funding from '{account}' links the decoy to that account on chain — \
                     anyone following the transfer counts the two as one"
                );
            }
            let opts = DecoyOptions { tickets: *tickets, fund_from: fund_from.clone(), handle: handle.clone(), keep: *keep };
            decoy::create(root, rpc, &repo_root(), &opts, &mut sink)?
        }
        DecoyCommand::Resume { name } => decoy::resume(root, name, rpc, &repo_root(), &mut sink)?,
    };
    match outcome {
        DecoyOutcome::AwaitingDeposit { name, address, target_strk, balance_fri } => {
            println!("decoy '{name}' is waiting for its deposit");
            println!("  address : {address}");
            println!("  needs   : {target_strk} STRK (holds {:.2})", balance_fri as f64 / 1e18);
            println!("  fund it from OUTSIDE your own accounts (on Sepolia: the faucet), then");
            println!("  zkmsg decoy resume {name}");
        }
        DecoyOutcome::Done(r) => {
            println!(
                "decoy done: '{}' registered from {}, {} ticket(s) bought and never to be spent",
                r.handle,
                r.address.as_deref().unwrap_or("?"),
                r.tickets
            );
            if r.wiped {
                println!(
                    "its profile is wiped from this machine{}",
                    if r.account_key_removed { ", account key included" } else { " (its account key was not in sncast's accounts file)" }
                );
            } else {
                println!("its profile is kept as '{}' (--keep)", r.name);
            }
        }
    }
    Ok(())
}

fn cmd_send(home: &Home, handle: &str, text: &str, allow_traceable: bool) -> Result<()> {
    let config = home.load_config()?;
    let keys = home.load_keys()?;
    ensure!(!config.store.is_empty(), "no store address in config.json");
    ensure!(
        app::on_current_store(&config),
        "{} is not the v4 pool — `zkmsg migrate-store` moves the profile",
        config.store,
    );
    keys.leaf_index.context("not registered — run `zkmsg register`")?;
    // The ticket and the pool's fee policy are checked inside, before proving.
    let state = app::send_virtual(home, &config, &keys, handle, text, allow_traceable, &mut sink())?;
    println!("send '{}' -> {handle} published by the pool", state.id);
    Ok(())
}

fn cmd_buy_tickets(home: &Home, count: usize) -> Result<()> {
    println!("buying {count} ticket(s) — the secrets are saved before anything is sent");
    let p = app::buy_tickets(home, count)?;
    println!("approve + buy tx {}", p.buy_tx);
    println!(
        "bought {} x {} STRK; wallet: {}",
        p.bought,
        p.price_fri as f64 / 1e18,
        tickets_line(&p.counts)
    );
    Ok(())
}

fn cmd_tickets(home: &Home) -> Result<()> {
    println!("tickets  : {}", tickets_line(&app::sync_tickets(home)?));
    match app::ticket_outlook(home) {
        Ok(o) => {
            println!("guard    : {}", o.exposure.summary(&o.policy));
            match o.ticket_ready_in {
                Some(0) => println!("           your oldest ticket is old enough to spend"),
                Some(blocks) => println!(
                    "           your oldest ticket is old enough in {blocks} blocks (about {})",
                    zkmsg_core::txpolicy::wait_label(blocks)
                ),
                None => {}
            }
        }
        Err(e) => println!("guard    : not checked ({e:#})"),
    }
    Ok(())
}

fn tickets_line(c: &zkmsg_core::tickets::TicketCounts) -> String {
    let mut line = format!("{} unspent", c.unspent);
    for (n, what) in [(c.reserved, "reserved by a pending send"), (c.pending, "purchase pending"), (c.spent, "spent")] {
        if n > 0 {
            line.push_str(&format!(", {n} {what}"));
        }
    }
    line
}

fn cmd_resume(home: &Home, id: &str) -> Result<()> {
    let config = home.load_config()?;
    let mut send_state = SendState::load(home, id)?;
    app::resume_send(home, &config, &mut send_state, &mut sink())
}

/// Progress lines. The send id is only known once Prepare has built the
/// commitment, so lines are keyed by step, and the publish hash is printed
/// the moment the gateway takes it.
fn sink() -> impl FnMut(zkmsg_core::pipeline::PipelineEvent) {
    use zkmsg_core::pipeline::PipelineEvent as E;
    move |event| match event {
        E::StepStarted { index, total, kind } => println!("[send] step {}/{total}: {kind:?}", index + 1),
        E::StepCompleted { kind, note: Some(note), .. } => println!("[send] {kind:?} done — {note}"),
        E::StepCompleted { kind, .. } => println!("[send] {kind:?} done"),
        E::Checkpointed { id } => println!("[send] proof saved — resumable as `zkmsg resume {id}`"),
        E::TxSubmitted { tx_hash, .. } => println!("[send] submitted {tx_hash}"),
        E::Waiting { until_block, blocks_left } => println!(
            "[send] proof ready — publishing in {} (at block {until_block}, the shared schedule)",
            zkmsg_core::txpolicy::wait_label(blocks_left)
        ),
        E::Completed => {}
    }
}

fn cmd_inbox(home: &Home) -> Result<()> {
    let config = home.load_config()?;
    let keys = home.load_keys()?;
    ensure!(!config.store.is_empty(), "no store address in config.json");
    let chain = Chain::new(&config.rpc_url, &config.account);
    let messages = inbox::scan_with_keys(&chain, &config.store, &keys)?;
    if messages.is_empty() {
        println!("inbox empty (no envelopes match your scan key)");
        return Ok(());
    }
    for m in &messages {
        println!("#{:<4} {}  {}", m.nonce, &m.commitment[..18], m.text);
    }
    zkmsg_core::vault::write(home, &home.inbox_cache_path(), serde_json::to_string_pretty(&messages)?.as_bytes())?;
    Ok(())
}

fn cmd_migrate_store(home: &Home, account: Option<&str>) -> Result<()> {
    let m = app::migrate_store(home, account)?;
    println!(
        "{}: store {} -> {} (fresh scan key, ML-KEM seed and membership secret)",
        home.dir.display(),
        m.previous_store,
        zkmsg_core::config::SEPOLIA_POOL_V4
    );
    match m.previous_handle {
        Some(h) => println!("registration is per store — run `zkmsg register {h}` to register again"),
        None => println!("registration is per store — run `zkmsg register <handle>`"),
    }
    Ok(())
}

fn cmd_status(home: &Home) -> Result<()> {
    let report = app::status(home)?;

    println!("rpc      : {}", report.rpc);
    println!("account  : {}", report.account);
    println!(
        "address  : {}",
        report.account_address.as_deref().unwrap_or("(not in sncast accounts file)"),
    );
    let route = if report.store.is_empty() {
        ""
    } else if is_current_store(&report.store) {
        " (v4 pool: accountless ticket-paid sends, PQ membership, hybrid ML-KEM/ECDH)"
    } else {
        " (not read any more — `zkmsg migrate-store` moves to v4)"
    };
    println!(
        "store    : {}{route}",
        if report.store.is_empty() { "(not deployed)" } else { &report.store },
    );
    if let Some(scan_pub) = &report.scan_pub {
        println!("scan pub : {}", zkmsg_core::chain::felt_hex_grouped(scan_pub));
        match (&report.handle, report.leaf_index) {
            (Some(h), Some(i)) => println!("handle   : {h} (leaf {i})"),
            _ => println!("handle   : (not registered)"),
        }
    }
    if let Some(n) = &report.n_messages {
        println!("messages : {n}");
    }
    if let Some(c) = &report.tickets {
        println!("tickets  : {} (a send spends one)", tickets_line(c));
    }
    match report.balance_strk {
        Some(strk) => println!("balance  : ~{strk} STRK (pays registration and tickets, never a send)"),
        None => {
            let e = report.balance_error.as_deref().unwrap_or("?");
            println!("balance  : unavailable ({e})");
        }
    }
    Ok(())
}
