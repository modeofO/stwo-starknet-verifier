//! Starknet driver: `sncast --json` subprocesses for account
//! transactions (the path with the proven Sepolia runbook behavior) and
//! raw JSON-RPC (ureq) for receipts, traces, calls-by-result and events.
//!
//! An invoke's return value is not exposed over RPC, and a read-only
//! starknet_call cannot stand in when state is caller-keyed — so, as in
//! scripts/devnet_drive.py, retdata comes from starknet_traceTransaction
//! (the inner call's `result` in the account's execute_invocation).

use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use starknet_types_core::felt::Felt;

/// Explicit resource bounds for an `sncast invoke`; all `None` lets sncast
/// estimate (what register and the wizard's transfers use).
#[derive(Debug, Clone, Default)]
pub struct GasBounds {
    pub l1_gas: Option<u64>,
    pub l1_gas_price: Option<u128>,
    pub l2_gas: Option<u64>,
    pub l2_gas_price: Option<u128>,
    pub l1_data_gas: Option<u64>,
    pub l1_data_gas_price: Option<u128>,
}

impl GasBounds {
    fn args(&self) -> Vec<String> {
        let mut out = vec![];
        let mut push = |flag: &str, v: Option<String>| {
            if let Some(v) = v {
                out.push(flag.to_string());
                out.push(v);
            }
        };
        push("--l1-gas", self.l1_gas.map(|v| v.to_string()));
        push("--l1-gas-price", self.l1_gas_price.map(|v| v.to_string()));
        push("--l2-gas", self.l2_gas.map(|v| v.to_string()));
        push("--l2-gas-price", self.l2_gas_price.map(|v| v.to_string()));
        push("--l1-data-gas", self.l1_data_gas.map(|v| v.to_string()));
        push("--l1-data-gas-price", self.l1_data_gas_price.map(|v| v.to_string()));
        out
    }
}

/// Stands in for the HTTP round trip of `Chain::rpc`: `(method, params) ->
/// result`. The seam tests use to serve and record every read request.
pub type Transport = std::sync::Arc<dyn Fn(&str, &Value) -> Result<Value> + Send + Sync>;

pub struct Chain {
    pub rpc_url: String,
    pub account: String,
    /// `None`: JSON-RPC over HTTP to `rpc_url`.
    transport: Option<Transport>,
    /// Which traffic this is (`net`): with Tor on, each role has its own
    /// circuits. Reads unless said otherwise.
    role: crate::net::Role,
    /// Transactions already read (`transaction`): they never change, and
    /// the ticket guard reads the same ones twice in a send.
    tx_cache: std::sync::Mutex<std::collections::HashMap<String, (Felt, Vec<Felt>)>>,
    /// `Some`: event queries are remembered (`with_event_cache`).
    event_cache: Option<std::sync::Mutex<std::collections::HashMap<(String, String, u64), EventCache>>>,
}

/// One event query's answer so far: every event from its `from_block`
/// through `covered`.
struct EventCache {
    records: Vec<EventRecord>,
    covered: u64,
}

impl Chain {
    pub fn new(rpc_url: &str, account: &str) -> Self {
        Self { rpc_url: rpc_url.into(), account: account.into(), transport: None, role: crate::net::Role::Read, tx_cache: Default::default(), event_cache: None }
    }

    /// The same chain, its traffic counted as `role` (`net`).
    pub fn with_role(mut self, role: crate::net::Role) -> Self {
        self.role = role;
        self
    }

    /// The same chain, remembering its event queries: events never change,
    /// so a query up to block n is asked once, and a later one (to a higher
    /// block, or to the latest) only asks for the blocks after it. A node
    /// that pages a long block range in dozens of requests (zan: ~32 for
    /// the pool's history) then answers a send's repeats in one.
    pub fn with_event_cache(mut self) -> Self {
        self.event_cache = Some(Default::default());
        self
    }

    pub fn caches_events(&self) -> bool {
        self.event_cache.is_some()
    }

    /// A chain whose raw RPC goes to `transport` instead of the network.
    pub fn with_transport(rpc_url: &str, account: &str, transport: Transport) -> Self {
        Self { transport: Some(transport), ..Self::new(rpc_url, account) }
    }

    // --- sncast ------------------------------------------------------------

    fn sncast(&self, args: &[String]) -> Result<Value> {
        let mut cmd = Command::new("sncast");
        cmd.arg("--json").arg("--account").arg(&self.account);
        accounts_file_args(&mut cmd);
        cmd.args(args);
        cmd.arg("--url").arg(&self.rpc_url);
        crate::net::proxy_command(&mut cmd, self.role);
        let out = cmd.output().context("running sncast")?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() {
            bail!(
                "sncast {} failed:\n{}\n{}",
                args.first().map(String::as_str).unwrap_or(""),
                stdout,
                String::from_utf8_lossy(&out.stderr),
            );
        }
        parse_sncast_json(&stdout)
    }

    // --- sncast account subcommands ---------------------------------------
    //
    // These take `--name` (not `--account`), so they build their own
    // Command rather than reusing `sncast()`.

    /// `sncast account create` — generates a keypair straight into the OZ
    /// accounts file (no manual key handling) and returns the precomputed
    /// address. Deployment happens separately, after funding.
    pub fn account_create(&self, name: &str) -> Result<String> {
        let v = Self::sncast_account(&["create", "--name", name], &self.rpc_url)?;
        Ok(v["address"].as_str().with_context(|| format!("no address in: {v}"))?.to_string())
    }

    /// `sncast account deploy` — the DEPLOY_ACCOUNT tx, fees paid by the
    /// (pre-funded) new account itself.
    pub fn account_deploy(&self, name: &str) -> Result<String> {
        let v = Self::sncast_account(&["deploy", "--name", name], &self.rpc_url)?;
        Ok(v["transaction_hash"].as_str().with_context(|| format!("no tx in: {v}"))?.to_string())
    }

    fn sncast_account(args: &[&str], url: &str) -> Result<Value> {
        let mut cmd = Command::new("sncast");
        cmd.arg("--json");
        accounts_file_args(&mut cmd);
        cmd.arg("account").args(args).arg("--url").arg(url);
        // Account create and deploy: the new account's own traffic.
        crate::net::proxy_command(&mut cmd, crate::net::Role::Account);
        let out = cmd.output().context("running sncast account")?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() {
            bail!(
                "sncast account {} failed:\n{}\n{}",
                args.first().unwrap_or(&""),
                stdout,
                String::from_utf8_lossy(&out.stderr),
            );
        }
        parse_sncast_json(&stdout)
    }

    pub fn invoke(
        &self,
        contract: &str,
        function: &str,
        calldata: &[String],
        bounds: &GasBounds,
    ) -> Result<String> {
        let mut args: Vec<String> = vec![
            "invoke".into(),
            "--contract-address".into(),
            contract.into(),
            "--function".into(),
            function.into(),
        ];
        if !calldata.is_empty() {
            args.push("--calldata".into());
            args.extend_from_slice(calldata);
        }
        args.extend(bounds.args());
        let v = self.sncast(&args)?;
        let tx = v["transaction_hash"]
            .as_str()
            .with_context(|| format!("no transaction_hash in sncast output: {v}"))?;
        Ok(tx.to_string())
    }

    pub fn call(&self, contract: &str, function: &str, calldata: &[String]) -> Result<Vec<String>> {
        let mut args: Vec<String> = vec![
            "call".into(),
            "--contract-address".into(),
            contract.into(),
            "--function".into(),
            function.into(),
        ];
        if !calldata.is_empty() {
            args.push("--calldata".into());
            args.extend_from_slice(calldata);
        }
        let v = self.sncast(&args)?;
        // sncast 0.61: `response` is a pretty-printed string; the felts
        // live in `response_raw`.
        let response = v["response_raw"]
            .as_array()
            .or_else(|| v["response"].as_array())
            .with_context(|| format!("no response felts in sncast call output: {v}"))?;
        Ok(response.iter().filter_map(|x| x.as_str().map(String::from)).collect())
    }

    // --- raw RPC -----------------------------------------------------------

    pub fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        if let Some(transport) = &self.transport {
            return transport(method, &params);
        }
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        // A read that fails in transit (a dropped stream, a timeout, an exit
        // the server refuses) is asked again, through Tor on a fresh circuit.
        // A submission never is: its caller decides what a lost answer means.
        let attempts = if is_submission(method) { 1 } else { READ_ATTEMPTS };
        let mut attempt = 1;
        // `ZKMSG_TRACE_RPC=1`: one stderr line per request — method, role,
        // seconds — and never its parameters.
        let trace = std::env::var_os("ZKMSG_TRACE_RPC").is_some();
        let reply: Value = loop {
            let started = Instant::now();
            let sent = crate::net::agent(self.role)
                .post(&self.rpc_url)
                .set("Content-Type", "application/json")
                .send_json(body.clone());
            let failure = match sent {
                Ok(response) => match response.into_json() {
                    Ok(reply) => {
                        if trace {
                            eprintln!("[rpc] {method} {:?} {:.1}s", self.role, started.elapsed().as_secs_f64());
                        }
                        break reply;
                    }
                    Err(e) => anyhow::Error::from(e),
                },
                Err(e @ ureq::Error::Transport(_)) => anyhow::Error::from(e),
                Err(e) => return Err(e).with_context(|| format!("rpc {method}")),
            };
            if trace {
                eprintln!("[rpc] {method} {:?} FAILED after {:.1}s: {failure:#}", self.role, started.elapsed().as_secs_f64());
            }
            if attempt >= attempts {
                return Err(failure).with_context(|| format!("rpc {method} ({attempt} attempt(s))"));
            }
            attempt += 1;
            crate::net::new_circuit(self.role);
        };
        if let Some(err) = reply.get("error") {
            bail!("{method}: {err}");
        }
        Ok(reply["result"].clone())
    }

    /// Polls until SUCCEEDED; errors on REVERTED with the reason (fees are
    /// burned on revert — the caller's state file has already recorded the
    /// tx hash by then).
    pub fn wait_receipt(&self, tx_hash: &str, timeout: Duration) -> Result<Value> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.rpc("starknet_getTransactionReceipt", json!([tx_hash])) {
                Ok(receipt) => match receipt["execution_status"].as_str() {
                    Some("SUCCEEDED") => return Ok(receipt),
                    Some("REVERTED") => bail!(
                        "tx {tx_hash} REVERTED: {}",
                        receipt["revert_reason"].as_str().unwrap_or("?"),
                    ),
                    _ => {}
                },
                Err(_) => {} // not yet indexed
            }
            if Instant::now() > deadline {
                bail!("tx {tx_hash}: no receipt after {timeout:?}");
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }

    /// The entrypoint's retdata: the first inner call of the account's
    /// execute_invocation trace.
    pub fn trace_retdata(&self, tx_hash: &str) -> Result<Vec<String>> {
        let trace = self.rpc("starknet_traceTransaction", json!([tx_hash]))?;
        let result = &trace["execute_invocation"]["calls"][0]["result"];
        let arr = result
            .as_array()
            .with_context(|| format!("no inner-call result in trace of {tx_hash}"))?;
        Ok(arr.iter().filter_map(|x| x.as_str().map(String::from)).collect())
    }

    /// Current gas prices in fri from the latest block header:
    /// (l1_gas_price, l2_gas_price, l1_data_gas_price).
    pub fn gas_prices(&self) -> Result<(u128, u128, u128)> {
        let block = self.rpc("starknet_getBlockWithTxHashes", json!(["latest"]))?;
        let price = |key: &str| -> Result<u128> {
            let hex = block[key]["price_in_fri"]
                .as_str()
                .with_context(|| format!("no {key} in block header"))?;
            Ok(u128::from_str_radix(hex.trim_start_matches("0x"), 16)?)
        };
        Ok((price("l1_gas_price")?, price("l2_gas_price")?, price("l1_data_gas_price")?))
    }

    /// All events for `address` filtered by `key0`, walking continuation
    /// tokens. Returns (keys, data) pairs.
    pub fn events(
        &self,
        address: &str,
        key0: &str,
        from_block: u64,
    ) -> Result<Vec<(Vec<String>, Vec<String>)>> {
        self.events_through(address, key0, from_block, None)
    }

    /// `events`, up to and including `to_block` (`None`: latest).
    pub fn events_through(
        &self,
        address: &str,
        key0: &str,
        from_block: u64,
        to_block: Option<u64>,
    ) -> Result<Vec<(Vec<String>, Vec<String>)>> {
        Ok(self
            .event_records(address, key0, from_block, to_block)?
            .into_iter()
            .map(|e| (e.keys, e.data))
            .collect())
    }

    /// `events_through`, with each event's transaction and block.
    pub fn event_records(
        &self,
        address: &str,
        key0: &str,
        from_block: u64,
        to_block: Option<u64>,
    ) -> Result<Vec<EventRecord>> {
        let Some(cache) = &self.event_cache else {
            return self.fetch_events(address, key0, from_block, to_block);
        };
        let key = (address.to_string(), key0.to_string(), from_block);
        let (mut known, covered) = match cache.lock().expect("event cache").get(&key) {
            Some(entry) => (entry.records.clone(), Some(entry.covered)),
            None => (vec![], None),
        };
        match (to_block, covered) {
            (Some(to), Some(covered)) if to <= covered => {
                known.retain(|e| e.block.is_none_or(|b| b <= to));
                Ok(known)
            }
            (to, covered) => {
                let from = covered.map_or(from_block, |c| c + 1);
                known.extend(self.fetch_events(address, key0, from, to)?);
                // "Latest" names no block to remember the answer up to.
                if let Some(to) = to {
                    cache
                        .lock()
                        .expect("event cache")
                        .insert(key, EventCache { records: known.clone(), covered: to });
                }
                Ok(known)
            }
        }
    }

    fn fetch_events(
        &self,
        address: &str,
        key0: &str,
        from_block: u64,
        to_block: Option<u64>,
    ) -> Result<Vec<EventRecord>> {
        let to_block = match to_block {
            Some(n) => json!({"block_number": n}),
            None => json!("latest"),
        };
        let mut out = vec![];
        let mut token: Option<String> = None;
        loop {
            let mut filter = json!({
                "from_block": {"block_number": from_block},
                "to_block": to_block,
                "address": address,
                "keys": [[key0]],
                "chunk_size": 100,
            });
            if let Some(t) = &token {
                filter["continuation_token"] = json!(t);
            }
            let page = self.rpc("starknet_getEvents", json!([filter]))?;
            for ev in page["events"].as_array().unwrap_or(&vec![]) {
                out.push(EventRecord {
                    keys: str_vec(&ev["keys"]),
                    data: str_vec(&ev["data"]),
                    tx_hash: ev["transaction_hash"].as_str().map(String::from),
                    block: ev["block_number"].as_u64(),
                });
            }
            match page["continuation_token"].as_str() {
                Some(t) => token = Some(t.to_string()),
                None => return Ok(out),
            }
        }
    }

    /// A transaction's sender and calldata (`starknet_getTransactionByHash`).
    pub fn transaction(&self, tx_hash: &str) -> Result<(Felt, Vec<Felt>)> {
        if let Some(hit) = self.tx_cache.lock().ok().and_then(|c| c.get(tx_hash).cloned()) {
            return Ok(hit);
        }
        let tx = self.rpc("starknet_getTransactionByHash", json!([tx_hash]))?;
        let sender = tx["sender_address"].as_str().with_context(|| format!("tx {tx_hash} has no sender"))?;
        let calldata = str_vec(&tx["calldata"])
            .iter()
            .map(|f| Felt::from_hex(f).context("calldata felt"))
            .collect::<Result<_>>()?;
        let read = (Felt::from_hex(sender).context("sender address")?, calldata);
        if let Ok(mut cache) = self.tx_cache.lock() {
            cache.insert(tx_hash.to_string(), read.clone());
        }
        Ok(read)
    }
}

/// One event as `starknet_getEvents` returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRecord {
    pub keys: Vec<String>,
    pub data: Vec<String>,
    /// The transaction that emitted it.
    pub tx_hash: Option<String>,
    pub block: Option<u64>,
}

/// How many times a read is asked before its transport failure is reported.
const READ_ATTEMPTS: usize = 3;

/// Methods that change state: never repeated blindly.
fn is_submission(method: &str) -> bool {
    method.starts_with("starknet_add")
}

/// `ZKMSG_SNCAST_ACCOUNTS_FILE`: an accounts file of zkmsg's own instead of
/// sncast's default. Accounts are then created in it, read from it, and
/// removed from it — a live test never touches the user's real accounts.
pub const ACCOUNTS_FILE_ENV: &str = "ZKMSG_SNCAST_ACCOUNTS_FILE";

fn accounts_file_override() -> Option<std::path::PathBuf> {
    std::env::var(ACCOUNTS_FILE_ENV).ok().filter(|p| !p.is_empty()).map(std::path::PathBuf::from)
}

/// The accounts file every account is created in, read from and signed
/// from: `ZKMSG_SNCAST_ACCOUNTS_FILE`, else sncast's default.
pub fn accounts_file() -> Result<std::path::PathBuf> {
    if let Some(path) = accounts_file_override() {
        return Ok(path);
    }
    Ok(std::path::Path::new(&std::env::var("HOME")?).join(".starknet_accounts/starknet_open_zeppelin_accounts.json"))
}

/// `--accounts-file <path>` for an sncast subprocess, when overridden.
fn accounts_file_args(cmd: &mut Command) {
    if let Some(path) = accounts_file_override() {
        cmd.arg("--accounts-file").arg(path);
    }
}

/// An account's address from sncast's OZ accounts file (Sepolia).
pub fn account_address(account: &str) -> Result<String> {
    let path = accounts_file()?;
    let raw: Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
    let address = raw["alpha-sepolia"][account]["address"]
        .as_str()
        .with_context(|| format!("account '{account}' not in {}", path.display()))?;
    Ok(address.to_string())
}

fn str_vec(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

/// sncast --json emits one JSON object per line; the RESULT is the object
/// with type == "response" (a "links" notification can follow it).
pub fn parse_sncast_json(stdout: &str) -> Result<Value> {
    let objects: Vec<Value> = stdout
        .lines()
        .filter(|l| l.trim_start().starts_with('{'))
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    if let Some(err) = objects.iter().find(|v| v["type"] == "error") {
        bail!("sncast error: {}", err["error"]);
    }
    objects
        .iter()
        .find(|v| v["type"] == "response")
        .or_else(|| objects.last())
        .cloned()
        .context("no JSON object in sncast output")
}

/// sn_keccak of an ASCII name (event key / entrypoint selector): keccak256
/// masked to 250 bits.
pub fn snkeccak(name: &str) -> Felt {
    use sha3::{Digest, Keccak256};
    let hash = Keccak256::digest(name.as_bytes());
    let mut bytes: [u8; 32] = hash.into();
    bytes[0] &= 0x03; // mask to 250 bits
    Felt::from_bytes_be(&bytes)
}

// --- calldata serde helpers -------------------------------------------------

/// Fixed-width read-aloud form of a felt: 64 hex digits, grouped in fours.
/// Matches the iOS client's `HexDisplay` exactly — both clients must render a
/// scan key identically or the read-aloud peer-verification flow stumbles on
/// the first group (trimmed hex slides every group when leading zeros differ).
pub fn felt_hex_grouped(hex_or_felt: &str) -> String {
    let digits = hex_or_felt.trim_start_matches("0x");
    let padded = format!("{digits:0>64}");
    padded
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).expect("hex is ascii"))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn felt_hex(f: &Felt) -> String {
    format!("{f:#x}")
}

/// Span<felt252> serde: length prefix + elements.
pub fn span_calldata(items: &[Felt]) -> Vec<String> {
    let mut out = vec![format!("{:#x}", Felt::from(items.len() as u64))];
    out.extend(items.iter().map(felt_hex));
    out
}

/// ByteArray serde: [n_full_words, full 31-byte words…, pending_word,
/// pending_word_len].
pub fn bytearray_calldata(bytes: &[u8]) -> Vec<String> {
    let full_words = bytes.len() / 31;
    let mut out = vec![format!("{:#x}", full_words)];
    for chunk in bytes[..full_words * 31].chunks(31) {
        out.push(felt_hex(&felt_from_be_bytes(chunk)));
    }
    let pending = &bytes[full_words * 31..];
    out.push(felt_hex(&felt_from_be_bytes(pending)));
    out.push(format!("{:#x}", pending.len()));
    out
}

/// Decodes the ByteArray serde layout back to bytes (event data side).
pub fn bytearray_decode(data: &[Felt]) -> Result<(Vec<u8>, usize)> {
    let n_words = felt_to_u64(data.first().context("empty bytearray data")?)? as usize;
    if data.len() < n_words + 3 {
        bail!("bytearray data too short: {} felts for {} words", data.len(), n_words);
    }
    let mut bytes = vec![];
    for word in &data[1..1 + n_words] {
        bytes.extend_from_slice(&word.to_bytes_be()[1..]); // low 31 bytes
    }
    let pending_len = felt_to_u64(&data[1 + n_words + 1])?;
    let pending = data[1 + n_words].to_bytes_be();
    bytes.extend_from_slice(&pending[32 - pending_len as usize..]);
    // consumed felts: 1 + n_words + 2
    Ok((bytes, 1 + n_words + 2))
}

/// Small-felt to u64 (errors if it doesn't fit).
pub fn felt_to_u64(f: &Felt) -> Result<u64> {
    let bytes = f.to_bytes_be();
    if bytes[..24].iter().any(|b| *b != 0) {
        bail!("felt {f:#x} does not fit in u64");
    }
    Ok(u64::from_be_bytes(bytes[24..].try_into().unwrap()))
}

fn felt_from_be_bytes(bytes: &[u8]) -> Felt {
    let mut buf = [0u8; 32];
    buf[32 - bytes.len()..].copy_from_slice(bytes);
    Felt::from_bytes_be(&buf)
}

#[cfg(test)]
mod tests {

    /// With the event cache, a query is asked once; a later one to a higher
    /// block (or the latest) asks only for the blocks after it.
    #[test]
    fn the_event_cache_asks_only_for_new_blocks() {
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(u64, Value)>::new()));
        let log = asked.clone();
        // Events at blocks 10, 20, 30, 40; the head is 40.
        let transport: Transport = std::sync::Arc::new(move |method, params| {
            assert_eq!(method, "starknet_getEvents");
            let from = params[0]["from_block"]["block_number"].as_u64().unwrap();
            let to = params[0]["to_block"]["block_number"].as_u64().unwrap_or(40);
            log.lock().unwrap().push((from, params[0]["to_block"].clone()));
            let events: Vec<Value> = [10u64, 20, 30, 40]
                .iter()
                .filter(|b| (from..=to).contains(b))
                .map(|b| json!({"keys": ["0x1"], "data": [format!("{b:#x}")], "transaction_hash": "0xaa", "block_number": b}))
                .collect();
            Ok(json!({"events": events}))
        });
        let chain = Chain::with_transport("http://x", "a", transport).with_event_cache();
        let blocks = |to| -> Vec<u64> {
            chain.event_records("0x5", "0x1", 5, to).unwrap().iter().map(|e| e.block.unwrap()).collect()
        };
        assert_eq!(blocks(Some(25)), [10, 20]);
        assert_eq!(blocks(Some(15)), [10], "from the cache, cut at the block asked");
        assert_eq!(blocks(Some(30)), [10, 20, 30]);
        assert_eq!(blocks(None), [10, 20, 30, 40]);
        assert_eq!(blocks(None), [10, 20, 30, 40], "the latest is asked every time");
        let asked = asked.lock().unwrap();
        let froms: Vec<u64> = asked.iter().map(|(f, _)| *f).collect();
        assert_eq!(froms, [5, 26, 31, 31]);
        assert_eq!(asked[3].1, json!("latest"));
    }

    use super::*;


    #[test]
    fn grouped_hex_matches_ios_fixed_width() {
        // Same rendering rule as the iOS client's HexDisplay: 64 digits, so a
        // felt shows at least one leading zero and every group stays aligned.
        let g = felt_hex_grouped("0x361c1db");
        assert_eq!(g.len(), 64 + 15); // 16 groups, 15 separators
        assert!(g.starts_with("0000 0000"));
        assert!(g.ends_with("0361 c1db"));
        assert_eq!(felt_hex_grouped("361c1db"), felt_hex_grouped("0x361c1db"));
    }

    #[test]
    fn only_reads_are_retried() {
        assert!(is_submission("starknet_addInvokeTransaction"));
        assert!(is_submission("starknet_addDeployAccountTransaction"));
        for read in ["starknet_call", "starknet_getEvents", "starknet_getTransactionByHash", "starknet_getNonce"] {
            assert!(!is_submission(read), "{read}");
        }
    }

    #[test]
    fn parses_last_json_line() {
        let stdout = "some banner\n{\"phase\":\"estimating\"}\n{\"transaction_hash\":\"0xabc\"}\n";
        let v = parse_sncast_json(stdout).unwrap();
        assert_eq!(v["transaction_hash"].as_str(), Some("0xabc"));
    }

    #[test]
    fn snkeccak_known_selector() {
        // sn_keccak("transfer") — the canonical cross-implementation vector.
        assert_eq!(
            snkeccak("transfer"),
            Felt::from_hex("0x83afd3f4caedc6eebf44246fe54e38c95e3179a5ec9ea81740eca5b482d12e")
                .unwrap(),
        );
    }

    #[test]
    fn bytearray_round_trip() {
        for msg in [
            b"hello".to_vec(),
            b"exactly-thirty-one-bytes-word!!".to_vec(), // 31 bytes
            vec![7u8; 100],
            vec![],
        ] {
            let calldata = bytearray_calldata(&msg);
            let felts: Vec<Felt> =
                calldata.iter().map(|s| Felt::from_hex(s).unwrap()).collect();
            let (decoded, consumed) = bytearray_decode(&felts).unwrap();
            assert_eq!(decoded, msg);
            assert_eq!(consumed, felts.len());
        }
    }

    #[test]
    fn bytearray_short_string_shape() {
        // "hello" -> [0, 0x68656c6c6f, 5]
        let calldata = bytearray_calldata(b"hello");
        assert_eq!(calldata, vec!["0x0", "0x68656c6c6f", "0x5"]);
    }

    #[test]
    fn span_prefixes_length() {
        let out = span_calldata(&[Felt::ONE, Felt::TWO]);
        assert_eq!(out, vec!["0x2", "0x1", "0x2"]);
    }
}
