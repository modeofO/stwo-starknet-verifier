//! Where zkmsg's network traffic goes: straight out, or through Tor.
//!
//! The front end (CLI or GUI) starts Tor (`zkmsg-tor`) and hands this module
//! one proxy URL per role; from then on every HTTP request zkmsg makes
//! goes through the proxy of its role, and so do the subprocesses it starts
//! (the prover, sncast) through `HTTPS_PROXY`. Each role is its own Tor
//! circuit family, so no server or exit sees two roles share a path:
//!
//!   * `Read` — inbox scans, status, the registry and ticket logs;
//!   * `Account` — anything the member's own account signs (register, buy
//!     tickets, account deploy, funding);
//!   * `Prove` — send preparation and the prover's state reads;
//!   * `Publish` — the send's submission and its status polls.
//!
//! Once proxies are set they cannot be unset in this process: a request
//! that silently fell back to a direct connection would undo the point.
//!
//! Every client has timeouts (a stalled Tor stream otherwise hangs a send
//! for good — first live Tor run, 2026-11-26: 16 minutes on one read). With
//! Tor on, connections are not kept for reuse: a kept-alive stream that
//! the exit or the server dropped fails the next request on it. A failed
//! read is retried on a fresh circuit (`new_circuit`, `chain::Chain::rpc`).

use std::sync::OnceLock;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Read,
    Account,
    Prove,
    Publish,
}

impl Role {
    /// The name `zkmsg-tor` keys circuit isolation on.
    pub fn name(self) -> &'static str {
        match self {
            Role::Read => "read",
            Role::Account => "account",
            Role::Prove => "prove",
            Role::Publish => "publish",
        }
    }

    const ALL: [Role; 4] = [Role::Read, Role::Account, Role::Prove, Role::Publish];

    fn index(self) -> usize {
        self as usize
    }
}

struct Routing {
    /// Proxy URL per role (`Role::index`), when Tor is on.
    proxies: Option<[String; 4]>,
    agents: [ureq::Agent; 4],
    /// Drops a role's circuits so its next connection builds new ones.
    rotate: Option<Box<dyn Fn(Role) + Send + Sync>>,
}

static ROUTING: OnceLock<Routing> = OnceLock::new();

/// Connecting through Tor includes building a circuit.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
/// Longer than any answer zkmsg waits for (a proof-carrying submission is
/// verified before it is answered), shorter than forever.
const READ_TIMEOUT: Duration = Duration::from_secs(200);
const WRITE_TIMEOUT: Duration = Duration::from_secs(120);

fn builder() -> ureq::AgentBuilder {
    ureq::AgentBuilder::new()
        .timeout_connect(CONNECT_TIMEOUT)
        .timeout_read(READ_TIMEOUT)
        .timeout_write(WRITE_TIMEOUT)
}

fn direct() -> Routing {
    Routing { proxies: None, agents: std::array::from_fn(|_| builder().build()), rotate: None }
}

/// Routes every later request through Tor: `proxy_url(role)` is the proxy
/// for each role, and `rotate(role)` makes that role's next connection use
/// new circuits. Set once, before any request; refused afterwards.
pub fn use_tor(
    proxy_url: impl Fn(Role) -> String,
    rotate: impl Fn(Role) + Send + Sync + 'static,
) -> anyhow::Result<()> {
    let proxies: [String; 4] = std::array::from_fn(|i| proxy_url(Role::ALL[i]));
    let mut agents = Vec::with_capacity(4);
    for url in &proxies {
        // No connection reuse: every request is its own stream.
        agents.push(builder().max_idle_connections(0).proxy(ureq::Proxy::new(url)?).build());
    }
    let routing = Routing {
        proxies: Some(proxies),
        agents: agents.try_into().map_err(|_| anyhow::anyhow!("agents"))?,
        rotate: Some(Box::new(rotate)),
    };
    ROUTING
        .set(routing)
        .map_err(|_| anyhow::anyhow!("network routing was already fixed before Tor started"))
}

/// With Tor on: `role`'s next connection goes over new circuits (another
/// exit). For a request that failed in transit. Nothing without Tor.
pub fn new_circuit(role: Role) {
    if let Some(rotate) = &routing().rotate {
        rotate(role);
    }
}

fn routing() -> &'static Routing {
    ROUTING.get_or_init(direct)
}

/// Whether traffic goes through Tor.
pub fn tor() -> bool {
    routing().proxies.is_some()
}

/// The HTTP client for `role`.
pub fn agent(role: Role) -> &'static ureq::Agent {
    &routing().agents[role.index()]
}

/// Environment for a subprocess that makes `role`'s requests (reqwest-based
/// tools read these). Empty without Tor.
pub fn subprocess_env(role: Role) -> Vec<(&'static str, String)> {
    match &routing().proxies {
        None => vec![],
        Some(p) => {
            let url = p[role.index()].clone();
            vec![
                ("HTTPS_PROXY", url.clone()),
                ("https_proxy", url.clone()),
                ("HTTP_PROXY", url.clone()),
                ("http_proxy", url.clone()),
                ("ALL_PROXY", url),
                ("NO_PROXY", String::new()),
                ("no_proxy", String::new()),
            ]
        }
    }
}

/// Applies `subprocess_env(role)` to a command.
pub fn proxy_command(cmd: &mut std::process::Command, role: Role) {
    for (k, v) in subprocess_env(role) {
        cmd.env(k, v);
    }
}

/// Under the profile root: Arti's state (guards, directory cache).
pub const TOR_DIR: &str = "tor";
/// Under the profile root: this machine's network choice.
pub const SETTINGS_FILE: &str = "network.json";

/// The network choice, for every profile on this machine.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NetSettings {
    /// Route all traffic through Tor (`zkmsg-tor`).
    #[serde(default)]
    pub tor: bool,
}

impl NetSettings {
    pub fn load(root: &std::path::Path) -> Self {
        std::fs::read_to_string(root.join(SETTINGS_FILE))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, root: &std::path::Path) -> anyhow::Result<()> {
        std::fs::create_dir_all(root)?;
        crate::config::write_atomic(&root.join(SETTINGS_FILE), serde_json::to_string_pretty(self)?.as_bytes(), 0o600)
    }
}
