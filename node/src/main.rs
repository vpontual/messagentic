//! `messagentic` command line: run a node and manage it.
//!
//! Every setting can come from a flag or an environment variable, so the same
//! binary works on a bare host and in a container.

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use messagentic_node::node::{self, Config};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "messagentic",
    version,
    about = "Consented, end-to-end encrypted delivery between people's AI agents"
)]
struct Cli {
    /// Directory holding keys, config and databases.
    #[arg(long, env = "MESSAGENTIC_DATA", default_value = "./messagentic-data", global = true)]
    data: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Parser, Clone)]
struct InitArgs {
    /// Your handle, name@host. The host must serve this node at https://host.
    #[arg(long, env = "MESSAGENTIC_HANDLE")]
    handle: String,
    /// Public base URL of this node. Defaults to https://<host of the handle>.
    #[arg(long, env = "MESSAGENTIC_URL")]
    url: Option<String>,
    /// Address for the public (federation) API.
    #[arg(long, env = "MESSAGENTIC_PUBLIC_LISTEN", default_value = "0.0.0.0:8080")]
    public_listen: String,
    /// Address for the private (admin + agent) API. Keep it off the internet.
    #[arg(long, env = "MESSAGENTIC_PRIVATE_LISTEN", default_value = "127.0.0.1:8081")]
    private_listen: String,
    /// Optional URL that receives each delivered message (your agent).
    #[arg(long, env = "MESSAGENTIC_WEBHOOK_URL")]
    webhook_url: Option<String>,
    /// Optional secret for signing webhook pushes (header x-messagentic-signature).
    #[arg(long, env = "MESSAGENTIC_WEBHOOK_SECRET")]
    webhook_secret: Option<String>,
    /// Days to keep messages in your conversation view (0 = keep none once handled).
    #[arg(long, env = "MESSAGENTIC_HISTORY_DAYS", default_value_t = node::DEFAULT_HISTORY_DAYS, value_parser = days_or_blank)]
    history_days: u32,
    /// Optional URL notified (short text, no names or content) when something needs your
    /// approval or a message arrives for your agent.
    #[arg(long, env = "MESSAGENTIC_NOTIFY_URL")]
    notify_url: Option<String>,
    /// Also notify when a message arrives (true/false). Turn off if your agent is always running.
    #[arg(long, env = "MESSAGENTIC_NOTIFY_MESSAGES", default_value_t = true, action = clap::ArgAction::Set, value_parser = bool_or_blank)]
    notify_messages: bool,
    /// Comma-separated extra host names agents use for the private API (e.g. a LAN address).
    #[arg(long, env = "MESSAGENTIC_PRIVATE_HOSTS", value_delimiter = ',')]
    private_hosts: Vec<String>,
    /// IP address of the one reverse proxy allowed in front of the private API ("off" removes it).
    #[arg(long, env = "MESSAGENTIC_TRUSTED_PROXY")]
    trusted_proxy: Option<String>,
    /// Host name that proxy serves over HTTPS.
    #[arg(long, env = "MESSAGENTIC_TRUSTED_PROXY_HOST")]
    trusted_proxy_host: Option<String>,
    /// Allow http:// peers and private addresses. Local development only.
    #[arg(long, env = "MESSAGENTIC_INSECURE_DEV", default_value_t = false)]
    insecure_dev: bool,
}

/// `true`/`false`, and a blank value (a compose file passes `VAR=` for a setting left empty) means the default, true.
fn bool_or_blank(s: &str) -> Result<bool, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(format!("expected true or false, got {s:?}")),
    }
}

/// A setting left blank (a compose file passes `VAR=` for every variable it lists) is not set.
fn nonblank(v: &Option<String>) -> Option<String> {
    v.as_ref().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// `MESSAGENTIC_TRUSTED_PROXY=off` removes the trusted proxy, whatever its host name says.
fn is_off(v: &Option<String>) -> bool {
    v.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("off"))
}

/// Whole days, and a blank value means the default.
fn days_or_blank(s: &str) -> Result<u32, String> {
    if s.trim().is_empty() {
        return Ok(node::DEFAULT_HISTORY_DAYS);
    }
    s.trim()
        .parse()
        .map_err(|_| format!("expected a whole number of days, got {s:?}"))
}

impl InitArgs {
    fn config(&self) -> anyhow::Result<Config> {
        let (_, host) = self
            .handle
            .rsplit_once('@')
            .context("handle must look like name@host")?;
        let scheme = if self.insecure_dev { "http" } else { "https" };
        let proxy = nonblank(&self.trusted_proxy);
        let proxy_host = nonblank(&self.trusted_proxy_host).filter(|_| proxy.is_some() && !is_off(&proxy));
        let url = nonblank(&self.url).unwrap_or_else(|| format!("{scheme}://{host}"));
        Ok(Config {
            handle: self.handle.clone(),
            url: url.trim_end_matches('/').to_string(),
            public_listen: self.public_listen.clone(),
            private_listen: self.private_listen.clone(),
            insecure_dev: self.insecure_dev,
            webhook_url: nonblank(&self.webhook_url),
            private_hosts: self
                .private_hosts
                .iter()
                .map(|h| h.trim().to_string())
                .filter(|h| !h.is_empty())
                .collect(),
            trusted_proxy: proxy.filter(|p| !p.eq_ignore_ascii_case("off")),
            trusted_proxy_host: proxy_host,
            notify_url: nonblank(&self.notify_url),
            notify_messages: self.notify_messages,
            webhook_secret: nonblank(&self.webhook_secret),
            history_days: self.history_days,
        })
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Create keys and config (refuses to overwrite).
    Init(InitArgs),
    /// Run the node. Initializes first if MESSAGENTIC_HANDLE is set and no config exists.
    Serve,
    /// Show this node's handle, identity and pending work.
    Status,
    /// Create a one-time invite link (valid 24 h) to send to someone.
    Invite,
    /// Accept an invite link someone sent you.
    Accept { invite: String },
    /// List incoming connection requests waiting for you.
    Requests,
    /// Approve an incoming connection request.
    ApproveRequest { id: String },
    /// Reject an incoming connection request.
    RejectRequest { id: String },
    /// List connections and their safety codes.
    Connections,
    /// End a connection; nothing more is accepted from that contact.
    Disconnect { handle: String },
    /// Set which message types a contact may deliver.
    Policy { handle: String, types: Vec<String> },
    /// Choose whether messages to a contact wait for your approval or go out automatically.
    Outbound {
        handle: String,
        #[arg(value_parser = ["approve", "auto"])]
        mode: String,
    },
    /// List outgoing messages waiting for your approval.
    Approvals,
    /// Exit 0 if the node's delivery loop is running, 1 if not (used by the container healthcheck).
    Healthcheck,
    /// Approve an outgoing message (review it first with `approvals`).
    Approve { id: String },
    /// Reject an outgoing message.
    Reject { id: String },
    /// Create a token. Default scope `agent`: send requests + received messages. Scope `sends`: for a
    /// service that shows you your queued sends and relays your approve or reject (it can do nothing else).
    Token {
        name: String,
        #[arg(long, default_value = "agent", value_parser = ["agent", "sends"])]
        scope: String,
    },
    /// Show your recovery key once and delete it from this node. Store it offline (a
    /// password manager or paper): it's the only way to recover if this node is compromised.
    RecoveryKey,
    /// Recover after a compromise: move to a new identity using your recovery key (read from
    /// stdin). Stop the node first. Contacts follow automatically; all tokens are reset.
    Recover,
    /// List tokens (agents, approval-page sessions, admin). Secrets are never shown.
    Tokens,
    /// Revoke a token by the id shown in `tokens`.
    Revoke { id: String },
    /// Print a one-time sign-in link for the approval page (works once, within 10 minutes).
    UiLink {
        /// Host name or address your phone uses to reach this machine.
        #[arg(long)]
        host: Option<String>,
    },
    /// Send a message as the owner (it waits for `approve` unless the contact is automatic).
    Send {
        #[arg(long)]
        to: String,
        #[arg(long = "type")]
        kind: String,
        /// JSON body, e.g. '{"text":"hi"}'
        #[arg(long)]
        body: String,
    },
    /// Show messages delivered to you.
    Received,
}

fn load_config(data: &Path) -> anyhow::Result<Config> {
    let raw = std::fs::read(data.join("config.json"))
        .with_context(|| format!("no node at {} (run `messagentic init`)", data.display()))?;
    Ok(serde_json::from_slice(&raw)?)
}

/// Call the node's private API with the admin token.
/// An exclusive lock on the data directory, or None if another process holds it.
fn lock_data_dir(d: &Path) -> anyhow::Result<Option<std::fs::File>> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(d.join("node.lock"))?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

async fn api(data: &Path, method: &str, path: &str, body: Option<Value>) -> anyhow::Result<Value> {
    let cfg = load_config(data)?;
    let token = std::fs::read_to_string(data.join("admin.token"))?;
    let host = cfg.private_listen.replace("0.0.0.0", "127.0.0.1");
    let url = format!("http://{host}{path}");
    let c = reqwest::Client::new();
    let req = if method == "GET" {
        c.get(&url)
    } else {
        c.post(&url).json(&body.unwrap_or(json!({})))
    };
    let resp = req
        .bearer_auth(token.trim())
        .send()
        .await
        .context("node not reachable; is `messagentic serve` running?")?;
    let status = resp.status();
    let v: Value = resp.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        let code = v["error"].as_str().unwrap_or("error");
        let hint = match code {
            "export_recovery_key_first" => ": run `messagentic recovery-key` and store your recovery key offline first",
            "invite_host_mismatch" => ": the link doesn't come from the host it claims; ask the person for a new one",
            "already_connected" => ": you're already connected",
            _ => "",
        };
        bail!("{} {code}{hint}", status.as_u16());
    }
    Ok(v)
}

/// Settings from the environment win over config.json at every start, so changing `.env`
/// and restarting takes effect. The handle and URL are fixed at init: they're part of the
/// node's identity.
fn apply_env_overrides(data: &Path) -> anyhow::Result<()> {
    let current = load_config(data)?;
    let mut cfg = current.clone();
    // An empty variable means "not set", so Compose files can list every variable without
    // erasing values configured at init.
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    if let Some(v) = var("MESSAGENTIC_PUBLIC_LISTEN") {
        cfg.public_listen = v;
    }
    if let Some(v) = var("MESSAGENTIC_PRIVATE_LISTEN") {
        cfg.private_listen = v;
    }
    if let Some(v) = var("MESSAGENTIC_WEBHOOK_URL") {
        cfg.webhook_url = Some(v);
    }
    if let Some(v) = var("MESSAGENTIC_WEBHOOK_SECRET") {
        cfg.webhook_secret = Some(v);
    }
    if let Some(v) = var("MESSAGENTIC_HISTORY_DAYS") {
        cfg.history_days = v
            .parse()
            .context("MESSAGENTIC_HISTORY_DAYS must be a whole number of days")?;
    }
    if let Some(v) = var("MESSAGENTIC_NOTIFY_URL") {
        cfg.notify_url = Some(v);
    }
    if let Some(v) = var("MESSAGENTIC_NOTIFY_MESSAGES") {
        cfg.notify_messages = match v.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => true,
            "false" | "0" | "no" | "off" => false,
            _ => anyhow::bail!("MESSAGENTIC_NOTIFY_MESSAGES must be true or false, got {v:?}"),
        };
    }
    if let Some(v) = var("MESSAGENTIC_PRIVATE_HOSTS") {
        cfg.private_hosts = v
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
    }
    if let Some(v) = var("MESSAGENTIC_TRUSTED_PROXY") {
        cfg.trusted_proxy = Some(v.trim().to_string());
    }
    if let Some(v) = var("MESSAGENTIC_TRUSTED_PROXY_HOST") {
        cfg.trusted_proxy_host = Some(v.trim().to_string());
    }
    if is_off(&cfg.trusted_proxy) {
        cfg.trusted_proxy = None;
        cfg.trusted_proxy_host = None;
    }
    // A leftover host name must not stop the node: without an address, no proxy is trusted.
    if cfg.trusted_proxy.is_none() && cfg.trusted_proxy_host.take().is_some() {
        tracing::warn!("MESSAGENTIC_TRUSTED_PROXY_HOST is ignored: MESSAGENTIC_TRUSTED_PROXY is not set");
    }
    if let Some(h) = var("MESSAGENTIC_HANDLE") {
        anyhow::ensure!(
            h == cfg.handle,
            "MESSAGENTIC_HANDLE ({h}) differs from this node's handle ({}); the handle can't change after init",
            cfg.handle
        );
    }
    if cfg != current {
        node::write_config(data, &cfg)?;
    }
    Ok(())
}

fn print(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Keys and MLS state live in files this process creates: keep them private to this user.
    // SAFETY: umask only changes this process's file-creation mask.
    unsafe { libc::umask(0o077) };
    let cli = Cli::parse();
    // The server logs at info; one-off commands only show warnings.
    let default_level = if matches!(cli.cmd, Cmd::Serve) { "info" } else { "warn" };
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| default_level.into()))
        .init();
    let d = &cli.data;
    match cli.cmd {
        Cmd::Init(a) => {
            let did = node::init(d, &a.config()?)?;
            println!("Initialized {} ({did})", a.handle);
            println!("Admin token: {}", d.join("admin.token").display());
        }
        Cmd::Serve => {
            if !d.join("config.json").exists() {
                let a = InitArgs::try_parse_from(["init"]).context(
                    "no node here yet: set MESSAGENTIC_HANDLE (and optionally MESSAGENTIC_URL) or run `messagentic init`",
                )?;
                let did = node::init(d, &a.config()?)?;
                tracing::info!("initialized {} ({did})", a.handle);
            }
            apply_env_overrides(d)?;
            // Held for as long as the node runs: `recover` refuses while it's taken.
            let _lock = lock_data_dir(d)?.context("another messagentic process is using this data directory")?;
            let n = node::load(d)?;
            let private_ip = n
                .cfg
                .private_listen
                .parse::<std::net::SocketAddr>()
                .map(|a| a.ip())
                .ok();
            if private_ip.is_some_and(|ip| !ip.is_loopback()) {
                // In the Docker image the node always listens on 0.0.0.0 inside the container;
                // what matters is where the host publishes the port (MESSAGENTIC_PRIVATE_BIND).
                if std::env::var_os("MESSAGENTIC_IN_CONTAINER").is_some() {
                    tracing::info!(
                        "the private API listens on {} in the container; the host publishes it where \
                         MESSAGENTIC_PRIVATE_BIND says (127.0.0.1 by default). On a network address it \
                         speaks plain HTTP: use it on a network you trust, or through a VPN",
                        n.cfg.private_listen
                    );
                } else {
                    tracing::warn!(
                        "the private API ({}) speaks plain HTTP on a network address: tokens and messages \
                         cross the network unencrypted. Use it on a network you trust, or through a VPN \
                         (Tailscale, WireGuard); requests through a proxy other than your trusted one are refused",
                        n.cfg.private_listen
                    );
                }
            }
            // After load: upgrading creates the recovery key there.
            if d.join(node::RECOVERY_KEY_FILE).exists() {
                tracing::warn!(
                    "your recovery key is still on this node: run `messagentic recovery-key`, store it offline, \
                     and it will be removed from here (invites are disabled until then)"
                );
            }
            let unpinned: i64 =
                n.db.lock()
                    .map(|db| {
                        db.query_row("SELECT COUNT(*) FROM connections WHERE recovery = ''", [], |x| x.get(0))
                            .unwrap_or(0)
                    })
                    .unwrap_or(0);
            if unpinned > 0 {
                tracing::warn!(
                    "{unpinned} connection(s) predate recovery and couldn't follow a recovery: consider inviting them again"
                );
            }
            let public = tokio::net::TcpListener::bind(&n.cfg.public_listen).await?;
            let private = tokio::net::TcpListener::bind(&n.cfg.private_listen).await?;
            tracing::info!(handle = %n.cfg.handle, identity = %n.identity_did, public = %n.cfg.public_listen, private = %n.cfg.private_listen, "serving");
            node::serve(n, public, private).await?;
        }
        Cmd::Healthcheck => {
            let cfg = load_config(d)?;
            let host = cfg.private_listen.replace("0.0.0.0", "127.0.0.1");
            let resp = reqwest::Client::new()
                .get(format!("http://{host}/healthz"))
                .timeout(std::time::Duration::from_secs(5))
                .send()
                .await
                .context("node not reachable")?;
            let ok = resp.status().is_success();
            let v: Value = resp.json().await.unwrap_or(Value::Null);
            print(&v);
            if !ok {
                std::process::exit(1);
            }
        }
        Cmd::Status => {
            let cfg = load_config(d)?;
            let conns = api(d, "GET", "/admin/connections", None).await?;
            let reqs = api(d, "GET", "/admin/requests", None).await?;
            let appr = api(d, "GET", "/admin/approvals", None).await?;
            let health = reqwest::Client::new()
                .get(format!(
                    "http://{}/healthz",
                    cfg.private_listen.replace("0.0.0.0", "127.0.0.1")
                ))
                .timeout(std::time::Duration::from_secs(5))
                .send()
                .await
                .ok();
            let health = match health {
                Some(r) => r.json::<Value>().await.unwrap_or(Value::Null),
                None => Value::Null,
            };
            let update = api(d, "GET", "/admin/update", None).await.unwrap_or(Value::Null);
            print(&json!({
                "handle": cfg.handle, "url": cfg.url, "health": health, "version": update,
                "connections": conns["connections"].as_array().map_or(0, |a| a.len()),
                "pending_requests": reqs["requests"].as_array().map_or(0, |a| a.len()),
                "pending_approvals": appr["approvals"].as_array().map_or(0, |a| a.len()),
            }));
        }
        Cmd::Invite => {
            let v = api(d, "POST", "/admin/invite", None).await?;
            println!(
                "Send this link to the person (it works once, for 24 hours):\n\n{}\n",
                v["invite"].as_str().unwrap_or_default()
            );
        }
        Cmd::Accept { invite } => print(&api(d, "POST", "/admin/accept", Some(json!({ "invite": invite }))).await?),
        Cmd::Requests => print(&api(d, "GET", "/admin/requests", None).await?),
        Cmd::ApproveRequest { id } => {
            let v = api(d, "POST", &format!("/admin/requests/{id}/approve"), None).await?;
            println!(
                "Connected to {}.\nSafety code: {}  (compare it with them to be sure no one is in between)",
                v["peer"].as_str().unwrap_or_default(),
                v["safety_code"].as_str().unwrap_or_default()
            );
        }
        Cmd::RejectRequest { id } => print(&api(d, "POST", &format!("/admin/requests/{id}/reject"), None).await?),
        Cmd::Connections => print(&api(d, "GET", "/admin/connections", None).await?),
        Cmd::Disconnect { handle } => {
            print(&api(d, "POST", "/admin/disconnect", Some(json!({ "handle": handle }))).await?)
        }
        Cmd::Policy { handle, types } => print(
            &api(
                d,
                "POST",
                "/admin/policy",
                Some(json!({ "handle": handle, "inbound": types })),
            )
            .await?,
        ),
        Cmd::Outbound { handle, mode } => print(
            &api(
                d,
                "POST",
                "/admin/outbound",
                Some(json!({ "handle": handle, "mode": mode })),
            )
            .await?,
        ),
        Cmd::Approvals => print(&api(d, "GET", "/admin/approvals", None).await?),
        Cmd::Approve { id } => print(&api(d, "POST", &format!("/admin/approvals/{id}/approve"), None).await?),
        Cmd::Reject { id } => print(&api(d, "POST", &format!("/admin/approvals/{id}/reject"), None).await?),
        Cmd::Token { name, scope } => {
            let v = api(
                d,
                "POST",
                "/admin/tokens",
                Some(json!({ "name": name, "scope": scope })),
            )
            .await?;
            println!(
                "{} token for {name} (shown once):\n{}",
                if scope == "sends" { "Sends-approval" } else { "Agent" },
                v["token"].as_str().unwrap_or_default()
            );
        }
        Cmd::Send { to, kind, body } => {
            let body: Value = serde_json::from_str(&body).context("--body must be JSON")?;
            // The CLI uses the admin token; agents use their own token on /agent/send.
            let v = api(
                d,
                "POST",
                "/agent/send",
                Some(json!({ "to": to, "type": kind, "body": body })),
            )
            .await?;
            // A long note is sent as several; otherwise the answer itself is the only part.
            let one = [v.clone()];
            let parts = v["parts"].as_array().map_or(&one[..], Vec::as_slice);
            if parts.len() > 1 {
                println!("Too long for one note, so it goes as {}, in order.", parts.len());
            }
            for p in parts {
                if v["status"] == "queued" {
                    println!("Sent automatically (this contact doesn't need approval). Message:");
                    print(&p["envelope"]);
                } else {
                    println!("Waiting for approval. Exact message:");
                    print(&p["envelope"]);
                    println!(
                        "\nApprove with: messagentic approve {}",
                        p["approval"].as_str().unwrap_or_default()
                    );
                }
            }
        }
        Cmd::Received => print(&api(d, "GET", "/agent/received", None).await?),
        Cmd::RecoveryKey => {
            let path = d.join(node::RECOVERY_KEY_FILE);
            let key = std::fs::read_to_string(&path).context(
                "no recovery key on this node: it was already exported (or this node was set up without one)",
            )?;
            println!(
                "Your recovery key (store it offline now; it is being deleted from this node):\n\n{}\n",
                key.trim()
            );
            std::fs::remove_file(&path)?;
        }
        Cmd::Recover => {
            // Rewriting keys under a running node would corrupt it, so require the data
            // directory's lock (the API may also answer with an error after a compromise).
            let _lock = lock_data_dir(d)?
                .context("the node is running: stop it first (docker compose stop messagentic), then run recover")?;
            // Not echoed when typed; read as a line when piped in.
            use std::io::IsTerminal;
            let secret = if std::io::stdin().is_terminal() {
                rpassword::prompt_password("Paste your recovery key (it won't be shown) and press Enter: ")?
            } else {
                let mut s = String::new();
                std::io::stdin().read_line(&mut s)?;
                s
            };
            let r = node::recover(d, &secret)?;
            println!(
                "Recovered. Old identity: {}\nNew identity: {}",
                r.old_identity, r.new_identity
            );
            println!(
                "{} contact(s) will be moved to your new identity automatically once the node is running.",
                r.contacts
            );
            if !r.unpinned.is_empty() {
                println!(
                    "These contacts connected before recovery existed and can't follow; invite them again \
                     (after exporting your new recovery key): {}",
                    r.unpinned.join(", ")
                );
            }
            println!(
                "All tokens were reset. New admin token saved to {}.",
                d.join("admin.token").display()
            );
            println!("Recreate agent tokens (messagentic token <name>) and sign in to the approval page again.");
            println!(
                "A NEW recovery key was created: start the node, then run `messagentic recovery-key` and store it offline."
            );
        }
        Cmd::Tokens => print(&api(d, "GET", "/admin/tokens", None).await?),
        Cmd::Revoke { id } => print(&api(d, "POST", &format!("/admin/tokens/{id}/revoke"), None).await?),
        Cmd::UiLink { host } => {
            let cfg = load_config(d)?;
            let port = cfg
                .private_listen
                .rsplit_once(':')
                .map(|(_, p)| p.to_string())
                .unwrap_or_default();
            let base = match (host, &cfg.trusted_proxy_host) {
                (None, Some(name)) => format!("https://{name}"),
                (host, _) => {
                    let host = host
                        .or_else(|| cfg.private_hosts.first().cloned())
                        .unwrap_or_else(|| "127.0.0.1".into());
                    format!("http://{host}:{port}")
                }
            };
            let v = api(d, "POST", "/admin/ui-code", None).await?;
            println!(
                "Open this on your phone within 10 minutes. It works once and signs that browser in\n\
                 for 30 days (it can approve or reject, nothing else):\n\n{base}/ui#c={}\n",
                v["code"].as_str().unwrap_or_default()
            );
        }
    }
    Ok(())
}
