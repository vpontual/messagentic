//! Node state, startup and the HTTP listeners.
//!
//! - `federation`: the public API other nodes call (SPEC §3–6)
//! - `admin`: the person's private API (invites, approvals, connections)
//! - `agent`: the private API agents use (send, received)
//! - `discovery`: fetching and verifying other nodes' discovery documents
//! - `worker`: outbound delivery with retry, webhook push

mod admin;
mod agent;
mod discovery;
pub mod federation;
mod keys;
mod mcp;
mod questions;
mod rotation;
mod tokens;
mod ui;
mod worker;

pub use agent::agent_view;
pub use discovery::Peer;
pub use rotation::{Recovered, recover};
pub use worker::{prune_now, tick, webhook_signature};

use crate::identity::{self, SignedCert};
use crate::mls::Mls;
use crate::store;
pub(crate) use crate::store::audit;
use crate::util::{Error, LockExt, b64e, now, random_bytes, split_handle};
use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use ed25519_dalek::SigningKey;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path as FsPath;
use std::sync::{Arc, Mutex};

pub const MAX_BODY: usize = 64 * 1024;
/// How long an accepted invite waits for the inviter's approval (SPEC §4).
pub const ACCEPT_TTL: i64 = 24 * 3600;
/// Invites expire after this long (SPEC §4).
pub const INVITE_TTL: i64 = 24 * 3600;
/// An approval in progress longer than this is treated as abandoned and can be retried.
pub const CLAIM_TTL: i64 = 300;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Config {
    pub handle: String,
    /// Public base URL of this node, e.g. https://messagentic.example.com
    pub url: String,
    pub public_listen: String,
    pub private_listen: String,
    /// Allow http:// and private addresses for peers. Tests and local development only.
    #[serde(default)]
    pub insecure_dev: bool,
    /// Optional webhook that receives delivered messages (the person's agent).
    #[serde(default)]
    pub webhook_url: Option<String>,
    /// Optional shared secret: webhook pushes then carry `x-messagentic-signature`
    /// and `x-messagentic-timestamp` (`sha256=<hex HMAC-SHA256(secret, "<timestamp>." || body)>`).
    #[serde(default)]
    pub webhook_secret: Option<String>,
    /// Days this node keeps sent and received messages for the owner's conversation view.
    /// 0 keeps none: a received message is deleted once an agent has read it, a sent one
    /// once its delivery is final. Contacts' nodes follow their own setting.
    #[serde(default = "default_history_days")]
    pub history_days: u32,
    /// Optional URL that gets a short POST (no names, no content) when something needs the
    /// owner's approval or, with `notify_messages`, when a message arrives for their agent.
    /// Works with ntfy-style notification services.
    #[serde(default)]
    pub notify_url: Option<String>,
    /// Also notify when a message arrives (on by default). Turn off when the agent is always
    /// running and handles messages by itself.
    #[serde(default = "default_true")]
    pub notify_messages: bool,
    /// Extra host names agents use to reach the private API (e.g. this machine's LAN
    /// address). The MCP endpoint refuses other Host headers, to block DNS rebinding.
    #[serde(default)]
    pub private_hosts: Vec<String>,
}

pub const DEFAULT_HISTORY_DAYS: u32 = 30;
fn default_true() -> bool {
    true
}
fn default_history_days() -> u32 {
    DEFAULT_HISTORY_DAYS
}

impl Config {
    /// Reject settings that would fail later, quietly, at runtime.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(self.history_days <= 3650, "history days must be at most 3650");
        split_handle(&self.handle).map_err(|e| anyhow::anyhow!("handle: {e}"))?;
        for (name, addr) in [
            ("public listen", &self.public_listen),
            ("private listen", &self.private_listen),
        ] {
            addr.parse::<std::net::SocketAddr>()
                .map_err(|_| anyhow::anyhow!("{name} address must be ip:port, got {addr:?}"))?;
        }
        for (name, url) in [
            ("url", Some(&self.url)),
            ("webhook url", self.webhook_url.as_ref()),
            ("notify url", self.notify_url.as_ref()),
        ] {
            if let Some(u) = url {
                let parsed = reqwest::Url::parse(u).map_err(|_| anyhow::anyhow!("{name} is not a URL: {u:?}"))?;
                anyhow::ensure!(
                    matches!(parsed.scheme(), "http" | "https"),
                    "{name} must be http(s): {u:?}"
                );
            }
        }
        Ok(())
    }

    /// Host header values the private API answers to.
    pub fn allowed_private_hosts(&self) -> Vec<String> {
        let port = self.private_listen.rsplit_once(':').map(|(_, p)| p.to_string());
        let mut hosts: Vec<String> = vec!["localhost".into(), "127.0.0.1".into(), "::1".into()];
        if let Some((h, _)) = self.private_listen.rsplit_once(':')
            && h != "0.0.0.0"
            && h != "[::]"
        {
            hosts.push(h.to_string());
        }
        hosts.extend(self.private_hosts.iter().cloned());
        let mut out = Vec::new();
        for h in hosts {
            if let Some(p) = &port {
                out.push(format!("{h}:{p}"));
            }
            out.push(h);
        }
        out
    }
}

pub struct Node {
    pub cfg: Config,
    pub identity: SigningKey,
    pub identity_did: String,
    pub node_key: SigningKey,
    pub db: Mutex<Connection>,
    pub mls: Mutex<Mls>,
    pub cert: Mutex<SignedCert>,
    /// Public recovery state: the commitment contacts pin, and past rotations.
    pub record: IdentityRecord,
    /// The data directory (keys, databases).
    pub data: std::path::PathBuf,
    /// Vetted client factory for requests to other nodes.
    pub out: crate::net::Outbound,
    /// Client for the owner's own webhook (configured by the owner, often on localhost).
    pub webhook: reqwest::Client,
    /// When this node last ran its cleanup (unix seconds).
    pub last_prune: std::sync::atomic::AtomicI64,
}

pub type Shared = Arc<Node>;

/// Public identity state kept in `identity.json` (no secrets).
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(deny_unknown_fields)]
pub struct IdentityRecord {
    /// Commitment to the current recovery key.
    pub recovery_commitment: String,
    /// Rotations that led to the current identity, oldest first (served in discovery).
    #[serde(default)]
    pub rotations: Vec<crate::recovery::Rotation>,
}

pub const RECOVERY_KEY_FILE: &str = "recovery.key";

pub fn read_record(data: &FsPath) -> anyhow::Result<IdentityRecord> {
    Ok(serde_json::from_slice(&std::fs::read(data.join("identity.json"))?)?)
}

pub fn write_record(data: &FsPath, r: &IdentityRecord) -> anyhow::Result<()> {
    let tmp = data.join("identity.json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(r)?)?;
    std::fs::rename(&tmp, data.join("identity.json"))?;
    Ok(())
}

/// Create a recovery key: the secret goes to `recovery.key` until the owner exports it
/// (`messagentic recovery-key`); only its commitment is returned for publishing.
pub fn new_recovery_key(data: &FsPath) -> anyhow::Result<String> {
    let seed = identity::new_seed();
    let path = data.join(RECOVERY_KEY_FILE);
    let _ = std::fs::remove_file(&path);
    write_secret(&path, crate::recovery::export_secret(&seed).as_bytes())?;
    Ok(crate::recovery::commitment(
        &SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
    ))
}

fn read_seed(path: &FsPath) -> anyhow::Result<[u8; 32]> {
    let b = std::fs::read(path)?;
    anyhow::ensure!(b.len() == 32, "bad key file {}", path.display());
    Ok(b.try_into().unwrap())
}

fn write_secret(path: &FsPath, data: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    Ok(())
}

/// The data directory holds keys and MLS secrets: only its owner may enter it,
/// whatever the mode of the files inside.
fn restrict_dir(data: &FsPath) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(data, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

pub fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// Write config.json atomically (temp file + rename), so a crash never leaves it half-written.
pub fn write_config(data: &FsPath, cfg: &Config) -> anyhow::Result<()> {
    cfg.validate()?;
    let tmp = data.join("config.json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(cfg)?)?;
    std::fs::rename(&tmp, data.join("config.json"))?;
    Ok(())
}

/// Create a node's keys, config and admin token. Refuses to overwrite.
pub fn init(data: &FsPath, cfg: &Config) -> anyhow::Result<String> {
    cfg.validate()?;
    std::fs::create_dir_all(data)?;
    restrict_dir(data)?;
    anyhow::ensure!(
        !data.join("config.json").exists(),
        "already initialized: {}",
        data.display()
    );
    // config.json is written last and marks a finished init. Keys without it mean an
    // earlier init stopped partway: say so rather than fail on the existing files.
    anyhow::ensure!(
        !data.join("identity.key").exists(),
        "{} holds keys from an init that didn't finish; empty the directory and run init again",
        data.display()
    );
    write_secret(&data.join("identity.key"), &identity::new_seed())?;
    write_secret(&data.join("node.key"), &identity::new_seed())?;
    let recovery_commitment = new_recovery_key(data)?;
    write_record(
        data,
        &IdentityRecord {
            recovery_commitment,
            rotations: vec![],
        },
    )?;
    let token = b64e(&random_bytes(32));
    write_secret(&data.join("admin.token"), token.as_bytes())?;
    let db = store::open(&data.join("messagentic.db"))?;
    db.execute(
        "INSERT INTO tokens (hash, name, scope, created) VALUES (?1, 'admin', 'admin', ?2)",
        params![token_hash(&token), now()],
    )?;
    write_config(data, cfg)?;
    let id = SigningKey::from_bytes(&read_seed(&data.join("identity.key"))?);
    Ok(identity::did_from_public(&id.verifying_key().to_bytes()))
}

pub fn load(data: &FsPath) -> anyhow::Result<Shared> {
    restrict_dir(data)?;
    let cfg: Config = serde_json::from_slice(&std::fs::read(data.join("config.json"))?)?;
    cfg.validate()?;
    let id = SigningKey::from_bytes(&read_seed(&data.join("identity.key"))?);
    let nk_seed = read_seed(&data.join("node.key"))?;
    let node_key = SigningKey::from_bytes(&nk_seed);
    let did = identity::did_from_public(&id.verifying_key().to_bytes());
    let mls = Mls::open(
        &data.join("mls.db"),
        &did,
        &nk_seed,
        &node_key.verifying_key().to_bytes(),
    )?;
    let record = read_record(data).map_err(|e| {
        anyhow::anyhow!(
            "can't read identity.json ({e}): it holds the recovery commitment your contacts pinned; \
             restore it from a backup"
        )
    })?;
    let subject = identity::CertSubject {
        url: &cfg.url,
        handle: &cfg.handle,
        recovery_commitment: &record.recovery_commitment,
    };
    let cert = identity::issue_cert(&id, &node_key.verifying_key().to_bytes(), &subject, now());
    let webhook = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(15))
        .build()?;
    let out = crate::net::Outbound {
        insecure_dev: cfg.insecure_dev,
    };
    Ok(Arc::new(Node {
        db: Mutex::new(store::open(&data.join("messagentic.db"))?),
        mls: Mutex::new(mls),
        cert: Mutex::new(cert),
        record,
        data: data.to_path_buf(),
        identity_did: did,
        identity: id,
        node_key,
        cfg,
        out,
        webhook,
        last_prune: std::sync::atomic::AtomicI64::new(0),
    }))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryDoc {
    pub v: u32,
    pub identity: String,
    pub cert: SignedCert,
    /// How this identity was reached from earlier ones (SPEC §11). Informational: contacts
    /// act only on a rotation delivered to them and checked against their pinned commitment.
    #[serde(default)]
    pub rotations: Vec<crate::recovery::Rotation>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Invite {
    pub v: u32,
    pub h: String,
    pub id: String,
    pub s: String,
    pub f: String,
    pub exp: i64,
}

impl Node {
    fn cert(&self) -> SignedCert {
        let mut c = self.cert.locked();
        if !identity::current_cert_valid(&c, &self.identity_did) {
            let subject = identity::CertSubject {
                url: &self.cfg.url,
                handle: &self.cfg.handle,
                recovery_commitment: &self.record.recovery_commitment,
            };
            *c = identity::issue_cert(
                &self.identity,
                &self.node_key.verifying_key().to_bytes(),
                &subject,
                now(),
            );
        }
        c.clone()
    }
}

pub fn private_router(node: Shared) -> Router {
    Router::new()
        .route("/admin/invite", post(admin::invite))
        .route("/admin/accept", post(admin::accept))
        .route("/admin/requests", get(admin::requests))
        .route(
            "/admin/requests/{id}/approve",
            post(|s, h, p| federation::detached(admin::request_approve(s, h, p))),
        )
        .route("/admin/requests/{id}/reject", post(admin::request_reject))
        .route("/admin/connections", get(admin::connections))
        .route("/admin/approvals", get(admin::approvals))
        .route("/admin/approvals/{id}/approve", post(admin::approval_approve))
        .route("/admin/approvals/{id}/reject", post(admin::approval_reject))
        .route("/admin/policy", post(admin::set_policy))
        .route("/admin/outbound", post(admin::set_outbound))
        .route("/admin/history", get(admin::history))
        .route("/admin/disconnect", post(admin::disconnect))
        .route("/admin/ui-code", post(tokens::ui_code))
        .route("/admin/tokens", get(tokens::list).post(admin::create_token))
        .route("/admin/tokens/{id}/revoke", post(tokens::revoke))
        .route("/admin/session/end", post(tokens::end_session))
        .route("/ui/session", post(tokens::ui_session))
        .route("/agent/contacts", get(agent::contacts_http))
        .route("/agent/send", post(agent::send_http))
        .route("/agent/received", get(agent::received_http))
        .route("/agent/received/{id}/ack", post(agent::ack_http))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
        .with_state(node.clone())
        .merge(mcp::router(node.clone(), node.cfg.allowed_private_hosts()))
        .merge(ui::router())
}

/// The private API must never be reachable through a tunnel or CDN. Refuse any request that
/// carries a proxy's forwarding headers, even with a valid token (defence in depth: the real
/// control is never exposing the port).
pub(crate) fn refuse_proxied(h: &HeaderMap) -> Result<(), Error> {
    const PROXY_HEADERS: [&str; 9] = [
        "cf-ray",
        "cf-connecting-ip",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
        "true-client-ip",
        "forwarded",
        "via",
    ];
    if PROXY_HEADERS.iter().any(|k| h.contains_key(*k)) {
        return Err(Error::forbidden("private_api_via_proxy"));
    }
    Ok(())
}

/// Returns the token's (name, scope). Admin tokens can do everything.
pub(crate) fn auth(n: &Node, h: &HeaderMap, need: &str) -> Result<String, Error> {
    refuse_proxied(h)?;
    let tok = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(Error::new(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let db = n.db.locked();
    let row: Option<(String, String)> = db
        .query_row(
            "SELECT name, scope FROM tokens WHERE hash = ?1 AND (expires = 0 OR expires > ?2)",
            params![token_hash(tok), now()],
            |x| Ok((x.get(0)?, x.get(1)?)),
        )
        .optional()?;
    match row {
        Some((name, scope)) if scope == "admin" || scope == need => Ok(name),
        Some(_) => Err(Error::forbidden("insufficient_scope")),
        None => Err(Error::new(StatusCode::UNAUTHORIZED, "unauthorized")),
    }
}

/// What goes into a connection's outbox. The outbox delivers each connection's messages in
/// order, so a key-update commit never overtakes messages queued before it.
pub(crate) enum Outgoing<'a> {
    /// An envelope (JSON), encrypted when it is sent, at the then-current epoch.
    App(&'a str),
    /// A key-update commit made at the given epoch; applied locally only once the contact
    /// accepts it.
    Commit(&'a [u8], u64),
}

pub(crate) fn enqueue(db: &Connection, gid: &[u8], url: &str, item: Outgoing, expires: i64) -> Result<(), Error> {
    let (kind, msg, envelope, epoch): (&str, &[u8], &str, u64) = match item {
        Outgoing::App(env) => ("app", &[], env, 0),
        Outgoing::Commit(c, e) => ("commit", c, "", e),
    };
    db.execute(
        "INSERT INTO outbox (group_id, url, kind, msg, envelope, expires, next_try, epoch) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![gid, url, kind, msg, envelope, expires, now(), epoch as i64],
    )?;
    Ok(())
}

/// Send a Welcome to a peer and require its signed acknowledgement, so whoever answers for
/// the peer's host name can't pretend the peer joined.
/// The contact has this connection too (they accepted a message on it, or sent one that
/// decrypted): it can no longer be replaced by a new invite.
pub(crate) fn confirm_connection(db: &rusqlite::Connection, gid: &[u8]) -> Result<(), Error> {
    db.execute(
        "UPDATE connections SET confirmed = 1 WHERE group_id = ?1 AND confirmed = 0",
        [gid],
    )?;
    Ok(())
}

pub(crate) async fn send_welcome(n: &Shared, peer: &Peer, welcome: &[u8]) -> bool {
    let sig = identity::sign(&n.node_key, federation::WELCOME_TAG, welcome);
    let body = serde_json::json!({ "v": 1, "from": n.cfg.handle, "welcome": b64e(welcome), "sig": b64e(&sig) });
    let target = format!("{}/messagentic/v1/welcome", peer.url);
    let Ok(client) = n.out.client_for(&target).await else {
        return false;
    };
    let Ok(resp) = client.post(&target).json(&body).send().await else {
        return false;
    };
    if resp.status() != StatusCode::ACCEPTED {
        return false;
    }
    let Ok(bytes) = crate::net::read_limited(resp, 4096).await else {
        return false;
    };
    let ack = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|v| v["ack"].as_str().and_then(|a| crate::util::b64d(a).ok()));
    ack.is_some_and(|a| identity::verify(&peer.node_key, federation::WELCOME_ACK_TAG, welcome, &a))
}

/// Connections can't be made while the recovery key still sits on the node: a contact would
/// pin a commitment whose key a thief could copy along with everything else.
pub(crate) fn require_recovery_key_exported(n: &Node) -> Result<(), Error> {
    if n.data.join(RECOVERY_KEY_FILE).exists() {
        return Err(Error::new(StatusCode::CONFLICT, "export_recovery_key_first"));
    }
    Ok(())
}

/// Aborts a background task when dropped, so it never outlives the server that started it.
struct TaskGuard(tokio::task::JoinHandle<()>);

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub async fn serve(n: Shared, public: tokio::net::TcpListener, private: tokio::net::TcpListener) -> anyhow::Result<()> {
    let _worker = TaskGuard(tokio::spawn(worker::run(n.clone())));
    let _notify = TaskGuard(tokio::spawn(worker::notify_loop(n.clone())));
    let _webhook = TaskGuard(tokio::spawn(worker::webhook_loop(n.clone())));
    let _rotation = TaskGuard(tokio::spawn(rotation::run(n.clone())));
    let _keys = TaskGuard(tokio::spawn(keys::run(n.clone())));
    // Bound every request's time: slow clients can't hold connections open indefinitely.
    let timeout = tower_http::timeout::TimeoutLayer::with_status_code(
        axum::http::StatusCode::REQUEST_TIMEOUT,
        std::time::Duration::from_secs(30),
    );
    let p1 = axum::serve(public, federation::public_router(n.clone()).layer(timeout));
    let p2 = axum::serve(private, private_router(n.clone()).layer(timeout));
    tokio::select! {
        r = p1 => r?,
        r = p2 => r?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Config;

    fn cfg() -> Config {
        Config {
            handle: "a@example.com".into(),
            url: "https://example.com".into(),
            public_listen: "0.0.0.0:8080".into(),
            private_listen: "127.0.0.1:8081".into(),
            insecure_dev: false,
            webhook_url: None,
            notify_url: None,
            notify_messages: true,
            webhook_secret: None,
            history_days: super::DEFAULT_HISTORY_DAYS,
            private_hosts: vec![],
        }
    }

    #[test]
    fn an_unfinished_init_is_explained() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("n");
        super::init(&d, &cfg()).unwrap();
        // As if init had stopped before writing config.json.
        std::fs::remove_file(d.join("config.json")).unwrap();
        let e = super::init(&d, &cfg()).unwrap_err().to_string();
        assert!(e.contains("didn't finish"), "{e}");
    }

    #[test]
    fn config_validation() {
        assert!(cfg().validate().is_ok());
        let bad = [
            Config {
                notify_url: Some("ntfy.sh/topic".into()),
                ..cfg()
            },
            Config {
                webhook_url: Some("file:///etc/passwd".into()),
                ..cfg()
            },
            Config {
                private_listen: "localhost".into(),
                ..cfg()
            },
            Config {
                handle: "no-at-sign".into(),
                ..cfg()
            },
        ];
        for c in bad {
            assert!(c.validate().is_err(), "{c:?} must be rejected");
        }
    }
}
