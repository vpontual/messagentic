//! The public API that other nodes call: discovery, connect, welcome, deliver.

use super::{DiscoveryDoc, Invite, MAX_BODY, Shared, audit};
use crate::envelope::Envelope;
use crate::identity;
use crate::util::{Error, LockExt, b64d, b64e, now};
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const CONNECT_TAG: &str = "messagentic/v1/connect";
pub const CONNECT_NODE_TAG: &str = "messagentic/v1/connect-node";

/// What the acceptor's node key signs when it asks to connect.
pub(crate) fn connect_node_statement(inviter_identity: &str, invite_id: &str, key_package: &[u8]) -> Vec<u8> {
    let mut v = inviter_identity.as_bytes().to_vec();
    v.push(0);
    v.extend_from_slice(invite_id.as_bytes());
    v.push(0);
    v.extend_from_slice(key_package);
    v
}
pub const WELCOME_TAG: &str = "messagentic/v1/welcome";
pub const WELCOME_ACK_TAG: &str = "messagentic/v1/welcome-ack";
pub const EPOCH_TAG: &str = "messagentic/v1/epoch";

/// What a node signs when it refuses a commit: the group, its epoch, the error, and which
/// message it refused. Bound to the message, so a proof harvested by sending junk says
/// nothing about anyone else's commit.
pub(crate) fn epoch_statement(group_id: &[u8], epoch: u64, error: &str, message_digest: &[u8]) -> Vec<u8> {
    let mut v = group_id.to_vec();
    v.push(0);
    v.extend_from_slice(&epoch.to_be_bytes());
    v.push(0);
    v.extend_from_slice(error.as_bytes());
    v.push(0);
    v.extend_from_slice(message_digest);
    v
}
/// Failed delivery attempts allowed per connection per day, as a multiple of its message
/// quota. Bounds the decryption work a contact (or anyone who learns a group id) can cause.
const FAILURES_PER_QUOTA: i64 = 4;

/// The bytes an acceptor signs with the invite key (SPEC §5).
pub(crate) fn connect_transcript(invite_id: &str, handle: &str, key_package: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    for part in [invite_id.as_bytes(), handle.as_bytes()] {
        v.extend_from_slice(part);
        v.push(0);
    }
    v.extend_from_slice(key_package);
    v
}

/// Public endpoints that act only for existing contacts answer every refusal the same way,
/// so a stranger can't learn who is connected, which invites are pending, or who recovered.
/// Rate limits (429) and server errors pass through.
async fn uniform(
    f: impl std::future::Future<Output = Result<(StatusCode, Json<Value>), Error>> + Send + 'static,
) -> Result<(StatusCode, Json<Value>), Error> {
    let started = tokio::time::Instant::now();
    match detached(f).await {
        Err(e) if e.status.is_client_error() && e.status != StatusCode::TOO_MANY_REQUESTS => {
            tracing::debug!("refused: {}", e.code);
            // Every refusal takes at least this long, so its timing doesn't tell a contact
            // from a stranger either.
            tokio::time::sleep_until(started + REFUSAL_FLOOR).await;
            Err(Error::forbidden("refused"))
        }
        other => other,
    }
}

/// How long a refusal on a contact-only endpoint takes, at least.
const REFUSAL_FLOOR: std::time::Duration = std::time::Duration::from_millis(100);

/// Run a handler to completion even if the request is dropped (a client disconnects or the
/// request timeout fires): handlers that talk to a contact and then record the result
/// must not stop halfway.
pub(super) async fn detached<T: Send + 'static>(
    f: impl std::future::Future<Output = Result<T, Error>> + Send + 'static,
) -> Result<T, Error> {
    tokio::spawn(f).await.map_err(Error::internal)?
}

pub fn public_router(node: Shared) -> Router {
    Router::new()
        .route("/.well-known/messagentic", get(well_known))
        .route("/messagentic/v1/connect", post(connect))
        .route("/messagentic/v1/welcome", post(|s, b| uniform(welcome(s, b))))
        .route("/messagentic/v1/deliver", post(deliver))
        .route(
            "/messagentic/v1/rotate",
            post(|s, b| uniform(super::rotation::receive(s, b))),
        )
        .route(
            "/messagentic/v1/rotation-resend",
            post(|s, b| uniform(super::rotation::resend(s, b))),
        )
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
        .with_state(node)
}

async fn well_known(State(n): State<Shared>) -> Json<DiscoveryDoc> {
    Json(DiscoveryDoc {
        v: 1,
        identity: n.identity_did.clone(),
        cert: n.cert(),
        rotations: n.record.rotations.clone(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectReq {
    v: u32,
    invite: String,
    handle: String,
    key_package: String,
    sig: String,
    /// The acceptor's node key over (inviter identity, invite id, KeyPackage): the acceptor
    /// itself asks to connect to this inviter, so a relayed KeyPackage can't be passed off.
    node_sig: String,
}

async fn connect(State(n): State<Shared>, Json(r): Json<ConnectReq>) -> Result<(StatusCode, Json<Value>), Error> {
    if r.v != 1 {
        return Err(Error::bad("bad_version"));
    }
    let kp_bytes = b64d(&r.key_package)?;
    // 1. The invite exists, is unused and unexpired, and the request is signed with its key.
    //    The node stores only the invite's public key, so its database can't forge this.
    let invite_key: Vec<u8> = {
        let db = n.db.locked();
        let row: Option<(Vec<u8>, i64, i64)> = db
            .query_row(
                "SELECT invite_key, exp, used FROM invites WHERE id = ?1",
                [&r.invite],
                |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?)),
            )
            .optional()?;
        match row {
            Some((k, exp, 0)) if exp >= now() => k,
            _ => return Err(Error::forbidden("invalid_invite")),
        }
    };
    let transcript = connect_transcript(&r.invite, &r.handle, &kp_bytes);
    if !identity::verify(&invite_key, CONNECT_TAG, &transcript, &b64d(&r.sig)?) {
        return Err(Error::forbidden("invalid_invite"));
    }
    // 2. The acceptor's discovery doc and KeyPackage must agree.
    let peer = n.discover(&r.handle, None).await?;
    let (_kp, leaf) = n.mls.locked().validate_key_package(&kp_bytes)?;
    if leaf.identity != peer.identity || leaf.signature_key != peer.node_key {
        return Err(Error::forbidden("key_package_mismatch"));
    }
    let binding = connect_node_statement(&n.identity_did, &r.invite, &kp_bytes);
    if !identity::verify(&peer.node_key, CONNECT_NODE_TAG, &binding, &b64d(&r.node_sig)?) {
        return Err(Error::forbidden("invalid_invite"));
    }
    // 3. Burn the invite and store a pending request, atomically.
    let id = crate::util::new_id(12);
    let mut db = n.db.locked();
    let tx = db.transaction()?;
    if tx.execute("UPDATE invites SET used = 1 WHERE id = ?1 AND used = 0", [&r.invite])? != 1 {
        return Err(Error::forbidden("invalid_invite"));
    }
    tx.execute(
        "INSERT INTO requests (id, handle, identity, url, node_key, key_package, created, recovery) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![id, peer.handle, peer.identity, peer.url, peer.node_key, kp_bytes, now(), peer.recovery],
    )?;
    tx.commit()?;
    audit(
        &db,
        "connect_request",
        &format!("{} ({}) via invite {}", peer.handle, peer.identity, r.invite),
    );
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "status": "pending", "request": id })),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WelcomeReq {
    v: u32,
    from: String,
    welcome: String,
    sig: String,
}

/// An accepted invite this node is waiting on.
struct PendingAccept {
    identity: String,
    url: String,
    node_key: Vec<u8>,
    recovery: String,
}

async fn welcome(State(n): State<Shared>, Json(r): Json<WelcomeReq>) -> Result<(StatusCode, Json<Value>), Error> {
    if r.v != 1 {
        return Err(Error::bad("bad_version"));
    }
    // Only accept a Welcome from someone whose invite we accepted recently.
    let pending =
        n.db.locked()
            .query_row(
                "SELECT identity, url, node_key, recovery FROM accepts WHERE handle = ?1 AND expires > ?2",
                params![r.from, now()],
                |x| {
                    Ok(PendingAccept {
                        identity: x.get(0)?,
                        url: x.get(1)?,
                        node_key: x.get(2)?,
                        recovery: x.get(3)?,
                    })
                },
            )
            .optional()?;
    let Some(PendingAccept {
        identity,
        url,
        node_key,
        recovery,
    }) = pending
    else {
        return Err(Error::forbidden("unexpected_welcome"));
    };
    let wbytes = b64d(&r.welcome)?;
    if !identity::verify(&node_key, WELCOME_TAG, &wbytes, &b64d(&r.sig)?) {
        return Err(Error::forbidden("bad_signature"));
    }
    let (gid, auth) = {
        let mls = n.mls.locked();
        let (gid, peer, auth) = mls.join(&wbytes)?;
        if peer.identity != identity || peer.signature_key != node_key {
            let _ = mls.delete_group(&gid);
            return Err(Error::forbidden("welcome_peer_mismatch"));
        }
        (gid, auth)
    };
    let safety = identity::safety_code(&auth);
    // Consume the pending accept and record the connection in one transaction. If another
    // Welcome won the race, or a connection already exists, drop this group.
    let recorded = {
        let mut db = n.db.locked();
        let tx = db.transaction()?;
        // A connection to them that was never confirmed (their side never got our ack, so
        // they don't have it) is replaced by this new one.
        let stale: Vec<Vec<u8>> = {
            let mut st =
                tx.prepare("SELECT group_id FROM connections WHERE (identity = ?1 OR handle = ?2) AND confirmed = 0")?;
            st.query_map(params![identity, r.from], |x| x.get(0))?
                .collect::<Result<_, _>>()?
        };
        for old in &stale {
            tx.execute("DELETE FROM connections WHERE group_id = ?1", [old])?;
        }
        let ok = tx.execute("DELETE FROM accepts WHERE identity = ?1", [&identity])? == 1
            && tx.execute(
                "INSERT OR IGNORE INTO connections (group_id, handle, identity, url, node_key, safety, created, recovery, confirmed) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,0)",
                params![gid, r.from, identity, url, node_key, safety, now(), recovery],
            )? == 1;
        if ok {
            tx.commit()?;
            for old in &stale {
                let _ = n.mls.locked().delete_group(old);
            }
        }
        ok
    };
    if !recorded {
        let _ = n.mls.locked().delete_group(&gid);
        return Err(Error::new(StatusCode::CONFLICT, "already_connected"));
    }
    audit(&n.db.locked(), "connected", &format!("{} safety {}", r.from, safety));
    // Signed acknowledgement: proves to the sender that we (not whoever answers for our
    // host name) joined.
    let ack = identity::sign(&n.node_key, WELCOME_ACK_TAG, &wbytes);
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "status": "connected", "ack": b64e(&ack) })),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeliverReq {
    v: u32,
    group: String,
    msg: String,
}

/// A connection as the delivery path needs it.
struct Contact {
    handle: String,
    identity: String,
    quota: i64,
    node_key: Vec<u8>,
}

async fn deliver(State(n): State<Shared>, Json(r): Json<DeliverReq>) -> Result<(StatusCode, Json<Value>), Error> {
    if r.v != 1 {
        return Err(Error::bad("bad_version"));
    }
    let gid = b64d(&r.group)?;
    let msg = b64d(&r.msg)?;
    let digest = Sha256::digest(&msg).to_vec();
    let day_ago = now() - 86400;
    // 1. Known connection, else nothing is stored.
    let contact =
        n.db.locked()
            .query_row(
                "SELECT handle, identity, inbound, quota_per_day, node_key FROM connections WHERE group_id = ?1",
                [&gid],
                |x| {
                    Ok(Contact {
                        handle: x.get(0)?,
                        identity: x.get(1)?,
                        quota: x.get(3)?,
                        node_key: x.get(4)?,
                    })
                },
            )
            .optional()?;
    let Some(contact) = contact else {
        return Err(Error::not_found("unknown_group"));
    };
    {
        let db = n.db.locked();
        // A resend of a message we already processed gets the original answer (idempotent).
        // MLS consumes the key on first decryption, so a resend can't be decrypted again.
        let previous: Option<(u16, String)> = db
            .query_row(
                "SELECT status, body FROM processed WHERE group_id = ?1 AND digest = ?2",
                params![gid, digest],
                |x| Ok((x.get(0)?, x.get(1)?)),
            )
            .optional()?;
        if let Some((status, body)) = previous {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::ACCEPTED);
            let body = serde_json::from_str(&body).unwrap_or_else(|_| json!({}));
            return Ok((status, Json(body)));
        }
        // 2. Rate limits. Failed attempts are capped to bound wasted decryption work; a
        //    sender's legitimate retries and successes don't count against it.
        let failures: i64 = db.query_row(
            "SELECT COUNT(*) FROM attempts WHERE group_id = ?1 AND ts > ?2 AND kind = 'auth'",
            params![gid, day_ago],
            |x| x.get(0),
        )?;
        if failures >= contact.quota * FAILURES_PER_QUOTA {
            super::audit_refusal(&db, &contact.handle, "rate_limited (too many failed attempts today)");
            return Err(Error::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
        }
    }
    // 3–4. An MLS message from the contact: application data, or a key update (§12).
    let peer = crate::mls::PeerLeaf {
        identity: contact.identity.clone(),
        signature_key: contact.node_key.clone(),
    };
    let processed = n.mls.locked().process(&gid, &msg, &peer);
    if processed.is_ok() {
        // Only the contact can produce a message that decrypts: they have this connection.
        super::confirm_connection(&n.db.locked(), &gid)?;
    }
    let plaintext = match processed {
        Ok(crate::mls::Incoming::App(p)) => p,
        Ok(crate::mls::Incoming::Commit) => {
            super::keys::record_contact_update(&n, &gid, &digest, &contact.handle)?;
            return Ok((StatusCode::ACCEPTED, Json(json!({ "status": "keys_updated" }))));
        }
        Err(e) if e.code == "behind_pending_commit" => {
            // The contact may be ahead (it probably applied our pending commit), but the hint
            // is unauthenticated, so it changes nothing here and isn't charged to the contact
            // (anyone who knows the group id could send one). We resend our commit, at most once
            // a minute; the contact's answer to that is signed and verifiable.
            super::keys::resend_commit_now(&n, &gid)?;
            return Err(e);
        }
        Err(e) => {
            super::audit_refusal(
                &n.db.locked(),
                &contact.handle,
                &format!("could not be read ({})", e.code),
            );
            let mut body = json!({ "error": e.code });
            // Only a refused *commit* gets our signed epoch, bound to the message we refused:
            // the sender can tell "already applied" from "refused" for its own commit.
            if crate::mls::is_commit(&msg)
                && let Ok(epoch) = n.mls.locked().epoch(&gid)
            {
                let statement = epoch_statement(&gid, epoch, &e.code, &digest);
                body["epoch"] = json!(epoch);
                body["epoch_sig"] = json!(b64e(&identity::sign(&n.node_key, EPOCH_TAG, &statement)));
            }
            return Ok((e.status, Json(body)));
        }
    };
    // The MLS key is now consumed. Steps 5–7 store the message and its outcome together.
    match accept_plaintext(&n, &gid, &digest, &contact, &contact.identity, &plaintext) {
        Ok(status) => Ok((StatusCode::ACCEPTED, Json(json!({ "status": status })))),
        Err(e) if e.status.is_client_error() => {
            // A definite rejection: remember it so a resend gets the same answer.
            // A quota refusal consumes the MLS key too, but isn't a bad message.
            if e.status != StatusCode::TOO_MANY_REQUESTS {
                record_failure(&n, &gid)?;
                super::audit_refusal(&n.db.locked(), &contact.handle, &format!("refused ({})", e.code));
            }
            n.db.locked().execute(
                "INSERT OR IGNORE INTO processed (group_id, digest, status, body, ts) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    gid,
                    digest,
                    e.status.as_u16(),
                    json!({ "error": e.code }).to_string(),
                    now()
                ],
            )?;
            Err(e)
        }
        // Server-side failures aren't cached: the sender retries later (an application
        // message is encrypted afresh on each attempt).
        Err(e) => Err(e),
    }
}

/// A message that decrypted and came from the contact, but was refused: counts toward the
/// contact's daily failure cap.
fn record_failure(n: &Shared, gid: &[u8]) -> Result<(), Error> {
    n.db.locked().execute(
        "INSERT INTO attempts (group_id, ts, kind) VALUES (?1, ?2, 'auth')",
        params![gid, now()],
    )?;
    Ok(())
}

/// Steps 5–7 of SPEC §6 after successful decryption: checks, then the message and the
/// processed record are stored in one transaction.
fn accept_plaintext(
    n: &Shared,
    gid: &[u8],
    digest: &[u8],
    c: &Contact,
    sender: &str,
    plaintext: &[u8],
) -> Result<&'static str, Error> {
    if sender != c.identity {
        return Err(Error::forbidden("sender_mismatch"));
    }
    let env: Envelope = serde_json::from_slice(plaintext).map_err(|_| Error::bad("bad_envelope"))?;
    env.check_received(&c.identity, &n.identity_did, now())?;
    let mut db = n.db.locked();
    let tx = db.transaction()?;
    // Re-read consent under the insert lock after MLS processing. A
    // disconnect wins over a stale connection snapshot.
    let (inbound, quota): (String, i64) = tx
        .query_row(
            "SELECT inbound,quota_per_day FROM connections WHERE group_id=?1 AND identity=?2",
            params![gid, c.identity],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or(Error::forbidden("not_connected"))?;
    let fresh = tx.execute(
        "INSERT OR IGNORE INTO seen (group_id, msg_id, expires) VALUES (?1, ?2, ?3)",
        params![gid, env.id, env.expires + crate::envelope::SKEW],
    )? == 1;
    let status = if fresh { "delivered" } else { "duplicate" };
    if fresh {
        // Re-encryption on a retry changes the ciphertext. A duplicate
        // still gets its receipt, even at the daily limit.
        let allowed: Vec<String> = serde_json::from_str(&inbound).unwrap_or_default();
        if env.kind != "reply@1" && !allowed.contains(&env.kind) {
            return Err(Error::forbidden("type_not_allowed"));
        }
        let delivered: i64 = tx.query_row(
            "SELECT COUNT(*) FROM attempts WHERE group_id=?1 AND ts>?2 AND kind='delivered'",
            params![gid, now() - 86400],
            |r| r.get(0),
        )?;
        if delivered >= quota {
            return Err(Error::new(StatusCode::TOO_MANY_REQUESTS, "quota_exceeded"));
        }
        let context = match env.kind.as_str() {
            "reply@1" => super::questions::check_answer(&tx, "out", gid, &env.body, now(), true)?.to_string(),
            "request@1" => {
                if super::questions::deadline(&env.body, env.sent)? <= now() {
                    return Err(Error::forbidden("question_closed"));
                }
                super::questions::record(&tx, &env.id, "in", gid, &env.body, env.sent)?;
                String::new()
            }
            _ => String::new(),
        };
        tx.execute(
            "INSERT INTO received (group_id, handle, type, body, received, env_id, context) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![gid, c.handle, env.kind, env.body.to_string(), now(), env.id, context],
        )?;
        tx.execute(
            "INSERT INTO attempts (group_id, ts, kind) VALUES (?1, ?2, 'delivered')",
            params![gid, now()],
        )?;
    }
    tx.execute(
        "INSERT OR IGNORE INTO processed (group_id, digest, status, body, ts) VALUES (?1, ?2, 202, ?3, ?4)",
        params![gid, digest, json!({ "status": "duplicate" }).to_string(), now()],
    )?;
    tx.commit()?;
    if fresh {
        audit(&db, "delivered", &format!("{} from {}", env.kind, c.handle));
    }
    Ok(status)
}

/// Decode the fragment of an invite URL (SPEC §4). Does not check expiry.
pub fn decode_invite_fragment(fragment: &str) -> Result<Invite, Error> {
    let inv: Invite = serde_json::from_slice(&b64d(fragment)?).map_err(|_| Error::bad("bad_invite"))?;
    if inv.v != 1 {
        return Err(Error::bad("bad_invite"));
    }
    crate::util::split_handle(&inv.h)?;
    crate::identity::public_from_did(&inv.f)?;
    if b64d(&inv.s)?.len() != 32 {
        return Err(Error::bad("bad_invite"));
    }
    Ok(inv)
}
