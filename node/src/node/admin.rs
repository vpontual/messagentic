//! The person's private API: invites, connection requests, outgoing approvals, tokens.

use super::federation::{CONNECT_TAG, connect_transcript, decode_invite_fragment};
use super::{ACCEPT_TTL, CLAIM_TTL, INVITE_TTL, Invite, Shared, audit, auth, token_hash};
use crate::envelope::Envelope;
use crate::identity;
use crate::util::{Error, LockExt, b64d, b64e, now, random_bytes, split_handle};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use ed25519_dalek::SigningKey;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

/// Largest response body this node reads from a peer's connect/welcome endpoints.
const MAX_PEER_RESPONSE: usize = 4 * 1024;

/// Create a one-time invite. The link carries an Ed25519 seed; this node keeps only
/// its public key, so the database alone can't be used to accept the invite (SPEC §4).
pub(super) async fn invite(State(n): State<Shared>, h: HeaderMap) -> Result<Json<Value>, Error> {
    auth(&n, &h, "admin")?;
    super::require_recovery_key_exported(&n)?;
    let id = crate::util::new_id(16);
    let seed = identity::new_seed();
    let invite_key = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let exp = now() + INVITE_TTL;
    let db = n.db.locked();
    db.execute(
        "INSERT INTO invites (id, invite_key, exp) VALUES (?1,?2,?3)",
        params![id, invite_key.to_vec(), exp],
    )?;
    let inv = Invite {
        v: 1,
        h: n.cfg.handle.clone(),
        id: id.clone(),
        s: b64e(&seed),
        f: n.identity_did.clone(),
        exp,
    };
    let fragment = b64e(&serde_json::to_vec(&inv).map_err(Error::internal)?);
    let url = format!("{}/invite#{fragment}", n.cfg.url.trim_end_matches('/'));
    audit(&db, "invite_created", &id);
    Ok(Json(json!({ "invite": url, "expires": exp })))
}

#[derive(Deserialize)]
pub(super) struct AcceptReq {
    invite: String,
}

/// Parse an invite link. The link's host must be the inviter's host, so a link that
/// looks like it points at one site can't connect you to someone else.
fn parse_invite(link: &str) -> Result<Invite, Error> {
    let (base, frag) = link.split_once('#').ok_or(Error::bad("bad_invite"))?;
    let inv = decode_invite_fragment(frag)?;
    if inv.exp < now() {
        return Err(Error::bad("invite_expired"));
    }
    let link = reqwest::Url::parse(base).map_err(|_| Error::bad("bad_invite"))?;
    let (_, inviter_host) = split_handle(&inv.h)?;
    // Compare host and effective port, so `https://x.com` matches a handle at `x.com:443`.
    let inviter =
        reqwest::Url::parse(&format!("{}://{inviter_host}", link.scheme())).map_err(|_| Error::bad("bad_invite"))?;
    let same_host = link
        .host_str()
        .zip(inviter.host_str())
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
    if !same_host || link.port_or_known_default() != inviter.port_or_known_default() {
        return Err(Error::forbidden("invite_host_mismatch"));
    }
    Ok(inv)
}

pub(super) async fn accept(
    State(n): State<Shared>,
    h: HeaderMap,
    Json(r): Json<AcceptReq>,
) -> Result<Json<Value>, Error> {
    auth(&n, &h, "admin")?;
    super::require_recovery_key_exported(&n)?;
    let inv = parse_invite(&r.invite)?;
    let peer = n.discover(&inv.h, Some(&inv.f)).await?;
    {
        let db = n.db.locked();
        // An unconfirmed connection (the inviter may never have got our ack) doesn't block a
        // new invite from them; it's replaced when their Welcome arrives.
        let connected: bool = db.query_row(
            "SELECT EXISTS (SELECT 1 FROM connections WHERE (identity = ?1 OR handle = ?2) AND confirmed = 1)",
            params![peer.identity, peer.handle],
            |x| x.get(0),
        )?;
        if connected {
            return Err(Error::new(StatusCode::CONFLICT, "already_connected"));
        }
    }
    let kp = n.mls.locked().key_package()?;
    let seed: [u8; 32] = b64d(&inv.s)?.try_into().map_err(|_| Error::bad("bad_invite"))?;
    let sig = identity::sign(
        &SigningKey::from_bytes(&seed),
        CONNECT_TAG,
        &connect_transcript(&inv.id, &n.cfg.handle, &kp),
    );
    n.db.locked().execute(
        "INSERT OR REPLACE INTO accepts (identity, handle, url, node_key, created, recovery, expires) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![peer.identity, peer.handle, peer.url, peer.node_key, now(), peer.recovery, now() + ACCEPT_TTL],
    )?;
    let node_sig = identity::sign(
        &n.node_key,
        super::federation::CONNECT_NODE_TAG,
        &super::federation::connect_node_statement(&inv.f, &inv.id, &kp),
    );
    let body = json!({
        "v": 1, "invite": inv.id, "handle": n.cfg.handle, "key_package": b64e(&kp),
        "sig": b64e(&sig), "node_sig": b64e(&node_sig),
    });
    let url = format!("{}/messagentic/v1/connect", peer.url);
    let sent = async {
        let resp = n
            .out
            .client_for(&url)
            .await?
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|_| Error::bad("connect_failed"))?;
        let status = resp.status();
        let detail: Value =
            serde_json::from_slice(&crate::net::read_limited(resp, MAX_PEER_RESPONSE).await?).unwrap_or(json!({}));
        Ok::<_, Error>((status, detail))
    }
    .await;
    match sent {
        Ok((StatusCode::ACCEPTED, _)) => {}
        other => {
            n.db.locked()
                .execute("DELETE FROM accepts WHERE identity = ?1", [&peer.identity])?;
            let reason = match other {
                Ok((_, d)) => d["error"].as_str().unwrap_or("unknown").to_string(),
                Err(e) => e.code,
            };
            return Err(Error::bad(&format!("connect_refused:{reason}")));
        }
    }
    audit(
        &n.db.locked(),
        "invite_accepted",
        &format!("{} ({})", peer.handle, peer.identity),
    );
    Ok(Json(
        json!({ "status": "waiting_for_approval", "peer": peer.handle, "identity": peer.identity }),
    ))
}

pub(super) async fn requests(State(n): State<Shared>, h: HeaderMap) -> Result<Json<Value>, Error> {
    auth(&n, &h, "approver")?;
    let db = n.db.locked();
    db.execute(
        "UPDATE requests SET state = 'expired' WHERE state = 'pending' AND created < ?1",
        [now() - ACCEPT_TTL],
    )?;
    let mut st = db.prepare(&format!(
        "SELECT id, handle, identity, created FROM requests WHERE {} ORDER BY created",
        "(state = 'pending' OR (state = 'approving' AND claimed < ?1))"
    ))?;
    let rows: Vec<Value> = st
        .query_map([now() - CLAIM_TTL], |x| Ok(json!({"id": x.get::<_, String>(0)?, "handle": x.get::<_, String>(1)?, "identity": x.get::<_, String>(2)?, "created": x.get::<_, i64>(3)?})))?
        .collect::<Result<_, _>>()?;
    Ok(Json(json!({ "requests": rows })))
}

/// An incoming connection request as stored.
struct PendingRequest {
    handle: String,
    identity: String,
    url: String,
    node_key: Vec<u8>,
    key_package: Vec<u8>,
    recovery: String,
}

pub(super) async fn request_approve(
    State(n): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, Error> {
    auth(&n, &h, "approver")?;
    super::require_recovery_key_exported(&n)?;
    // Claim the request first, so two concurrent approvals can't both create a group.
    let row = {
        let db = n.db.locked();
        // A claim older than CLAIM_TTL was abandoned (crash, dropped request) and may be retaken.
        let claimed = db.execute(
            "UPDATE requests SET state = 'approving', claimed = ?3 WHERE id = ?1 AND created > ?2
               AND (state = 'pending' OR (state = 'approving' AND claimed < ?4))",
            params![id, now() - ACCEPT_TTL, now(), now() - CLAIM_TTL],
        )?;
        if claimed != 1 {
            return Err(Error::not_found("no_request"));
        }
        db.query_row(
            "SELECT handle, identity, url, node_key, key_package, recovery FROM requests WHERE id = ?1",
            [&id],
            |x| {
                Ok(PendingRequest {
                    handle: x.get(0)?,
                    identity: x.get(1)?,
                    url: x.get(2)?,
                    node_key: x.get(3)?,
                    key_package: x.get(4)?,
                    recovery: x.get(5)?,
                })
            },
        )?
    };
    let result = approve_claimed(&n, &id, row).await;
    if result.is_err() {
        // Back to pending unless approve_claimed already set a terminal state.
        n.db.locked().execute(
            "UPDATE requests SET state = 'pending' WHERE id = ?1 AND state = 'approving'",
            [&id],
        )?;
    }
    result
}

async fn approve_claimed(n: &Shared, request_id: &str, req: PendingRequest) -> Result<Json<Value>, Error> {
    let PendingRequest {
        handle,
        identity: ident,
        url,
        node_key,
        key_package,
        recovery,
    } = req;
    {
        let db = n.db.locked();
        let connected: bool = db.query_row(
            "SELECT EXISTS (SELECT 1 FROM connections WHERE identity = ?1 OR handle = ?2)",
            params![ident, handle],
            |x| x.get(0),
        )?;
        if connected {
            return Err(Error::new(StatusCode::CONFLICT, "already_connected"));
        }
    }
    // Re-check the peer's current discovery doc before committing to the group.
    let peer = n.discover(&handle, Some(&ident)).await?;
    if peer.node_key != node_key || peer.recovery != recovery {
        return Err(Error::forbidden("peer_key_changed"));
    }
    let crate::mls::NewGroup {
        group_id: gid,
        welcome,
        epoch_authenticator,
    } = {
        let mls = n.mls.locked();
        let (kp, _) = mls.validate_key_package(&key_package)?;
        mls.create_group_with(kp)?
    };
    if !super::send_welcome(n, &peer, &welcome).await {
        // The peer may still have joined if only its response was lost; it can't use the
        // group without us, and a fresh invite starts over cleanly.
        let _ = n.mls.locked().delete_group(&gid);
        return Err(Error::bad("welcome_not_accepted"));
    }
    // The peer has joined. From here the request ends in a terminal state either way.
    let safety = identity::safety_code(&epoch_authenticator);
    let mut db = n.db.locked();
    let tx = db.transaction()?;
    let inserted = tx.execute(
        "INSERT OR IGNORE INTO connections (group_id, handle, identity, url, node_key, safety, created, recovery) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![gid, handle, ident, url, node_key, safety, now(), recovery],
    )?;
    let state = if inserted == 1 { "approved" } else { "failed" };
    tx.execute(
        "UPDATE requests SET state = ?2 WHERE id = ?1",
        params![request_id, state],
    )?;
    tx.commit()?;
    if inserted != 1 {
        drop(db);
        let _ = n.mls.locked().delete_group(&gid);
        return Err(Error::new(StatusCode::CONFLICT, "already_connected"));
    }
    audit(&db, "connected", &format!("{handle} safety {safety}"));
    Ok(Json(
        json!({ "status": "connected", "peer": handle, "safety_code": safety }),
    ))
}

pub(super) async fn request_reject(
    State(n): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, Error> {
    auth(&n, &h, "approver")?;
    let db = n.db.locked();
    let c = db.execute(
        "UPDATE requests SET state = 'rejected' WHERE id = ?1
           AND (state = 'pending' OR (state = 'approving' AND claimed < ?2))",
        params![id, now() - CLAIM_TTL],
    )?;
    if c == 0 {
        return Err(Error::not_found("no_request"));
    }
    audit(&db, "request_rejected", &id);
    Ok(Json(json!({ "status": "rejected" })))
}

pub(super) async fn connections(State(n): State<Shared>, h: HeaderMap) -> Result<Json<Value>, Error> {
    auth(&n, &h, "approver")?;
    let db = n.db.locked();
    let mut st =
        db.prepare("SELECT handle, identity, safety, inbound, created, outbound FROM connections ORDER BY created")?;
    let rows: Vec<Value> = st
        .query_map([], |x| {
            Ok(json!({"handle": x.get::<_, String>(0)?, "identity": x.get::<_, String>(1)?, "safety_code": x.get::<_, String>(2)?,
                      "inbound": serde_json::from_str::<Value>(&x.get::<_, String>(3)?).unwrap_or(Value::Null), "created": x.get::<_, i64>(4)?,
                      "outbound": x.get::<_, String>(5)?}))
        })?
        .collect::<Result<_, _>>()?;
    Ok(Json(json!({ "connections": rows })))
}

pub(super) async fn approvals(State(n): State<Shared>, h: HeaderMap) -> Result<Json<Value>, Error> {
    super::auth_any(&n, &h, &["approver", "sends"])?;
    let db = n.db.locked();
    let mut st = db.prepare(
        "SELECT id, handle, envelope, requested_by, created FROM approvals
         WHERE state = 'pending' AND json_extract(envelope, '$.expires') > CAST(strftime('%s', 'now') AS INTEGER) ORDER BY created, rowid",
    )?;
    let rows: Vec<Value> = st
        .query_map([], |x| {
            Ok(json!({"id": x.get::<_, String>(0)?, "to": x.get::<_, String>(1)?,
                      "envelope": serde_json::from_str::<Value>(&x.get::<_, String>(2)?).unwrap_or(Value::Null),
                      "requested_by": x.get::<_, String>(3)?, "created": x.get::<_, i64>(4)?}))
        })?
        .collect::<Result<_, _>>()?;
    Ok(Json(json!({ "approvals": rows })))
}

pub(super) async fn approval_approve(
    State(n): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, Error> {
    let who = super::auth_any(&n, &h, &["approver", "sends"])?;
    let row: Option<(Vec<u8>, String, String)> = n
        .db
        .locked()
        .query_row(
            "SELECT a.group_id, a.envelope, c.url FROM approvals a JOIN connections c ON c.group_id = a.group_id WHERE a.id = ?1 AND a.state = 'pending'",
            [&id],
            |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?)),
        )
        .optional()?;
    let Some((gid, env_json, url)) = row else {
        return Err(Error::not_found("no_approval"));
    };
    let env: Envelope = serde_json::from_str(&env_json).map_err(Error::internal)?;
    if env.expires <= now() {
        return Err(Error::bad("expired"));
    }
    // Claim it atomically: a concurrent approve or reject (phone and CLI at once) can't also
    // win, so a rejected message is never sent and nothing is queued twice.
    let mut db = n.db.locked();
    let tx = db.transaction()?;
    if tx.execute(
        "UPDATE approvals SET state = 'approved' WHERE id = ?1 AND state = 'pending'",
        [&id],
    )? != 1
    {
        return Err(Error::not_found("no_approval"));
    }
    let expires = super::questions::prepare(&tx, &gid, &env, true)?;
    super::enqueue(&tx, &gid, &url, super::Outgoing::App(&env_json), expires)?;
    tx.commit()?;
    audit(&db, "send_approved", &format!("{} id {} by {}", env.kind, env.id, who));
    Ok(Json(json!({ "status": "queued" })))
}

pub(super) async fn approval_reject(
    State(n): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, Error> {
    let who = super::auth_any(&n, &h, &["approver", "sends"])?;
    let db = n.db.locked();
    let c = db.execute(
        "UPDATE approvals SET state = 'rejected' WHERE id = ?1 AND state = 'pending'",
        [&id],
    )?;
    if c == 0 {
        return Err(Error::not_found("no_approval"));
    }
    audit(&db, "send_rejected", &format!("{id} by {who}"));
    Ok(Json(json!({ "status": "rejected" })))
}

#[derive(Deserialize)]
pub(super) struct TokenReq {
    name: String,
    scope: String,
}

pub(super) async fn create_token(
    State(n): State<Shared>,
    h: HeaderMap,
    Json(r): Json<TokenReq>,
) -> Result<Json<Value>, Error> {
    auth(&n, &h, "admin")?;
    if !["agent", "sends"].contains(&r.scope.as_str()) || r.name.is_empty() || r.name.len() > 64 {
        return Err(Error::bad("bad_token_request"));
    }
    let tok = b64e(&random_bytes(32));
    let db = n.db.locked();
    db.execute(
        "INSERT INTO tokens (hash, name, scope, created) VALUES (?1,?2,?3,?4)",
        params![token_hash(&tok), r.name, r.scope, now()],
    )?;
    audit(&db, "token_created", &format!("{} ({})", r.name, r.scope));
    Ok(Json(json!({ "token": tok, "name": r.name, "scope": r.scope })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PolicyReq {
    handle: String,
    inbound: Vec<String>,
}

/// Set which message types a contact may deliver (inbound policy).
pub(super) async fn set_policy(
    State(n): State<Shared>,
    h: HeaderMap,
    Json(r): Json<PolicyReq>,
) -> Result<Json<Value>, Error> {
    auth(&n, &h, "admin")?;
    if r.inbound.iter().any(|t| !crate::envelope::TYPES.contains(&t.as_str())) {
        return Err(Error::bad("unknown_type"));
    }
    let db = n.db.locked();
    let inbound = serde_json::to_string(&r.inbound).map_err(Error::internal)?;
    let c = db.execute(
        "UPDATE connections SET inbound = ?1 WHERE handle = ?2",
        params![inbound, r.handle],
    )?;
    if c == 0 {
        return Err(Error::not_found("not_connected"));
    }
    audit(&db, "policy_set", &format!("{} inbound {}", r.handle, inbound));
    Ok(Json(json!({ "status": "ok", "inbound": r.inbound })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OutboundReq {
    handle: String,
    mode: String,
}

/// Whether messages to a contact wait for approval ("approve") or go out as soon as an agent
/// asks ("auto"). Turning approval off needs the admin token; the phone's approver session
/// can only turn it back on.
pub(super) async fn set_outbound(
    State(n): State<Shared>,
    h: HeaderMap,
    Json(r): Json<OutboundReq>,
) -> Result<Json<Value>, Error> {
    match r.mode.as_str() {
        "auto" => drop(auth(&n, &h, "admin")?),
        "approve" => drop(auth(&n, &h, "approver")?),
        _ => return Err(Error::bad("bad_mode")),
    }
    let db = n.db.locked();
    let c = db.execute(
        "UPDATE connections SET outbound = ?1 WHERE handle = ?2",
        params![r.mode, r.handle],
    )?;
    if c == 0 {
        return Err(Error::not_found("not_connected"));
    }
    audit(&db, "outbound_set", &format!("{} {}", r.handle, r.mode));
    Ok(Json(json!({ "status": "ok", "handle": r.handle, "mode": r.mode })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DisconnectReq {
    handle: String,
}

/// End a connection: its MLS group is deleted and nothing more is accepted from it.
/// The other side learns this when its next delivery is refused.
pub(super) async fn disconnect(
    State(n): State<Shared>,
    h: HeaderMap,
    Json(r): Json<DisconnectReq>,
) -> Result<Json<Value>, Error> {
    auth(&n, &h, "admin")?;
    let gid: Option<Vec<u8>> =
        n.db.locked()
            .query_row("SELECT group_id FROM connections WHERE handle = ?1", [&r.handle], |x| {
                x.get(0)
            })
            .optional()?;
    let Some(gid) = gid else {
        return Err(Error::not_found("not_connected"));
    };
    {
        let mut db = n.db.locked();
        let tx = db.transaction()?;
        tx.execute("DELETE FROM connections WHERE group_id = ?1", [&gid])?;
        tx.execute("DELETE FROM outbox WHERE group_id = ?1", [&gid])?;
        tx.execute(
            "UPDATE approvals SET state = 'cancelled' WHERE group_id = ?1 AND state = 'pending'",
            [&gid],
        )?;
        // Approved or automatic sends that had not gone out will never go now: say so, not "sending".
        tx.execute(
            "UPDATE approvals SET delivery = 'failed' WHERE group_id = ?1 AND state IN ('approved', 'auto') AND delivery = ''",
            [&gid],
        )?;
        tx.commit()?;
    }
    n.mls.locked().delete_group(&gid)?;
    audit(&n.db.locked(), "disconnected", &r.handle);
    Ok(Json(json!({ "status": "disconnected", "handle": r.handle })))
}

/// Every message in both directions, newest last, for the owner's read-only conversation
/// view (kept for the node's `history_days`). Outgoing messages carry their approval and delivery state;
/// incoming ones say whether an agent has read them.
pub(super) async fn history(State(n): State<Shared>, h: HeaderMap) -> Result<Json<Value>, Error> {
    auth(&n, &h, "approver")?;
    let db = n.db.locked();
    let mut out: Vec<(i64, Value)> = Vec::new();
    let mut st = db.prepare(
        "SELECT id, handle, envelope, requested_by, created, state, delivery, delivered_at, rowid AS n
         FROM approvals WHERE state = 'pending'
         UNION ALL
         SELECT * FROM (SELECT id, handle, envelope, requested_by, created, state, delivery, delivered_at, rowid AS n
           FROM approvals WHERE state != 'pending' ORDER BY created DESC, rowid DESC LIMIT 500)
         ORDER BY created, n",
    )?;
    for row in st.query_map([], |x| {
        Ok((
            x.get::<_, String>(0)?,
            x.get::<_, String>(1)?,
            x.get::<_, String>(2)?,
            x.get::<_, String>(3)?,
            x.get::<_, i64>(4)?,
            x.get::<_, String>(5)?,
            x.get::<_, String>(6)?,
            x.get::<_, i64>(7)?,
        ))
    })? {
        let (id, handle, env, by, at, state, delivery, delivered_at) = row?;
        let env: Value = serde_json::from_str(&env).unwrap_or(Value::Null);
        out.push((
            at,
            json!({ "dir": "out", "id": id, "message_id": env["id"], "handle": handle, "type": env["type"], "body": env["body"],
                    "at": at, "requested_by": by, "state": state, "delivery": delivery,
                    "delivered_at": delivered_at, "expires": env["expires"] }),
        ));
    }
    let mut st = db.prepare(
        "SELECT id, handle, type, body, received, acked, env_id, webhook_done FROM
         (SELECT * FROM received ORDER BY received DESC, id DESC LIMIT 500) ORDER BY received, id",
    )?;
    for row in st.query_map([], |x| {
        Ok((
            x.get::<_, i64>(0)?,
            x.get::<_, String>(1)?,
            x.get::<_, String>(2)?,
            x.get::<_, String>(3)?,
            x.get::<_, i64>(4)?,
            x.get::<_, i64>(5)?,
            x.get::<_, String>(6)?,
            x.get::<_, i64>(7)?,
        ))
    })? {
        let (id, handle, kind, body, at, acked, env_id, pushed) = row?;
        let body = serde_json::from_str::<Value>(&body).unwrap_or(Value::Null);
        // Wording that reads like instructions to an agent is flagged for the owner too (content.rs).
        let warning = crate::content::instruction_like(&body).then_some(crate::content::INSTRUCTION_WARNING);
        out.push((
            at,
            json!({ "dir": "in", "id": id.to_string(), "message_id": env_id, "handle": handle, "type": kind,
                    "body": body, "at": at, "read_by_agent": acked != 0, "pushed": pushed == 1, "push_parked": pushed == 2, "warning": warning }),
        ));
    }
    // Stable, so messages from the same second (the parts of a long note) keep their order.
    out.sort_by_key(|(at, _)| *at);
    Ok(Json(
        json!({ "history_days": n.cfg.history_days, "messages": out.into_iter().map(|(_, v)| v).collect::<Vec<_>>() }),
    ))
}

#[cfg(test)]
mod tests {
    use super::parse_invite;
    use crate::node::Invite;
    use crate::util::{b64e, now};

    fn link(base: &str, handle: &str) -> String {
        let inv = Invite {
            v: 1,
            h: handle.into(),
            id: "x".into(),
            s: b64e(&[7u8; 32]),
            f: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into(),
            exp: now() + 60,
        };
        format!("{base}/invite#{}", b64e(&serde_json::to_vec(&inv).unwrap()))
    }

    #[test]
    fn invite_host_must_match_handle() {
        assert!(parse_invite(&link("https://n.example.com", "a@n.example.com")).is_ok());
        assert!(parse_invite(&link("https://n.example.com:443", "a@n.example.com")).is_ok());
        assert!(parse_invite(&link("https://n.example.com", "a@n.example.com:443")).is_ok());
        assert!(parse_invite(&link("https://N.Example.com", "a@n.example.com")).is_ok());
        assert!(parse_invite(&link("https://evil.example.net", "a@n.example.com")).is_err());
        assert!(parse_invite(&link("https://n.example.com:8443", "a@n.example.com")).is_err());
    }
}
