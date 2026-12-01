//! Tokens: listing and revoking them, and the phone sign-in flow.
//!
//! Scopes: `admin` (the owner's CLI: everything), `approver` (the approval page: list and
//! approve or reject queued sends and connection requests, nothing else), `agent` (contacts,
//! send requests, received messages) and `ui-code` (a one-time sign-in code, good only for
//! exchanging into an `approver` session).

use super::{Shared, audit, auth, token_hash};
use crate::util::{Error, LockExt, b64e, now, random_bytes};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{Value, json};

/// A sign-in code is short-lived: it's only the bridge from a printed link to a session.
pub const UI_CODE_TTL: i64 = 600;
/// Lifetime of an approval-page session.
pub const UI_SESSION_TTL: i64 = 30 * 86400;

/// Public, short identifier for a token (derived from its hash; reveals nothing).
fn token_id(hash: &[u8]) -> String {
    b64e(&hash[..9])
}

fn bearer(h: &HeaderMap) -> Option<&str> {
    h.get("authorization")?.to_str().ok()?.strip_prefix("Bearer ")
}

/// Create a one-time sign-in code for the approval page (admin only).
pub(super) async fn ui_code(State(n): State<Shared>, h: HeaderMap) -> Result<Json<Value>, Error> {
    auth(&n, &h, "admin")?;
    let code = b64e(&random_bytes(32));
    let expires = now() + UI_CODE_TTL;
    n.db.locked().execute(
        "INSERT INTO tokens (hash, name, scope, created, expires) VALUES (?1, 'sign-in code', 'ui-code', ?2, ?3)",
        params![token_hash(&code), now(), expires],
    )?;
    Ok(Json(json!({ "code": code, "expires": expires })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExchangeReq {
    code: String,
}

/// Exchange a sign-in code for an approver session. The code works once.
pub(super) async fn ui_session(
    State(n): State<Shared>,
    h: HeaderMap,
    Json(r): Json<ExchangeReq>,
) -> Result<Json<Value>, Error> {
    super::refuse_proxied(&h)?;
    let mut db = n.db.locked();
    let tx = db.transaction()?;
    let used = tx.execute(
        "DELETE FROM tokens WHERE hash = ?1 AND scope = 'ui-code' AND expires > ?2",
        params![token_hash(&r.code), now()],
    )?;
    if used != 1 {
        return Err(Error::new(StatusCode::UNAUTHORIZED, "invalid_code"));
    }
    let token = b64e(&random_bytes(32));
    let expires = now() + UI_SESSION_TTL;
    tx.execute(
        "INSERT INTO tokens (hash, name, scope, created, expires) VALUES (?1, 'approval page', 'approver', ?2, ?3)",
        params![token_hash(&token), now(), expires],
    )?;
    tx.commit()?;
    audit(&db, "ui_session_started", "approval page");
    Ok(Json(json!({ "token": token, "expires": expires })))
}

/// End the caller's own session (sign out on the page revokes it on the node).
pub(super) async fn end_session(State(n): State<Shared>, h: HeaderMap) -> Result<Json<Value>, Error> {
    auth(&n, &h, "approver")?;
    let tok = bearer(&h).ok_or(Error::new(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let db = n.db.locked();
    db.execute(
        "DELETE FROM tokens WHERE hash = ?1 AND scope != 'admin'",
        [token_hash(tok)],
    )?;
    audit(&db, "session_ended", "approval page");
    Ok(Json(json!({ "status": "signed_out" })))
}

/// List tokens (never the secrets).
pub(super) async fn list(State(n): State<Shared>, h: HeaderMap) -> Result<Json<Value>, Error> {
    auth(&n, &h, "admin")?;
    let db = n.db.locked();
    let mut st = db.prepare(
        "SELECT hash, name, scope, created, expires FROM tokens
          WHERE scope != 'ui-code' AND (expires = 0 OR expires > ?1) ORDER BY created",
    )?;
    let rows: Vec<Value> = st
        .query_map([now()], |x| {
            let hash: Vec<u8> = x.get(0)?;
            Ok(json!({
                "id": token_id(&hash), "name": x.get::<_, String>(1)?, "scope": x.get::<_, String>(2)?,
                "created": x.get::<_, i64>(3)?, "expires": x.get::<_, i64>(4)?,
            }))
        })?
        .collect::<Result<_, _>>()?;
    Ok(Json(json!({ "tokens": rows })))
}

/// Revoke a token by id. The token used for this request can't revoke itself here
/// (that's `end_session`), and the last admin token can't be revoked.
pub(super) async fn revoke(
    State(n): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, Error> {
    auth(&n, &h, "admin")?;
    let mine = bearer(&h).map(token_hash).unwrap_or_default();
    let db = n.db.locked();
    let all: Vec<(Vec<u8>, String)> = db
        .prepare("SELECT hash, scope FROM tokens")?
        .query_map([], |x| Ok((x.get(0)?, x.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let Some((hash, scope)) = all.iter().find(|(hash, _)| token_id(hash) == id) else {
        return Err(Error::not_found("no_token"));
    };
    if *hash == mine {
        return Err(Error::bad("cannot_revoke_own_token"));
    }
    if scope == "admin" && all.iter().filter(|(_, s)| s == "admin").count() <= 1 {
        return Err(Error::bad("last_admin_token"));
    }
    db.execute("DELETE FROM tokens WHERE hash = ?1", [hash])?;
    audit(&db, "token_revoked", &id);
    Ok(Json(json!({ "status": "revoked", "id": id })))
}
