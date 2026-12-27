//! Identity rotation after a compromise (SPEC §11).
//!
//! - `recover` runs offline (node stopped): new identity and node key, a rotation signed
//!   with the offline recovery key, every token reset, every former contact queued.
//! - `run` (background) pushes the rotation chain to queued contacts, and pulls: it checks
//!   contacts' discovery documents and, if one has rotated, asks it to resend.
//! - `receive` (public API) is the contact side: verify the chain from what we pinned, then
//!   build a fresh connection to the new keys.
//! - `resend` (public API) answers a former contact's request to be sent the rotation again.

use super::{IdentityRecord, Shared, audit, read_record, token_hash, write_record};
use crate::identity::{self, did_from_public};
use crate::mls::Mls;
use crate::recovery::{self, Rotation};
use crate::store;
use crate::util::{Error, LockExt, b64d, b64e, now, random_bytes};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use ed25519_dalek::SigningKey;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;

/// How long a recovered node keeps pushing to a contact, and accepts its Welcome. A contact
/// that was offline longer catches up by pulling (`check_contacts`).
pub const ROTATION_TTL: i64 = 7 * 86400;
/// How often a node re-checks each contact's discovery document for a rotation.
const CHECK_EVERY: i64 = 6 * 3600;
/// Minimum time between rotation attempts for one connection (the endpoint is public).
const ROTATE_ATTEMPT_GAP: i64 = 30;
pub const RESEND_TAG: &str = "messagentic/v1/rotation-resend";
pub const ROTATE_TAG: &str = "messagentic/v1/rotate";
/// More recoveries than this and the published chain would outgrow a discovery document.
pub const MAX_CHAIN: usize = 24;

/// What the recovered identity signs in a rotate request.
fn rotate_transcript(handle: &str, key_package: &[u8]) -> Vec<u8> {
    let mut v = handle.as_bytes().to_vec();
    v.push(0);
    v.extend_from_slice(key_package);
    v
}

pub struct Recovered {
    pub old_identity: String,
    pub new_identity: String,
    /// Contacts that will be moved to the new identity.
    pub contacts: usize,
    /// Contacts connected before recovery existed: they never pinned a recovery key and
    /// must be invited again.
    pub unpinned: Vec<String>,
}

/// A contact to move to the new identity.
struct Former {
    handle: String,
    identity: String,
    url: String,
    node_key: Vec<u8>,
    recovery: String,
}

/// Move this node to a new identity using the offline recovery key. Run it with the node
/// stopped, on a machine the attacker no longer controls. Every token is reset.
pub fn recover(data: &Path, recovery_secret: &str) -> anyhow::Result<Recovered> {
    let record = read_record(data)?;
    let recovery_key = recovery::import_secret(recovery_secret).map_err(|e| anyhow::anyhow!("{e}"))?;
    anyhow::ensure!(
        recovery::commitment(&recovery_key.verifying_key().to_bytes()) == record.recovery_commitment,
        "this recovery key doesn't belong to this node's identity"
    );
    let old_identity = SigningKey::from_bytes(&super::read_seed(&data.join("identity.key"))?);
    let old_did = did_from_public(&old_identity.verifying_key().to_bytes());

    let id_seed = identity::new_seed();
    let node_seed = identity::new_seed();
    let new_identity = SigningKey::from_bytes(&id_seed);
    let new_did = did_from_public(&new_identity.verifying_key().to_bytes());
    let new_node = SigningKey::from_bytes(&node_seed);

    let mls = Mls::open(
        &data.join("mls.db"),
        &new_did,
        &node_seed,
        &new_node.verifying_key().to_bytes(),
    )?;
    let mut db = store::open(&data.join("messagentic.db"))?;
    let row = |x: &rusqlite::Row| {
        Ok(Former {
            handle: x.get(0)?,
            identity: x.get(1)?,
            url: x.get(2)?,
            node_key: x.get(3)?,
            recovery: x.get(4)?,
        })
    };
    // Current contacts, plus contacts an earlier recovery hadn't moved yet.
    let mut former: Vec<Former> = db
        .prepare("SELECT handle, identity, url, node_key, recovery FROM connections")?
        .query_map([], row)?
        .collect::<Result<_, _>>()?;
    let pending: Vec<Former> = db
        .prepare("SELECT handle, identity, url, node_key, recovery FROM rotations_out WHERE state != 'done'")?
        .query_map([], row)?
        .collect::<Result<_, _>>()?;
    for p in pending {
        if !former.iter().any(|f| f.handle == p.handle) {
            former.push(p);
        }
    }
    let (pinned, unpinned): (Vec<Former>, Vec<Former>) = former.into_iter().partition(|f| !f.recovery.is_empty());
    let groups: Vec<Vec<u8>> = db
        .prepare("SELECT group_id FROM connections")?
        .query_map([], |x| x.get(0))?
        .collect::<Result<_, _>>()?;

    anyhow::ensure!(
        record.rotations.len() < MAX_CHAIN,
        "this identity has been recovered {} times; set up a new node and invite your contacts again",
        record.rotations.len()
    );
    let next_commitment = super::new_recovery_key(data)?;
    let rotation = recovery::sign_rotation(&old_did, &recovery_key, &new_identity, &next_commitment);
    let admin_token = b64e(&random_bytes(32));
    let t = now();
    let tx = db.transaction()?;
    // Nothing from the old identity's pending work survives.
    for table in ["accepts", "rotations_out", "connections", "outbox", "invites"] {
        tx.execute(&format!("DELETE FROM {table}"), [])?;
    }
    tx.execute("UPDATE approvals SET state = 'cancelled' WHERE state = 'pending'", [])?;
    tx.execute(
        "UPDATE requests SET state = 'cancelled' WHERE state IN ('pending', 'approving')",
        [],
    )?;
    for f in &pinned {
        tx.execute(
            "INSERT INTO accepts (identity, handle, url, node_key, created, recovery, expires) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![f.identity, f.handle, f.url, f.node_key, t, f.recovery, t + ROTATION_TTL],
        )?;
        tx.execute(
            "INSERT INTO rotations_out (handle, url, identity, node_key, recovery, expires) VALUES (?1,?2,?3,?4,?5,?6)",
            params![f.handle, f.url, f.identity, f.node_key, f.recovery, t + ROTATION_TTL],
        )?;
    }
    // Whoever took the node may hold its tokens: reset all of them.
    tx.execute("DELETE FROM tokens", [])?;
    tx.execute(
        "INSERT INTO tokens (hash, name, scope, created) VALUES (?1, 'admin', 'admin', ?2)",
        params![token_hash(&admin_token), t],
    )?;
    tx.commit()?;
    for gid in &groups {
        let _ = mls.delete_group(gid);
    }
    store::audit(
        &db,
        "recovered",
        &format!("{old_did} → {new_did}, {} contacts", pinned.len()),
    );

    // Keys and public record last: if this is interrupted, the old keys still match the
    // old record and recovery can be run again.
    replace_secret(&data.join("identity.key"), &id_seed)?;
    replace_secret(&data.join("node.key"), &node_seed)?;
    replace_secret(&data.join("admin.token"), admin_token.as_bytes())?;
    let mut rotations = record.rotations;
    rotations.push(rotation);
    write_record(
        data,
        &IdentityRecord {
            recovery_commitment: next_commitment,
            rotations,
        },
    )?;
    Ok(Recovered {
        old_identity: old_did,
        new_identity: new_did,
        contacts: pinned.len(),
        unpinned: unpinned.into_iter().map(|f| f.handle).collect(),
    })
}

fn replace_secret(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    let tmp = path.with_extension("new");
    let _ = std::fs::remove_file(&tmp);
    super::write_secret(&tmp, data)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Background loop: push queued rotations, and pull rotations from contacts. Runs apart
/// from message delivery so a slow contact never delays it.
pub async fn run(n: Shared) {
    loop {
        if let Err(e) = send_due(&n).await {
            tracing::warn!("rotation push: {e}");
        }
        if let Err(e) = check_contacts(&n).await {
            tracing::warn!("rotation check: {e}");
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

/// Push the rotation chain, with a fresh KeyPackage per attempt, to each queued contact.
async fn send_due(n: &Shared) -> Result<(), Error> {
    if n.record.rotations.is_empty() {
        return Ok(());
    }
    // Contacts pin our next recovery commitment when they accept the rotation: never while
    // its key still sits on this node (SPEC §11).
    if n.data.join(super::RECOVERY_KEY_FILE).exists() {
        return Ok(());
    }
    let due: Vec<(String, String, i64)> = {
        let db = n.db.locked();
        // Done once the contact's Welcome has re-created the connection (even if our
        // request's response was lost).
        db.execute(
            "UPDATE rotations_out SET state = 'done' WHERE state = 'queued' AND handle IN (SELECT handle FROM connections)",
            [],
        )?;
        db.execute(
            "UPDATE rotations_out SET state = 'expired' WHERE state = 'queued' AND expires < ?1",
            [now()],
        )?;
        let mut st = db.prepare(
            "SELECT handle, url, tries FROM rotations_out WHERE state = 'queued' AND next_try <= ?1 LIMIT 10",
        )?;
        st.query_map([now()], |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?)))?
            .collect::<Result<_, _>>()?
    };
    for (handle, url, tries) in due {
        let kp = n.mls.locked().key_package()?;
        // Signed by our (new) identity key: only the owner can make a contact spend effort on
        // this, so copying the public chain can't be used to hold the contact's rate limit.
        let sig = identity::sign(&n.identity, ROTATE_TAG, &rotate_transcript(&n.cfg.handle, &kp));
        let body = json!({
            "v": 1, "handle": n.cfg.handle, "rotations": n.record.rotations,
            "key_package": b64e(&kp), "sig": b64e(&sig),
        });
        let target = format!("{url}/messagentic/v1/rotate");
        let res = match n.out.client_for(&target).await {
            Ok(c) => c.post(&target).json(&body).send().await.map_err(|e| e.to_string()),
            Err(e) => Err(e.code),
        };
        let db = n.db.locked();
        match res {
            // Not done yet: only the contact's Welcome (which re-creates the connection, see
            // the check above) proves it moved. Until then, keep retrying with backoff.
            Ok(r) if r.status() == StatusCode::ACCEPTED => {
                audit(&db, "rotation_delivered", &handle);
                db.execute(
                    "UPDATE rotations_out SET tries = tries + 1, next_try = ?2 WHERE handle = ?1",
                    params![handle, now() + (30i64 << tries.min(7)).min(3600)],
                )?;
            }
            other => {
                let err = match other {
                    Ok(r) => r.status().to_string(),
                    Err(e) => e,
                };
                let backoff = (30i64 << tries.min(7)).min(3600);
                db.execute(
                    "UPDATE rotations_out SET tries = tries + 1, next_try = ?2, last_error = ?3 WHERE handle = ?1",
                    params![handle, now() + backoff, err],
                )?;
            }
        }
    }
    Ok(())
}

/// Pull side: periodically fetch each contact's discovery document. If the contact has
/// rotated (its chain verifies from what we pinned), ask it to send us the rotation, so a
/// contact that recovered while we were offline still reaches us.
async fn check_contacts(n: &Shared) -> Result<(), Error> {
    let due: Vec<(String, String, String)> = {
        let db = n.db.locked();
        let mut st = db.prepare(
            "SELECT handle, identity, recovery FROM connections WHERE checked < ?1 AND recovery != '' LIMIT 5",
        )?;
        st.query_map([now() - CHECK_EVERY], |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?)))?
            .collect::<Result<_, _>>()?
    };
    for (handle, pinned_identity, pinned_recovery) in due {
        n.db.locked().execute(
            "UPDATE connections SET checked = ?2 WHERE handle = ?1",
            params![handle, now()],
        )?;
        let Ok(peer) = n.discover(&handle, None).await else {
            continue;
        };
        if peer.identity == pinned_identity {
            continue;
        }
        match recovery::verify_chain(&peer.rotations, &pinned_identity, &pinned_recovery) {
            Ok((final_identity, _)) if final_identity == peer.identity => {}
            _ => {
                audit(&n.db.locked(), "contact_identity_unverified", &handle);
                continue;
            }
        }
        let at = now();
        let sig = identity::sign(&n.node_key, RESEND_TAG, &resend_statement(&peer.identity, at));
        let body = json!({ "v": 1, "handle": n.cfg.handle, "at": at, "sig": b64e(&sig) });
        let target = format!("{}/messagentic/v1/rotation-resend", peer.url);
        let accepted = match n.out.client_for(&target).await {
            Ok(c) => c
                .post(&target)
                .json(&body)
                .send()
                .await
                .is_ok_and(|r| r.status() == StatusCode::ACCEPTED),
            Err(_) => false,
        };
        if accepted {
            audit(&n.db.locked(), "rotation_requested", &handle);
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResendReq {
    v: u32,
    handle: String,
    at: i64,
    sig: String,
}

/// What a contact signs when asking for a resend: our identity and the time (so a captured
/// request can't be replayed later).
fn resend_statement(identity: &str, at: i64) -> Vec<u8> {
    let mut v = identity.as_bytes().to_vec();
    v.push(0);
    v.extend_from_slice(&at.to_be_bytes());
    v
}

/// A former contact noticed our rotation and asks for it: re-queue them. The request must
/// be signed by the node key we knew for them, over our current identity.
pub(super) async fn resend(
    State(n): State<Shared>,
    Json(r): Json<ResendReq>,
) -> Result<(StatusCode, Json<Value>), Error> {
    if r.v != 1 {
        return Err(Error::bad("bad_version"));
    }
    let row: Option<(String, Vec<u8>, String, String)> =
        n.db.locked()
            .query_row(
                "SELECT identity, node_key, url, recovery FROM rotations_out WHERE handle = ?1 AND state != 'done'",
                [&r.handle],
                |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?)),
            )
            .optional()?;
    let Some((contact_identity, node_key, url, contact_recovery)) = row else {
        return Err(Error::not_found("no_pending_rotation"));
    };
    if (now() - r.at).abs() > crate::identity::CLOCK_SKEW
        || !identity::verify(
            &node_key,
            RESEND_TAG,
            &resend_statement(&n.identity_did, r.at),
            &b64d(&r.sig)?,
        )
    {
        return Err(Error::forbidden("bad_signature"));
    }
    let t = now();
    let mut db = n.db.locked();
    let tx = db.transaction()?;
    tx.execute(
        "UPDATE rotations_out SET state = 'queued', tries = 0, next_try = 0, expires = ?2 WHERE handle = ?1",
        params![r.handle, t + ROTATION_TTL],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO accepts (identity, handle, url, node_key, created, recovery, expires) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![contact_identity, r.handle, url, node_key, t, contact_recovery, t + ROTATION_TTL],
    )?;
    tx.commit()?;
    audit(&db, "rotation_resend_requested", &r.handle);
    Ok((StatusCode::ACCEPTED, Json(json!({ "status": "queued" }))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RotateReq {
    v: u32,
    handle: String,
    rotations: Vec<Rotation>,
    key_package: String,
    sig: String,
}

/// A connection as rotation needs it.
struct Pinned {
    group_id: Vec<u8>,
    identity: String,
    recovery: String,
}

/// Contact side: a contact says it moved to a new identity. Accept only if the chain verifies
/// from the identity and recovery commitment we pinned; then connect to the new keys, keeping
/// our policy for them, and drop the old connection.
pub(super) async fn receive(
    State(n): State<Shared>,
    Json(r): Json<RotateReq>,
) -> Result<(StatusCode, Json<Value>), Error> {
    if r.v != 1 || r.rotations.is_empty() || r.rotations.len() > 32 {
        return Err(Error::bad("bad_rotation"));
    }
    let pinned =
        n.db.locked()
            .query_row(
                "SELECT group_id, identity, recovery FROM connections WHERE handle = ?1",
                [&r.handle],
                |x| {
                    Ok(Pinned {
                        group_id: x.get(0)?,
                        identity: x.get(1)?,
                        recovery: x.get(2)?,
                    })
                },
            )
            .optional()?;
    let Some(pinned) = pinned else {
        return Err(Error::not_found("not_connected"));
    };
    // Cheap checks first (signatures, then the KeyPackage); only then fetch anything.
    let (new_identity, next_commitment) = recovery::verify_chain(&r.rotations, &pinned.identity, &pinned.recovery)?;
    let kp_bytes = b64d(&r.key_package)?;
    let (kp, leaf) = n.mls.locked().validate_key_package(&kp_bytes)?;
    if leaf.identity != new_identity {
        return Err(Error::forbidden("key_package_mismatch"));
    }
    // Only the holder of the new identity key can get past here.
    let new_pub = identity::public_from_did(&new_identity)?;
    if !identity::verify(
        &new_pub,
        ROTATE_TAG,
        &rotate_transcript(&r.handle, &kp_bytes),
        &b64d(&r.sig)?,
    ) {
        return Err(Error::forbidden("bad_signature"));
    }
    let stamped = n.db.locked().execute(
        "UPDATE connections SET rotate_attempt = ?2 WHERE group_id = ?1 AND rotate_attempt < ?3",
        params![pinned.group_id, now(), now() - ROTATE_ATTEMPT_GAP],
    )?;
    if stamped != 1 {
        return Err(Error::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
    }
    // The node now answering for the handle must be the new identity, publishing the next
    // commitment, with the KeyPackage's key as its certified node key.
    let peer = n.discover(&r.handle, Some(&new_identity)).await?;
    if peer.recovery != next_commitment || leaf.signature_key != peer.node_key {
        return Err(Error::forbidden("commitment_mismatch"));
    }
    let crate::mls::NewGroup {
        group_id: gid,
        welcome,
        epoch_authenticator,
    } = n.mls.locked().create_group_with(kp)?;
    if !super::send_welcome(&n, &peer, &welcome).await {
        let _ = n.mls.locked().delete_group(&gid);
        return Err(Error::bad("welcome_not_accepted"));
    }
    let safety = identity::safety_code(&epoch_authenticator);
    {
        let mut db = n.db.locked();
        let tx = db.transaction()?;
        // A disconnect or another rotation during the network exchange
        // wins. Keep the latest receive policy; sending defaults to approval.
        let policy: Option<(String, i64)> = tx
            .query_row(
                "DELETE FROM connections WHERE group_id=?1 AND identity=?2 AND recovery=?3
             RETURNING inbound,quota_per_day",
                params![pinned.group_id, pinned.identity, pinned.recovery],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((inbound, quota)) = policy else {
            drop(tx);
            drop(db);
            let _ = n.mls.locked().delete_group(&gid);
            return Err(Error::not_found("not_connected"));
        };
        tx.execute("DELETE FROM outbox WHERE group_id = ?1", [&pinned.group_id])?;
        tx.execute(
            "UPDATE approvals SET state = 'cancelled' WHERE group_id = ?1 AND state = 'pending'",
            [&pinned.group_id],
        )?;
        // Approved or automatic sends that had not gone out will never go on the old connection.
        tx.execute(
            "UPDATE approvals SET delivery = 'failed' WHERE group_id = ?1 AND state IN ('approved', 'auto') AND delivery = ''",
            [&pinned.group_id],
        )?;
        tx.execute(
            "INSERT INTO connections (group_id, handle, identity, url, node_key, safety, created, recovery, inbound, quota_per_day, checked)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?7)",
            params![gid, peer.handle, peer.identity, peer.url, peer.node_key, safety, now(), next_commitment, inbound, quota],
        )?;
        tx.commit()?;
        audit(
            &db,
            "contact_rotated",
            &format!(
                "{}: {} → {} safety {safety}",
                peer.handle, pinned.identity, new_identity
            ),
        );
    }
    let _ = n.mls.locked().delete_group(&pinned.group_id);
    Ok((StatusCode::ACCEPTED, Json(json!({ "status": "rotated" }))))
}
