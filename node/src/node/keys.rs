//! Key updates inside a connection (post-compromise security, SPEC §12).
//!
//! The two members take turns: the member at leaf `epoch % 2` may commit a refresh of its
//! own keys. Each side does so when its turn comes and its last refresh is a week old.
//!
//! A commit stays pending until the contact accepts it: a `202` to its delivery, or a signed
//! statement that it's already past that epoch (a message from the next epoch alone never
//! confirms it; it's unauthenticated). Once sent, a commit is never abandoned (the contact
//! may have applied it); if delivery stalls, it's sent again later. Only a pending commit that
//! was never sent (a crash before it was queued) is dropped.

use super::{Outgoing, Shared, audit};
use crate::util::{Error, LockExt, now};
use rusqlite::{OptionalExtension, params};

/// How often each side refreshes its own keys (when its turn allows).
pub const KEY_UPDATE_EVERY: i64 = 7 * 86400;
/// One delivery attempt window for a commit; then it waits for the next pass.
const COMMIT_TTL: i64 = 7 * 86400;
/// How long a receiver remembers a processed commit, so a resend gets the same answer.
pub const COMMIT_RESEND_WINDOW: i64 = 35 * 86400;
/// How often a connection is looked at by this loop.
const CHECK_EVERY: i64 = 3600;
/// A stalled commit is sent again at most this often.
const RESEND_EVERY: i64 = 86400;
/// A resend forced by a contact's next-epoch hint happens at most this often.
const FORCED_RESEND_GAP: i64 = 60;

/// Background loop.
pub async fn run(n: Shared) {
    loop {
        update_due(&n);
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    }
}

fn update_due(n: &Shared) {
    // Connections due for an update or holding a pending commit, least recently checked
    // first, so none starves (each check moves it to the back).
    let due: Result<Vec<(Vec<u8>, String, String)>, Error> = (|| {
        let db = n.db.locked();
        let mut st = db.prepare(
            "SELECT group_id, url, handle FROM connections c
              WHERE key_check < ?1
                AND (MAX(updated, created) < ?2
                     OR EXISTS (SELECT 1 FROM outbox o WHERE o.group_id = c.group_id AND o.kind = 'commit'))
              ORDER BY key_check LIMIT 20",
        )?;
        let rows = st
            .query_map(params![now() - CHECK_EVERY, now() - KEY_UPDATE_EVERY], |x| {
                Ok((x.get(0)?, x.get(1)?, x.get(2)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })();
    let due = match due {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!("key update: {e}");
            return;
        }
    };
    // Each connection on its own: one failure doesn't hold up the others.
    for (gid, url, handle) in due {
        let _ = n.db.locked().execute(
            "UPDATE connections SET key_check = ?2 WHERE group_id = ?1",
            params![gid, now()],
        );
        if let Err(e) = update_one(n, &gid, &url, &handle) {
            tracing::warn!("key update for {handle}: {e}");
        }
    }
}

fn update_one(n: &Shared, gid: &[u8], url: &str, handle: &str) -> Result<(), Error> {
    // The latest commit row for this group: (id, state, last attempt).
    let row: Option<(i64, String, i64)> = n
        .db
        .locked()
        .query_row(
            "SELECT id, state, next_try FROM outbox WHERE group_id = ?1 AND kind = 'commit' ORDER BY id DESC LIMIT 1",
            [gid],
            |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?)),
        )
        .optional()?;
    let pending = n.mls.locked().has_pending_update(gid)?;
    match (pending, row) {
        // In flight.
        (_, Some((_, state, _))) if state == "queued" => return Ok(()),
        // Sent but stalled (the contact was away, or refused without saying why): send the
        // same commit again, at most daily. It's never abandoned without a definite refusal:
        // the contact may already have applied it.
        (true, Some((id, _, last))) => {
            if last > now() - RESEND_EVERY {
                return Ok(());
            }
            let db = n.db.locked();
            db.execute(
                "UPDATE outbox SET state = 'queued', tries = 0, next_try = ?2, expires = ?3, last_error = NULL WHERE id = ?1",
                params![id, now(), now() + COMMIT_TTL],
            )?;
            audit(&db, "key_update_resent", handle);
            return Ok(());
        }
        // Pending but never queued: left over from a crash; the contact never saw it.
        (true, None) => n.mls.locked().abandon_update(gid)?,
        // Our commit is no longer pending (it was confirmed): its finished row can go.
        (false, Some((id, _, _))) => {
            n.db.locked().execute("DELETE FROM outbox WHERE id = ?1", [id])?;
        }
        (false, None) => {}
    }
    let fresh_enough: bool = n.db.locked().query_row(
        "SELECT MAX(updated, created) >= ?2 OR EXISTS (SELECT 1 FROM outbox WHERE group_id = ?1 AND state = 'queued')
           FROM connections WHERE group_id = ?1",
        params![gid, now() - KEY_UPDATE_EVERY],
        |x| x.get(0),
    )?;
    if fresh_enough {
        return Ok(()); // not due, or messages are queued (a commit goes out on an empty queue)
    }
    // Not our turn: the contact refreshes first; ours follows.
    let (commit, epoch) = {
        let mls = n.mls.locked();
        let epoch = mls.epoch(gid)?;
        let Some(commit) = mls.start_update(gid)? else {
            return Ok(());
        };
        (commit, epoch)
    };
    let db = n.db.locked();
    super::enqueue(&db, gid, url, Outgoing::Commit(&commit, epoch), now() + COMMIT_TTL)?;
    db.execute(
        "UPDATE connections SET updated = ?2 WHERE group_id = ?1",
        params![gid, now()],
    )?;
    audit(&db, "key_update_sent", handle);
    Ok(())
}

/// The contact appears to be ahead of us: send our pending commit again soon. At most once a
/// minute, since the hint that triggers this is unauthenticated.
pub(super) fn resend_commit_now(n: &Shared, gid: &[u8]) -> Result<(), Error> {
    n.db.locked().execute(
        "UPDATE outbox SET state = 'queued', next_try = ?2, tries = 0, expires = MAX(expires, ?3), forced = ?2
          WHERE group_id = ?1 AND kind = 'commit' AND forced < ?4",
        params![gid, now(), now() + COMMIT_TTL, now() - FORCED_RESEND_GAP],
    )?;
    Ok(())
}

/// The contact's key-update commit was merged by `Mls::process`. Recorded as processed, so a
/// resend gets the same answer.
pub(super) fn record_contact_update(n: &Shared, gid: &[u8], digest: &[u8], handle: &str) -> Result<(), Error> {
    let body = serde_json::json!({ "status": "keys_updated" }).to_string();
    let db = n.db.locked();
    db.execute(
        "INSERT OR IGNORE INTO processed (group_id, digest, status, body, ts) VALUES (?1, ?2, 202, ?3, ?4)",
        params![gid, digest, body, now()],
    )?;
    // The contact's commit passed the turn to us: look at this connection right away.
    db.execute("UPDATE connections SET key_check = 0 WHERE group_id = ?1", [gid])?;
    audit(&db, "contact_keys_updated", handle);
    Ok(())
}
