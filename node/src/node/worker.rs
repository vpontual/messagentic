//! Background work: deliver queued messages with backoff, push received messages to the
//! webhook, notify the owner.

use super::agent::{RECEIVED_COLUMNS, ReceivedRow};
use super::{Shared, agent_view, audit};
use crate::util::{Error, LockExt, b64e, now};
use axum::http::StatusCode;
use rusqlite::{OptionalExtension, params};
use serde_json::json;
use std::sync::atomic::Ordering;

/// Deliver queued messages with backoff.
pub async fn run(n: Shared) {
    loop {
        if let Err(e) = tick(&n).await {
            tracing::warn!("worker: {e}");
        }
        n.worker_beat.store(now(), Ordering::Relaxed);
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// How long delivered messages, processed-delivery records, attempts and audit rows are kept.
const RETENTION: i64 = 7 * 24 * 3600;
/// How long a message nobody has read (or acknowledged) waits on the node. Long, because an
/// agent that was off for a holiday should still find its mail; a log line says when one goes.
const UNREAD_RETENTION: i64 = 30 * 24 * 3600;
const AUDIT_RETENTION: i64 = 90 * 24 * 3600;
const PRUNE_EVERY: i64 = 60;
/// Retry delay after a `409` (the contact is catching up with a key update).
const CATCH_UP_RETRY: i64 = 2;

/// Remove expired state so tables stay bounded (SPEC §8: delivered messages last 7 days).
/// Run the cleanup on a node's database now (tests).
pub fn prune_now(db: &rusqlite::Connection, history_days: u32) -> Result<(), Error> {
    prune(db, history_days)
}

fn prune(db: &rusqlite::Connection, history_days: u32) -> Result<(), Error> {
    let t = now();
    let history = i64::from(history_days) * 86400;
    db.execute("DELETE FROM seen WHERE expires < ?1", [t])?;
    db.execute("DELETE FROM questions WHERE expires < ?1", [t - 86400])?;
    db.execute("DELETE FROM attempts WHERE ts < ?1", [t - 86400])?;
    // Kept as long as a key-update commit may be resent, so a resend still gets its answer.
    db.execute(
        "DELETE FROM processed WHERE ts < ?1",
        [t - super::keys::COMMIT_RESEND_WINDOW],
    )?;
    // History: messages an agent has read, and sends whose outcome is final, go after the
    // owner's history period. Unread messages wait for the agent at least a week.
    let lost = db.execute(
        "DELETE FROM received WHERE (acked = 1 AND received <= ?1) OR received < ?2",
        [t - history, t - history.max(UNREAD_RETENTION)],
    )?;
    if lost > 0 {
        tracing::info!(
            "removed {lost} old message(s) (read ones past the history period, or unread ones older than {} days)",
            UNREAD_RETENTION / 86400
        );
    }
    // The parts of a split note (`<id>`, `<id>-2`…) stay until all are finished: they share a
    // receipt. '.' follows '-', so the range is exactly those ids.
    db.execute(
        "DELETE FROM approvals WHERE created <= ?1 AND (state IN ('rejected', 'expired','cancelled') OR delivery != '')
         AND NOT EXISTS (SELECT 1 FROM approvals p
           WHERE p.id >= substr(approvals.id, 1, 24) AND p.id < substr(approvals.id, 1, 24) || '.'
             AND p.state NOT IN ('rejected', 'expired', 'cancelled') AND p.delivery = '')",
        [t - history],
    )?;
    db.execute(
        "DELETE FROM approvals WHERE state != 'pending' AND created < ?1",
        [t - history.max(RETENTION)],
    )?;
    db.execute("DELETE FROM accepts WHERE expires < ?1", [t])?;
    db.execute("DELETE FROM invites WHERE exp < ?1", [t - RETENTION])?;
    db.execute("DELETE FROM audit WHERE ts < ?1", [t - AUDIT_RETENTION])?;
    db.execute("DELETE FROM tokens WHERE expires != 0 AND expires < ?1", [t])?;
    // Finished application messages (their plaintext is already blanked). Commit rows stay
    // while their commit is pending; the key loop re-queues or clears them.
    db.execute(
        "DELETE FROM outbox WHERE state IN ('failed', 'expired') AND kind != 'commit' AND expires < ?1",
        [t - RETENTION],
    )?;
    db.execute(
        "UPDATE approvals SET state = 'expired' WHERE state = 'pending' AND json_extract(envelope, '$.expires') <= ?1",
        [t],
    )?;
    // Finished connection requests (they hold a KeyPackage) and rotation notices.
    db.execute(
        "DELETE FROM requests WHERE state != 'pending' AND created < ?1",
        [t - RETENTION],
    )?;
    db.execute(
        "DELETE FROM rotations_out WHERE state IN ('done', 'expired') AND expires < ?1",
        [t - RETENTION],
    )?;
    Ok(())
}

/// An outgoing message waiting for delivery.
struct Queued {
    id: i64,
    group_id: Vec<u8>,
    url: String,
    /// 'app': `envelope` is encrypted at send time. 'mls' / 'commit': `msg` is sent as is.
    kind: String,
    msg: Vec<u8>,
    envelope: String,
    tries: i64,
    /// For a commit: the epoch it was made at.
    epoch: i64,
}

// Expiry is independent of retry backoff and per-contact FIFO order.
// Remove plaintext from terminal outbox rows in the same commit as the receipt.
fn expire_queued(db: &rusqlite::Connection, t: i64) -> Result<(), Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM outbox WHERE state='queued' AND kind='app' AND expires<=?1)",
        [t],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(());
    }
    let tx = db.unchecked_transaction()?;
    tx.execute(
        "UPDATE approvals SET delivery='expired' WHERE delivery='' AND envelope IN
        (SELECT envelope FROM outbox WHERE kind='app' AND state='queued' AND expires<=?1)",
        [t],
    )?;
    let count = tx.execute(
        "UPDATE outbox SET state='expired', last_error='expired', envelope=''
        WHERE kind='app' AND state='queued' AND expires<=?1",
        [t],
    )?;
    audit(&tx, "send_expired", &format!("{count} expired queued messages"));
    tx.commit()?;
    Ok(())
}

fn still_queued(db: &rusqlite::Connection, q: &Queued) -> Result<bool, Error> {
    let t = now();
    let expires: Option<i64> = db
        .query_row(
            "SELECT o.expires FROM outbox o JOIN connections c ON c.group_id=o.group_id
         WHERE o.id=?1 AND o.state='queued' AND o.group_id=?2 AND o.url=c.url AND o.url=?3",
            params![q.id, q.group_id, q.url],
            |r| r.get(0),
        )
        .optional()?;
    if expires.is_some_and(|end| end <= t) {
        finish(db, q, "expired", "expired")?;
        return Ok(false);
    }
    Ok(expires.is_some())
}

/// One pass of background work. Public so tests can drive it.
pub async fn tick(n: &Shared) -> Result<(), Error> {
    let due: Vec<Queued> = {
        let db = n.db.locked();
        let t = now();
        if t - n.last_prune.load(Ordering::Relaxed) >= PRUNE_EVERY {
            n.last_prune.store(t, Ordering::Relaxed);
            prune(&db, n.cfg.history_days)?;
        }
        expire_queued(&db, t)?;
        let mut st = db.prepare(
            // Per connection, only the oldest queued message is eligible: messages to one
            // contact leave in the order they were queued, even across retries.
            "SELECT id, group_id, url, kind, msg, envelope, tries, expires, epoch FROM outbox o
              WHERE state = 'queued' AND next_try <= ?1
                AND id = (SELECT MIN(id) FROM outbox WHERE group_id = o.group_id AND state = 'queued')
              ORDER BY id LIMIT 20",
        )?;
        let rows: Vec<(Queued, i64)> = st
            .query_map([t], |x| {
                Ok((
                    Queued {
                        id: x.get(0)?,
                        group_id: x.get(1)?,
                        url: x.get(2)?,
                        kind: x.get(3)?,
                        msg: x.get(4)?,
                        envelope: x.get(5)?,
                        tries: x.get(6)?,
                        epoch: x.get(8)?,
                    },
                    x.get(7)?,
                ))
            })?
            .collect::<Result<_, _>>()?;
        let mut due = Vec::new();
        for (q, expires) in rows {
            if expires < t {
                finish(&db, &q, "expired", "expired")?;
            } else {
                due.push(q);
            }
        }
        due
    };
    for q in due {
        // A pass can take minutes (a slow contact, 15 s per message): the loop is alive as long as it keeps getting through them.
        n.worker_beat.store(now(), Ordering::Relaxed);
        // Application messages are encrypted now, at the group's current epoch (a retry
        // re-encrypts; the receiver drops duplicates by envelope id).
        let msg = if q.kind == "app" {
            match n.mls.locked().encrypt(&q.group_id, q.envelope.as_bytes()) {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!("outbox {}: can't encrypt yet: {e}", q.id);
                    retry_later(&n.db.locked(), &q, &e.code)?;
                    continue;
                }
            }
        } else {
            q.msg.clone()
        };
        let body = json!({ "v": 1, "group": b64e(&q.group_id), "msg": b64e(&msg) });
        let target = format!("{}/messagentic/v1/deliver", q.url);
        let res = match n.out.client_for(&target).await {
            Ok(c) => {
                // Resolving this host or delivering to an earlier peer can
                // take seconds. Check revocation and expiry again after I/O.
                if q.kind == "app" && !still_queued(&n.db.locked(), &q)? {
                    continue;
                }
                c.post(&target).json(&body).send().await.map_err(|e| e.to_string())
            }
            Err(e) => Err(e.code),
        };
        // Read everything we need from the response before taking the database lock.
        let outcome = match res {
            Ok(r) => {
                let status = r.status();
                let refused = status.is_client_error()
                    && status != StatusCode::CONFLICT
                    && status != StatusCode::TOO_MANY_REQUESTS;
                let verdict = if q.kind == "commit" && refused {
                    commit_verdict(n, &q, r).await
                } else {
                    Verdict::Unknown
                };
                Ok((status, verdict))
            }
            Err(e) => Err(e),
        };
        let mut db = n.db.locked();
        match outcome {
            Ok((status, _)) if status == StatusCode::ACCEPTED => {
                if q.kind == "commit" && !n.mls.locked().confirm_update(&q.group_id, q.epoch as u64)? {
                    audit(&db, "commit_already_confirmed", &format!("outbox {}", q.id));
                }
                // Never lose the receipt between dropping the queued item and recording acceptance.
                let tx = db.transaction()?;
                tx.execute("DELETE FROM outbox WHERE id = ?1", [q.id])?;
                super::confirm_connection(&tx, &q.group_id)?;
                if q.kind == "app" {
                    tx.execute(
                        "UPDATE approvals SET delivery = 'delivered', delivered_at = ?2 WHERE envelope = ?1",
                        params![q.envelope, now()],
                    )?;
                }
                tx.commit()?;
                audit(&db, "sent", &format!("outbox {} ({}) to {}", q.id, q.kind, q.url));
            }
            // The contact is catching up with a key update: retry soon, backing off (2 s
            // doubling, up to 10 min).
            Ok((status, _)) if status == StatusCode::CONFLICT => {
                let wait = (CATCH_UP_RETRY << q.tries.min(9)).min(600);
                db.execute(
                    "UPDATE outbox SET tries = tries + 1, next_try = ?2, last_error = '409' WHERE id = ?1",
                    params![q.id, now() + wait],
                )?;
            }
            Ok((status, _)) if status == StatusCode::TOO_MANY_REQUESTS => retry_later(&db, &q, status.as_str())?,
            // The contact proved (signed) it's past the epoch our commit starts from: only we
            // could commit there, so it applied ours. Apply it too.
            Ok((_, Verdict::Applied)) => {
                n.mls.locked().confirm_update(&q.group_id, q.epoch as u64)?;
                db.execute("DELETE FROM outbox WHERE id = ?1", [q.id])?;
                audit(&db, "key_update_confirmed", &format!("outbox {} by epoch proof", q.id));
            }
            // A definite refusal: the contact did not apply our commit, so dropping it is safe.
            Ok((_, Verdict::Refused)) => {
                if n.mls.locked().epoch(&q.group_id).ok() == Some(q.epoch as u64) {
                    n.mls.locked().abandon_update(&q.group_id)?;
                }
                db.execute("DELETE FROM outbox WHERE id = ?1", [q.id])?;
                audit(&db, "key_update_refused", &format!("outbox {}", q.id));
            }
            // A timeout (408) or "too early" (425) from the contact is temporary.
            Ok((status, _)) if status == StatusCode::REQUEST_TIMEOUT || status.as_u16() == 425 => {
                retry_later(&db, &q, status.as_str())?
            }
            Ok((status, Verdict::Unknown)) if status.is_client_error() => finish(&db, &q, "failed", status.as_str())?,
            Ok((status, _)) => retry_later(&db, &q, status.as_str())?,
            Err(e) => retry_later(&db, &q, &e)?,
        }
    }
    Ok(())
}

/// Webhook pushes run in their own loop, so an agent that is down or slow can never hold up
/// outgoing messages. After a failure the loop waits longer each time (up to a minute) and
/// logs once per outage, so a wrong URL shows up in the node's logs.
pub async fn webhook_loop(n: Shared) {
    let Some(hook) = n.cfg.webhook_url.clone() else { return };
    let mut wait = WEBHOOK_EVERY;
    let mut failing = false;
    loop {
        match push_webhooks(&n, &hook).await {
            Ok(()) => {
                if failing {
                    tracing::info!("webhook: {hook} is accepting pushes again");
                }
                failing = false;
                wait = WEBHOOK_EVERY;
            }
            Err(e) => {
                if !failing {
                    tracing::warn!("webhook: push to {hook} failed ({e}); messages wait on the node and are retried");
                }
                failing = true;
                wait = (wait * 2).min(WEBHOOK_MAX_WAIT);
            }
        }
        tokio::time::sleep(wait).await;
    }
}

const WEBHOOK_EVERY: std::time::Duration = std::time::Duration::from_millis(500);
const WEBHOOK_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// A message the agent answers with a client error (4xx, other than "timeout" and "too many requests") this many times
/// is parked: the agent has said the message itself is unacceptable (about six hours with the backoff below). A server
/// error or an overload says the agent is struggling, not that the message is bad, so those are retried with the same
/// backoff for as long as it takes and never parked. A parked message stays on the node, in `/healthz` and in the log.
const WEBHOOK_MAX_TRIES: i64 = 12;

/// Delay before the next try of a message the agent refused: 30 s, 60 s, 2 min ... capped at an hour.
fn webhook_backoff(tries: i64) -> i64 {
    (30i64 << (tries - 1).clamp(0, 7)).min(3600)
}

/// Whether an answer means "this message is the problem" (so it counts toward parking).
fn is_rejection(status: StatusCode) -> bool {
    status.is_client_error() && status != StatusCode::REQUEST_TIMEOUT && status != StatusCode::TOO_MANY_REQUESTS
}

// Keep the retry series in the existing field so a restart preserves the
// backoff. Positive counts (including all legacy values) are temporary.
// Only consecutive, definite client refusals count towards parking.
fn webhook_failure(db: &rusqlite::Connection, id: i64, status: StatusCode) -> rusqlite::Result<(i64, bool)> {
    let series: i64 = db.query_row(
        "UPDATE received SET webhook_tries = CASE WHEN ?2 THEN min(webhook_tries,0)-1
         ELSE max(webhook_tries,0)+1 END WHERE id=?1 RETURNING webhook_tries",
        params![id, is_rejection(status)],
        |r| r.get(0),
    )?;
    Ok((series.abs(), series <= -WEBHOOK_MAX_TRIES))
}

/// Push each received message the agent hasn't been given or read yet, oldest first. If the
/// agent can't be reached at all the pass stops (the rest would fail the same way). If it
/// answers with an error for one message, that message waits its own turn and the ones
/// behind it still go out.
async fn push_webhooks(n: &Shared, hook: &str) -> Result<(), String> {
    let pending: Vec<ReceivedRow> = {
        let db = n.db.locked();
        let mut st = db
            .prepare(&format!(
                "SELECT {RECEIVED_COLUMNS} FROM received
                  WHERE webhook_done = 0 AND acked = 0 AND webhook_next <= ?1 ORDER BY id LIMIT 20"
            ))
            .map_err(|e| e.to_string())?;
        st.query_map([now()], ReceivedRow::from_row)
            .and_then(|rows| rows.collect::<Result<_, _>>())
            .map_err(|e| e.to_string())?
    };
    for row in pending {
        let id = row.id;
        let handle = row.handle.clone();
        let payload = agent_view(row).to_string();
        let mut req = n.webhook.post(hook).header("content-type", "application/json");
        // With a shared secret configured, the agent can check the push came from its node.
        if let Some(secret) = &n.cfg.webhook_secret {
            let ts = now();
            req = req.header("x-messagentic-timestamp", ts.to_string()).header(
                "x-messagentic-signature",
                webhook_signature(secret, ts, payload.as_bytes()),
            );
        }
        match req.body(payload).send().await {
            Ok(r) if r.status().is_success() => {
                // The receiver may answer `{"handled": true}`: it dealt with the message itself (for example a pure acknowledgement it chose not
                // to announce), so the node marks it read, exactly as if the agent had called ack. Anything else, or no body, leaves it unread.
                let handled = match crate::net::read_limited(r, 4096).await {
                    Ok(bytes) => {
                        serde_json::from_slice::<serde_json::Value>(&bytes).is_ok_and(|v| v["handled"] == true)
                    }
                    Err(_) => false,
                };
                n.db.locked()
                    .execute(
                        "UPDATE received SET webhook_done = 1, acked = CASE WHEN ?2 THEN 1 ELSE acked END WHERE id = ?1",
                        params![id, handled],
                    )
                    .map_err(|e| e.to_string())?;
            }
            Ok(r) => {
                let status = r.status();
                let db = n.db.locked();
                let (tries, park) = webhook_failure(&db, id, status).map_err(|e| e.to_string())?;
                if park {
                    db.execute("UPDATE received SET webhook_done = 2 WHERE id = ?1", [id])
                        .map_err(|e| e.to_string())?;
                    audit(
                        &db,
                        "webhook_parked",
                        &format!("message {id} from {handle}: the agent answered {status} {tries} times"),
                    );
                    tracing::warn!(
                        "webhook: message {id} from {handle} parked after {tries} refusals ({status}); it is still on the node"
                    );
                } else {
                    db.execute(
                        "UPDATE received SET webhook_next = ?2 WHERE id = ?1",
                        params![id, now() + webhook_backoff(tries)],
                    )
                    .map_err(|e| e.to_string())?;
                    tracing::warn!(
                        "webhook: the agent answered {status} for message {id} (try {tries}); trying again later, the others continue"
                    );
                }
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

/// Owner notifications run in their own loop so a slow notification service can never
/// delay message delivery.
pub async fn notify_loop(n: Shared) {
    let Some(url) = n.cfg.notify_url.clone() else { return };
    loop {
        if let Err(e) = notify_owner(&n, &url).await {
            tracing::warn!("notify: {e}");
        }
        tokio::time::sleep(NOTIFY_EVERY).await;
    }
}

const NOTIFY_EVERY: std::time::Duration = std::time::Duration::from_secs(2);
const NOTIFY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Tell the owner something is waiting: one generic notice per batch. No names or content
/// go to the notification service. Items are marked before sending, so a notice is sent at
/// most once even if the service is slow or fails.
async fn notify_owner(n: &Shared, url: &str) -> Result<(), Error> {
    let (approvals, messages) = {
        let mut db = n.db.locked();
        let tx = db.transaction()?;
        let a = tx.execute(
            "UPDATE approvals SET notified = 1 WHERE state = 'pending' AND notified = 0",
            [],
        )?;
        let r = tx.execute(
            "UPDATE requests SET notified = 1 WHERE state = 'pending' AND notified = 0",
            [],
        )?;
        // Messages the agent already acked need no notice (a webhook push alone doesn't ack). With message
        // notices off, new messages are still marked, so turning them on later doesn't
        // announce a backlog.
        let m = tx.execute("UPDATE received SET notified = 1 WHERE notified = 0 AND acked = 0", [])?;
        tx.execute("UPDATE received SET notified = 1 WHERE notified = 0", [])?;
        tx.commit()?;
        (a + r, if n.cfg.notify_messages { m } else { 0 })
    };
    let Some(text) = notice_text(approvals, messages) else {
        return Ok(());
    };
    let res = n
        .webhook
        .post(url)
        .timeout(NOTIFY_TIMEOUT)
        .header("title", "Messagentic")
        .body(text)
        .send()
        .await;
    match res {
        Ok(r) if r.status().is_success() => {}
        Ok(r) => tracing::warn!("notify: {url} answered {}", r.status()),
        Err(e) => tracing::warn!("notify: {e}"),
    }
    Ok(())
}

/// The notice's wording: counts only, never who or what.
fn notice_text(approvals: usize, messages: usize) -> Option<String> {
    let plural = |n: usize, one: &str, many: &str| {
        if n == 1 {
            format!("1 {one}")
        } else {
            format!("{n} {many}")
        }
    };
    let mut parts = Vec::new();
    if messages > 0 {
        parts.push(format!(
            "{} for your agent",
            plural(messages, "new message", "new messages")
        ));
    }
    if approvals > 0 {
        let verb = if approvals == 1 { "is" } else { "are" };
        parts.push(format!(
            "{} {verb} waiting for your approval",
            plural(approvals, "item", "items")
        ));
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!("{} in Messagentic.", parts.join("; ")))
}

fn retry_later(db: &rusqlite::Connection, q: &Queued, err: &str) -> Result<(), Error> {
    let backoff = (10i64 << q.tries.min(9)).min(3600);
    db.execute(
        "UPDATE outbox SET tries = tries + 1, next_try = ?2, last_error = ?3 WHERE id = ?1",
        params![q.id, now() + backoff, err],
    )?;
    Ok(())
}

/// A message won't be delivered (for now). A key-update commit is never abandoned here: the
/// contact may have applied it, so it stays pending and the key loop sends it again later
/// (or the contact's signed epoch statement confirms it). The plaintext of an
/// application message is not kept once it's final.
fn finish(db: &rusqlite::Connection, q: &Queued, state: &str, err: &str) -> Result<(), Error> {
    let tx = db.unchecked_transaction()?;
    if q.kind == "app" && !q.envelope.is_empty() {
        tx.execute(
            "UPDATE approvals SET delivery = ?2 WHERE delivery = '' AND envelope = ?1",
            params![q.envelope, state],
        )?;
    }
    tx.execute(
        "UPDATE outbox SET state = ?2, last_error = ?3, envelope = '' WHERE id = ?1",
        params![q.id, state, err],
    )?;
    audit(
        &tx,
        &format!("send_{state}"),
        &format!("outbox {} ({}): {err}", q.id, q.kind),
    );
    tx.commit()?;
    Ok(())
}

/// What a contact's refusal of our commit tells us.
enum Verdict {
    /// Signed proof that the contact is past the epoch our commit was made at: only we could
    /// commit there, so it applied ours.
    Applied,
    /// The contact checked our commit and refused it (`commit_not_allowed`), and its signed
    /// epoch shows it's still where our commit started: not applied.
    Refused,
    /// Anything else: we can't tell, so the commit stays pending.
    Unknown,
}

async fn commit_verdict(n: &Shared, q: &Queued, resp: reqwest::Response) -> Verdict {
    let Ok(bytes) = crate::net::read_limited(resp, 4096).await else {
        return Verdict::Unknown;
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Verdict::Unknown;
    };
    // Only a verdict signed by the contact, about this exact commit, counts: whoever answers
    // for its host name could otherwise fake one.
    let (Some(epoch), Some(sig), Some(error)) = (v["epoch"].as_u64(), v["epoch_sig"].as_str(), v["error"].as_str())
    else {
        return Verdict::Unknown;
    };
    let Ok(sig) = crate::util::b64d(sig) else {
        return Verdict::Unknown;
    };
    let node_key: Option<Vec<u8>> =
        n.db.locked()
            .query_row(
                "SELECT node_key FROM connections WHERE group_id = ?1",
                [&q.group_id],
                |x| x.get(0),
            )
            .ok();
    let Some(node_key) = node_key else {
        return Verdict::Unknown;
    };
    use sha2::Digest;
    let ours = sha2::Sha256::digest(&q.msg).to_vec();
    let statement = super::federation::epoch_statement(&q.group_id, epoch, error, &ours);
    if !crate::identity::verify(&node_key, super::federation::EPOCH_TAG, &statement, &sig) {
        return Verdict::Unknown;
    }
    let made_at = q.epoch as u64;
    if epoch > made_at {
        Verdict::Applied
    } else if epoch == made_at && error == "commit_not_allowed" {
        Verdict::Refused
    } else {
        Verdict::Unknown
    }
}

/// `sha256=<hex HMAC-SHA256(secret, "<timestamp>." || body)>`. Receivers check the
/// timestamp is recent, so a captured push can't be replayed later.
pub fn webhook_signature(secret: &str, ts: i64, body: &[u8]) -> String {
    use hmac::{KeyInit, Mac};
    let mut m = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).expect("hmac accepts any key");
    m.update(format!("{ts}.").as_bytes());
    m.update(body);
    format!("sha256={}", hex::encode(m.finalize().into_bytes()))
}

#[cfg(test)]
mod notice_tests {
    use super::notice_text;

    #[test]
    fn notices_say_counts_only() {
        assert_eq!(notice_text(0, 0), None);
        assert_eq!(
            notice_text(0, 1).unwrap(),
            "1 new message for your agent in Messagentic."
        );
        assert_eq!(
            notice_text(1, 0).unwrap(),
            "1 item is waiting for your approval in Messagentic."
        );
        assert_eq!(
            notice_text(2, 3).unwrap(),
            "3 new messages for your agent; 2 items are waiting for your approval in Messagentic."
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_retry_is_after_30_seconds_and_the_wait_stops_growing_at_an_hour() {
        assert_eq!(webhook_backoff(1), 30);
        assert_eq!(webhook_backoff(2), 60);
        assert_eq!(webhook_backoff(3), 120);
        assert_eq!(webhook_backoff(8), 3600);
        assert_eq!(webhook_backoff(500), 3600);
    }

    #[test]
    fn only_a_message_the_agent_calls_unacceptable_counts_toward_parking() {
        for ok in [400, 401, 403, 404, 413, 422] {
            assert!(is_rejection(StatusCode::from_u16(ok).unwrap()), "{ok}");
        }
        // An agent that is down for maintenance, overloaded, or unable to reach its owner's channel is not rejecting the message.
        for not in [408, 429, 500, 502, 503, 504] {
            assert!(!is_rejection(StatusCode::from_u16(not).unwrap()), "{not}");
        }
    }
    #[test]
    fn outage_and_backpressure_do_not_consume_the_rejection_budget() {
        let db = crate::store::open(std::path::Path::new(":memory:")).unwrap();
        db.execute(
            "INSERT INTO received(group_id,handle,type,body,received) VALUES (X'01','a','note@1','{}',0)",
            [],
        )
        .unwrap();
        for i in 1..=15 {
            assert_eq!(
                webhook_failure(&db, 1, StatusCode::SERVICE_UNAVAILABLE).unwrap(),
                (i, false)
            );
        }
        assert_eq!(webhook_failure(&db, 1, StatusCode::BAD_REQUEST).unwrap(), (1, false));
        assert_eq!(
            webhook_failure(&db, 1, StatusCode::TOO_MANY_REQUESTS).unwrap(),
            (1, false)
        );
        for i in 1..=12 {
            assert_eq!(webhook_failure(&db, 1, StatusCode::BAD_REQUEST).unwrap(), (i, i == 12));
        }
    }

    #[test]
    fn expired_messages_never_wait_for_the_queue_head_and_terminal_writes_are_atomic() {
        let db = crate::store::open(std::path::Path::new(":memory:")).unwrap();
        for (id, expires) in [(1, 200), (2, 100)] {
            db.execute(
                "INSERT INTO approvals(id,group_id,handle,envelope,requested_by,created,state)
                VALUES (?1,X'01','a',?1,'tester',0,'auto')",
                [id],
            )
            .unwrap();
            db.execute(
                "INSERT INTO outbox(id,group_id,url,msg,expires,next_try,kind,envelope)
                VALUES (?1,X'01','test',X'',?2,300,'app',?1)",
                [id, expires],
            )
            .unwrap();
        }
        expire_queued(&db, 100).unwrap();
        let state = |id: i64| -> (String, String, String) {
            db.query_row(
                "SELECT delivery,o.state,o.envelope FROM approvals a JOIN outbox o ON o.id=a.id WHERE o.id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
        };
        assert_eq!(state(2), ("expired".into(), "expired".into(), "".into()));
        db.execute_batch("CREATE TRIGGER refuse BEFORE UPDATE ON outbox BEGIN SELECT RAISE(ABORT,'fault'); END;")
            .unwrap();
        let q = Queued {
            id: 1,
            group_id: vec![1],
            url: "test".into(),
            kind: "app".into(),
            msg: vec![],
            envelope: "1".into(),
            tries: 0,
            epoch: 0,
        };
        assert!(finish(&db, &q, "failed", "test").is_err());
        assert_eq!(state(1), ("".into(), "queued".into(), "1".into()));
    }
}
