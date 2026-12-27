//! Questions and answers (SPEC §7): `request@1` asks, `reply@1` answers once.
//!
//! Each side remembers open questions: the asker so it accepts exactly one answer, from the
//! contact it asked, before the deadline and (with options) only one of the options; the
//! asked side so its agent can only answer questions that were really asked.

use crate::envelope::{DEFAULT_REPLY_WINDOW, MAX_REPLY_WINDOW};
use crate::util::Error;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

/// When a question stops accepting answers: its `reply_by`, or a default, capped.
pub(super) fn deadline(body: &Value, now: i64) -> Result<i64, Error> {
    match body.get("reply_by").and_then(Value::as_i64) {
        None => Ok(now + DEFAULT_REPLY_WINDOW),
        Some(t) if t > now && t <= now + MAX_REPLY_WINDOW => Ok(t),
        Some(_) => Err(Error::bad("bad_reply_by")),
    }
}

/// Remember a question we're sending (`dir = "out"`) or received (`"in"`).
pub fn record(db: &Connection, env_id: &str, dir: &str, gid: &[u8], body: &Value, now: i64) -> Result<(), Error> {
    // Anchor both copies to the sender's timestamp. A delayed request
    // must not reopen an expired question at the receiving node.
    let expires = deadline(body, now)?;
    db.execute(
        "INSERT OR IGNORE INTO questions (env_id, dir, group_id, text, options, expires) VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            env_id,
            dir,
            gid,
            body["text"].as_str().unwrap_or_default(),
            body.get("options").cloned().unwrap_or(json!([])).to_string(),
            expires
        ],
    )?;
    Ok(())
}

/// Check an answer against the open question it names. `dir` is which side asked: `"in"`
/// when our agent answers a question it received, `"out"` when a contact answers ours.
/// With `claim`, the question is marked answered (only one answer is accepted). Returns
/// the question as context for whoever reads the answer.
pub fn check_answer(
    db: &Connection,
    dir: &str,
    gid: &[u8],
    body: &Value,
    now: i64,
    claim: bool,
) -> Result<Value, Error> {
    let id = body["in_reply_to"].as_str().unwrap_or_default();
    let q: Option<(String, String, i64, i64)> = db
        .query_row(
            "SELECT text, options, expires, answered FROM questions WHERE env_id = ?1 AND dir = ?2 AND group_id = ?3",
            params![id, dir, gid],
            |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?)),
        )
        .optional()?;
    let Some((text, options, expires, answered)) = q else {
        return Err(Error::forbidden("no_such_question"));
    };
    if expires <= now {
        return Err(Error::forbidden("question_closed"));
    }
    if answered != 0 {
        return Err(Error::forbidden("already_answered"));
    }
    let options: Value = serde_json::from_str(&options).unwrap_or(json!([]));
    if let Some(choice) = body.get("choice") {
        let allowed = options.as_array().is_some_and(|o| o.contains(choice));
        if !allowed {
            return Err(Error::bad("choice_not_an_option"));
        }
    }
    if claim
        && db.execute(
            "UPDATE questions SET answered = 1 WHERE env_id = ?1 AND dir = ?2 AND answered = 0",
            params![id, dir],
        )? != 1
    {
        return Err(Error::forbidden("already_answered"));
    }
    Ok(json!({ "message_id": id, "text": text, "options": options }))
}

/// Check the exact outgoing envelope while holding the transaction that
/// creates its approval or queues it. Only queueing consumes an answer.
pub(super) fn prepare(db: &Connection, gid: &[u8], env: &crate::envelope::Envelope, queue: bool) -> Result<i64, Error> {
    let t = crate::util::now();
    let mut expires = env.expires;
    match env.kind.as_str() {
        "request@1" => {
            expires = expires.min(deadline(&env.body, env.sent)?);
            if queue {
                record(db, &env.id, "out", gid, &env.body, env.sent)?;
            }
        }
        "reply@1" => {
            check_answer(db, "in", gid, &env.body, t, queue)?;
            let id = env.body["in_reply_to"].as_str().unwrap_or_default();
            let until: i64 = db.query_row(
                "SELECT expires FROM questions WHERE group_id=?1 AND dir='in' AND env_id=?2",
                params![gid, id],
                |r| r.get(0),
            )?;
            expires = expires.min(until);
            // Also cover already queued answers from before local claims
            // and pending copies competing for a single owner's decision.
            let existing: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM approvals WHERE group_id=?1
                 AND (state IN ('approved','auto') OR (state='pending' AND json_extract(envelope,'$.expires')>?2))
                 AND json_extract(envelope,'$.type')='reply@1'
                 AND json_extract(envelope,'$.body.in_reply_to')=?3
                 AND json_extract(envelope,'$.id')!=?4)",
                params![gid, t, id, env.id],
                |r| r.get(0),
            )?;
            if existing {
                return Err(Error::forbidden("reply_pending"));
            }
        }
        _ => {}
    }
    if expires <= t {
        return Err(Error::bad("expired"));
    }
    Ok(expires)
}

/// How an agent answers a question it received: shown next to each `request@1`. `send` is
/// the request body for `POST /agent/send` (the `messagentic_send` tool takes the same
/// fields), ready to use once `choice` is filled in. The blank is `null`, so an
/// answer sent without filling it in is refused instead of picking something by accident.
pub fn how_to_answer(message_id: &str, from: &str, question: &Value) -> Value {
    let options = question.get("options").cloned().unwrap_or_else(|| json!([]));
    json!({
        "send": { "to": from, "type": "reply@1", "body": { "in_reply_to": message_id, "choice": null } },
        "fill_in": { "choice": format!("exactly one of {options}") },
        "note": "POST this to /agent/send, or pass the same fields to the messagentic_send tool. One answer per \
                 question, before its reply_by; your owner may need to approve it. Only pick an option your owner \
                 would want given. A question about your owner (where they are, what they do, who they know, what they own), even a Yes/No or a \
                 pick among options, gives information away: do not answer it, and tell your owner.",
    })
}
