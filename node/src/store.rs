//! Node state in SQLite (separate file from the MLS state).

use rusqlite::Connection;

/// Bump when the schema changes, and add a step to `MIGRATIONS`.
pub const SCHEMA_VERSION: i64 = 13;

/// The first public schema. Databases from earlier pre-releases are refused: the protocol
/// changed incompatibly with the rename to Messagentic, so their keys and groups can't be
/// carried over anyway.
const BASELINE: i64 = 11;

/// One upgrade step, from version `from` to `from + 1`. Runs inside a transaction; must be
/// idempotent (check with `has_column` before altering), so a step interrupted by a crash
/// can simply run again.
type Step = fn(&Connection) -> rusqlite::Result<()>;

/// Upgrade steps, in order.
const MIGRATIONS: &[(i64, Step)] = &[(11, add_received_notified), (12, add_webhook_retry)];

/// 11 -> 12: track which received messages the owner has been told about. Messages already
/// stored count as told, so upgrading doesn't send a notice for old mail.
fn add_received_notified(c: &Connection) -> rusqlite::Result<()> {
    if !has_column(c, "received", "notified")? {
        c.execute_batch(
            "ALTER TABLE received ADD COLUMN notified INTEGER NOT NULL DEFAULT 0;
             UPDATE received SET notified = 1;",
        )?;
    }
    Ok(())
}

/// 12 -> 13: a webhook push that the agent refuses is retried per message with a growing delay
/// and then parked, so one bad payload can't hold back the messages behind it.
fn add_webhook_retry(c: &Connection) -> rusqlite::Result<()> {
    if !has_column(c, "received", "webhook_tries")? {
        c.execute_batch("ALTER TABLE received ADD COLUMN webhook_tries INTEGER NOT NULL DEFAULT 0;")?;
    }
    if !has_column(c, "received", "webhook_next")? {
        c.execute_batch("ALTER TABLE received ADD COLUMN webhook_next INTEGER NOT NULL DEFAULT 0;")?;
    }
    Ok(())
}

pub fn open(path: &std::path::Path) -> anyhow::Result<Connection> {
    let c = Connection::open(path)?;
    let has_tables: bool = c.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'connections')",
        [],
        |r| r.get(0),
    )?;
    if has_tables {
        migrate(&c, MIGRATIONS, SCHEMA_VERSION).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    }
    c.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA foreign_keys=ON;
         CREATE TABLE IF NOT EXISTS invites (
           id TEXT PRIMARY KEY, invite_key BLOB NOT NULL, exp INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
         -- incoming connection requests waiting for this person's approval
         CREATE TABLE IF NOT EXISTS requests (
           id TEXT PRIMARY KEY, handle TEXT NOT NULL, identity TEXT NOT NULL, url TEXT NOT NULL,
           node_key BLOB NOT NULL, key_package BLOB NOT NULL, created INTEGER NOT NULL,
           state TEXT NOT NULL DEFAULT 'pending', claimed INTEGER NOT NULL DEFAULT 0,
           notified INTEGER NOT NULL DEFAULT 0, recovery TEXT NOT NULL DEFAULT '');
         -- invites this node accepted, waiting for the inviter's Welcome
         CREATE TABLE IF NOT EXISTS accepts (
           identity TEXT PRIMARY KEY, handle TEXT NOT NULL, url TEXT NOT NULL,
           node_key BLOB NOT NULL, created INTEGER NOT NULL, recovery TEXT NOT NULL DEFAULT '',
           expires INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE IF NOT EXISTS connections (
           group_id BLOB PRIMARY KEY, handle TEXT NOT NULL UNIQUE, identity TEXT NOT NULL UNIQUE, url TEXT NOT NULL,
           node_key BLOB NOT NULL, safety TEXT NOT NULL, created INTEGER NOT NULL,
           inbound TEXT NOT NULL DEFAULT '[\"update.announce@1\",\"note@1\",\"request@1\"]',
           quota_per_day INTEGER NOT NULL DEFAULT 50, recovery TEXT NOT NULL DEFAULT '',
           checked INTEGER NOT NULL DEFAULT 0, rotate_attempt INTEGER NOT NULL DEFAULT 0,
           updated INTEGER NOT NULL DEFAULT 0, key_check INTEGER NOT NULL DEFAULT 0,
           outbound TEXT NOT NULL DEFAULT 'approve',
           -- 0 until the contact is known to have this connection too (see confirm_connection)
           confirmed INTEGER NOT NULL DEFAULT 1);
         -- after `messagentic recover`: former contacts to move to the new identity
         CREATE TABLE IF NOT EXISTS rotations_out (
           handle TEXT PRIMARY KEY, url TEXT NOT NULL, identity TEXT NOT NULL, node_key BLOB NOT NULL,
           recovery TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'queued', tries INTEGER NOT NULL DEFAULT 0,
           next_try INTEGER NOT NULL DEFAULT 0, expires INTEGER NOT NULL, last_error TEXT);
         CREATE TABLE IF NOT EXISTS seen (
           group_id BLOB NOT NULL, msg_id TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY (group_id, msg_id));
         -- outcome of each processed delivery, so a resend gets the same answer
         CREATE TABLE IF NOT EXISTS processed (
           group_id BLOB NOT NULL, digest BLOB NOT NULL, status INTEGER NOT NULL, ts INTEGER NOT NULL,
           body TEXT NOT NULL DEFAULT '{}', PRIMARY KEY (group_id, digest));
         -- delivery attempts, for rate limiting before any decryption work
         CREATE TABLE IF NOT EXISTS attempts (group_id BLOB NOT NULL, ts INTEGER NOT NULL, kind TEXT NOT NULL DEFAULT 'auth');
         CREATE INDEX IF NOT EXISTS attempts_by_group ON attempts (group_id, ts);
         CREATE TABLE IF NOT EXISTS received (
           id INTEGER PRIMARY KEY AUTOINCREMENT, group_id BLOB NOT NULL, handle TEXT NOT NULL, type TEXT NOT NULL,
           body TEXT NOT NULL, received INTEGER NOT NULL, acked INTEGER NOT NULL DEFAULT 0,
           webhook_done INTEGER NOT NULL DEFAULT 0,
           webhook_tries INTEGER NOT NULL DEFAULT 0, webhook_next INTEGER NOT NULL DEFAULT 0,
           -- whether the owner has had a phone notice for it (MESSAGENTIC_NOTIFY_URL)
           notified INTEGER NOT NULL DEFAULT 0,
           -- the envelope id (an agent answers a question by it), and for an answer, our question
           env_id TEXT NOT NULL DEFAULT '', context TEXT NOT NULL DEFAULT '');
         -- open questions, both ways: 'out' we asked (one answer accepted), 'in' we were asked
         CREATE TABLE IF NOT EXISTS questions (
           env_id TEXT NOT NULL, dir TEXT NOT NULL, group_id BLOB NOT NULL, text TEXT NOT NULL,
           options TEXT NOT NULL, expires INTEGER NOT NULL, answered INTEGER NOT NULL DEFAULT 0,
           PRIMARY KEY (env_id, dir));
         -- outgoing envelopes waiting for this person's approval
         CREATE TABLE IF NOT EXISTS approvals (
           id TEXT PRIMARY KEY, group_id BLOB NOT NULL, handle TEXT NOT NULL, envelope TEXT NOT NULL,
           requested_by TEXT NOT NULL, created INTEGER NOT NULL, state TEXT NOT NULL DEFAULT 'pending',
           notified INTEGER NOT NULL DEFAULT 0,
           -- '' (not yet), 'delivered', 'failed' or 'expired'
           delivery TEXT NOT NULL DEFAULT '', delivered_at INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE IF NOT EXISTS outbox (
           id INTEGER PRIMARY KEY AUTOINCREMENT, group_id BLOB NOT NULL, url TEXT NOT NULL, msg BLOB NOT NULL,
           expires INTEGER NOT NULL, next_try INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0,
           state TEXT NOT NULL DEFAULT 'queued', last_error TEXT,
           kind TEXT NOT NULL DEFAULT 'mls', envelope TEXT NOT NULL DEFAULT '',
           epoch INTEGER NOT NULL DEFAULT 0, forced INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE IF NOT EXISTS tokens (
           hash BLOB PRIMARY KEY, name TEXT NOT NULL, scope TEXT NOT NULL, created INTEGER NOT NULL,
           expires INTEGER NOT NULL DEFAULT 0); -- 0 = never
         CREATE TABLE IF NOT EXISTS audit (
           ts INTEGER NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL);",
    )?;
    c.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    Ok(c)
}

/// Bring an existing database from its version up to `target`, one step at a time.
fn migrate(c: &Connection, steps: &[(i64, Step)], target: i64) -> anyhow::Result<()> {
    let version = |c: &Connection| -> rusqlite::Result<i64> { c.query_row("PRAGMA user_version", [], |r| r.get(0)) };
    let mut v = version(c)?;
    anyhow::ensure!(
        v >= BASELINE,
        "schema version {v} comes from a pre-release before {BASELINE}, which this build can't \
         upgrade; re-initialize the node"
    );
    anyhow::ensure!(
        v <= target,
        "schema version {v} is newer than this build ({target}); run a newer release"
    );
    while v < target {
        let step = steps
            .iter()
            .find(|(from, _)| *from == v)
            .ok_or_else(|| anyhow::anyhow!("no upgrade step from schema version {v}"))?
            .1;
        c.execute_batch("BEGIN")?;
        let applied = step(c).and_then(|()| c.pragma_update(None, "user_version", v + 1));
        match applied {
            Ok(()) => c.execute_batch("COMMIT")?,
            Err(e) => {
                let _ = c.execute_batch("ROLLBACK");
                return Err(anyhow::anyhow!("upgrade from schema version {v} failed: {e}"));
            }
        }
        v = version(c)?;
    }
    Ok(())
}

/// Whether `table` has a column named `col` (table names here are fixed, never input).
/// For migration steps, so they can check before altering.
fn has_column(c: &Connection, table: &str, col: &str) -> rusqlite::Result<bool> {
    c.query_row(
        &format!("SELECT EXISTS (SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1)"),
        [col],
        |r| r.get(0),
    )
}

pub fn audit(c: &Connection, event: &str, detail: &str) {
    let _ = c.execute(
        "INSERT INTO audit (ts, event, detail) VALUES (?1, ?2, ?3)",
        rusqlite::params![crate::util::now(), event, detail],
    );
    tracing::info!(event, detail, "audit");
}

/// Record that a message from a contact was refused, and why, so "they say they sent it" can be
/// answered from the audit log. One row per contact and reason per hour: a contact who keeps
/// sending refused messages can't fill the table.
pub fn audit_refusal(c: &Connection, handle: &str, reason: &str) {
    let detail = format!("{handle}: {reason}");
    let t = crate::util::now();
    let fresh = c
        .execute(
            "INSERT INTO audit (ts, event, detail) SELECT ?1, 'refused', ?2
              WHERE NOT EXISTS (SELECT 1 FROM audit WHERE event = 'refused' AND detail = ?2 AND ts > ?3)",
            rusqlite::params![t, detail, t - 3600],
        )
        .unwrap_or(0);
    if fresh == 1 {
        tracing::warn!(handle, reason, "refused a message from a contact");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(c: &Connection) -> i64 {
        c.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn a_new_database_gets_the_current_schema_and_reopens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        assert_eq!(version(&open(&path).unwrap()), SCHEMA_VERSION);
        assert_eq!(version(&open(&path).unwrap()), SCHEMA_VERSION);
    }

    #[test]
    fn databases_from_before_the_baseline_or_from_the_future_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        for v in [BASELINE - 1, SCHEMA_VERSION + 1] {
            let path = dir.path().join(format!("t{v}.db"));
            open(&path).unwrap().pragma_update(None, "user_version", v).unwrap();
            let e = open(&path).unwrap_err().to_string();
            assert!(e.contains(&format!("schema version {v}")), "{e}");
        }
    }

    // A pretend future step, to exercise the upgrade loop.
    fn add_note_column(c: &Connection) -> rusqlite::Result<()> {
        if !has_column(c, "connections", "note")? {
            c.execute_batch("ALTER TABLE connections ADD COLUMN note TEXT NOT NULL DEFAULT ''")?;
        }
        Ok(())
    }

    fn broken_step(c: &Connection) -> rusqlite::Result<()> {
        c.execute_batch("ALTER TABLE connections ADD COLUMN half TEXT; SELECT * FROM no_such_table")
    }

    #[test]
    fn upgrade_steps_run_in_order_and_roll_back_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let c = open(&dir.path().join("t.db")).unwrap();
        let steps: &[(i64, Step)] = &[(SCHEMA_VERSION, add_note_column)];
        migrate(&c, steps, SCHEMA_VERSION + 1).unwrap();
        assert_eq!(version(&c), SCHEMA_VERSION + 1);
        assert!(has_column(&c, "connections", "note").unwrap());
        // Idempotent: running the step again changes nothing.
        add_note_column(&c).unwrap();

        // A failing step leaves the database exactly as it was.
        let steps: &[(i64, Step)] = &[(SCHEMA_VERSION + 1, broken_step)];
        assert!(migrate(&c, steps, SCHEMA_VERSION + 2).is_err());
        assert_eq!(version(&c), SCHEMA_VERSION + 1);
        assert!(!has_column(&c, "connections", "half").unwrap());
        // And a missing step is an error, not a silent skip.
        assert!(migrate(&c, &[], SCHEMA_VERSION + 2).is_err());
    }

    #[test]
    fn upgrading_to_12_does_not_announce_old_messages() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        {
            // Build a version-11 database: today's schema minus the new column.
            let c = open(&path).unwrap();
            c.execute(
                "INSERT INTO received (group_id, handle, type, body, received) VALUES (x'00', 'a@b.c', 'note@1', '{}', 1)",
                [],
            )
            .unwrap();
            c.execute_batch("ALTER TABLE received DROP COLUMN notified").unwrap();
            c.pragma_update(None, "user_version", 11).unwrap();
        }
        let c = open(&path).unwrap();
        assert_eq!(version(&c), SCHEMA_VERSION);
        let unannounced: i64 = c
            .query_row("SELECT COUNT(*) FROM received WHERE notified = 0", [], |r| r.get(0))
            .unwrap();
        assert_eq!(unannounced, 0);
    }

    #[test]
    fn upgrading_from_12_adds_the_webhook_retry_columns() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        {
            let c = open(&path).unwrap();
            c.execute(
                "INSERT INTO received (group_id, handle, type, body, received) VALUES (x'00', 'a@b.c', 'note@1', '{}', 1)",
                [],
            )
            .unwrap();
            c.execute_batch(
                "ALTER TABLE received DROP COLUMN webhook_tries; ALTER TABLE received DROP COLUMN webhook_next",
            )
            .unwrap();
            c.pragma_update(None, "user_version", 12).unwrap();
        }
        let c = open(&path).unwrap();
        assert_eq!(version(&c), SCHEMA_VERSION);
        let (tries, next): (i64, i64) = c
            .query_row("SELECT webhook_tries, webhook_next FROM received", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!((tries, next), (0, 0));
    }

    #[test]
    fn a_refusal_is_audited_once_an_hour_per_contact_and_reason() {
        let dir = tempfile::tempdir().unwrap();
        let c = open(&dir.path().join("t.db")).unwrap();
        for _ in 0..5 {
            audit_refusal(&c, "bob@example.com", "quota_exceeded");
        }
        audit_refusal(&c, "bob@example.com", "decrypt_failed");
        audit_refusal(&c, "carol@example.com", "quota_exceeded");
        let n: i64 = c
            .query_row("SELECT COUNT(*) FROM audit WHERE event = 'refused'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 3);
    }
}
