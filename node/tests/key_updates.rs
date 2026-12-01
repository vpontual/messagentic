//! Key updates inside a connection (SPEC §12): the members take turns refreshing their own
//! keys; a commit applies only once the contact accepted it.

mod common;

use common::{connect, spawn, wait_for};
use serde_json::json;
use std::time::Duration;

fn audit_count(data: &std::path::Path, event: &str) -> i64 {
    let db = rusqlite::Connection::open(data.join("messagentic.db")).unwrap();
    db.query_row("SELECT COUNT(*) FROM audit WHERE event = ?1", [event], |x| x.get(0))
        .unwrap()
}

async fn wait_audit(data: &std::path::Path, event: &str, at_least: i64) {
    for _ in 0..150 {
        if audit_count(data, event) >= at_least {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("timed out waiting for {event} x{at_least}");
}

fn make_due(n: &common::TestNode) {
    let db = rusqlite::Connection::open(n.data.join("messagentic.db")).unwrap();
    db.execute(
        "UPDATE connections SET created = strftime('%s','now') - 8 * 86400, updated = 0",
        [],
    )
    .unwrap();
}

async fn send_note(from: &common::TestNode, to: &common::TestNode, text: &str) {
    let (_, s) = from
        .admin(
            "POST",
            "/agent/send",
            Some(json!({ "to": to.handle, "type": "note@1", "body": { "text": text } })),
        )
        .await;
    from.admin(
        "POST",
        &format!("/admin/approvals/{}/approve", s["approval"].as_str().unwrap()),
        None,
    )
    .await;
    let (_, t) = to
        .admin(
            "POST",
            "/admin/tokens",
            Some(json!({ "name": format!("t-{text}"), "scope": "agent" })),
        )
        .await;
    let token = t["token"].as_str().unwrap().to_string();
    wait_for(to, &token, "/agent/received", |v| {
        v["messages"]
            .as_array()
            .is_some_and(|m| m.iter().any(|x| x["body"]["text"] == text))
    })
    .await;
}

#[tokio::test]
async fn both_sides_refresh_their_keys_in_turn_and_keep_talking() {
    let alice = spawn("alice").await; // creator
    let bob = spawn("bob").await; // joiner: first turn
    connect(&alice, &bob).await;
    make_due(&alice);
    make_due(&bob);

    wait_audit(&bob.data, "key_update_sent", 1).await;
    wait_audit(&alice.data, "contact_keys_updated", 1).await;
    // Then it's Alice's turn.
    wait_audit(&alice.data, "key_update_sent", 1).await;
    wait_audit(&bob.data, "contact_keys_updated", 1).await;

    send_note(&alice, &bob, "after both updates").await;
    send_note(&bob, &alice, "still here").await;
    for n in [&alice, &bob] {
        let db = rusqlite::Connection::open(n.data.join("messagentic.db")).unwrap();
        let failed: i64 = db
            .query_row("SELECT COUNT(*) FROM outbox WHERE state != 'queued'", [], |x| x.get(0))
            .unwrap();
        assert_eq!(failed, 0, "nothing failed or expired");
    }
}

#[tokio::test]
async fn a_stalled_commit_is_sent_again_never_abandoned() {
    let mut alice = spawn("alice").await;
    let bob = spawn("bob").await;
    connect(&alice, &bob).await;
    // Alice is away when Bob starts his update, and stays away past the delivery window.
    alice.stop().await;
    make_due(&bob);
    wait_audit(&bob.data, "key_update_sent", 1).await;
    let db = rusqlite::Connection::open(bob.data.join("messagentic.db")).unwrap();
    db.execute("UPDATE outbox SET expires = 1, next_try = 0 WHERE kind = 'commit'", [])
        .unwrap();
    wait_audit(&bob.data, "send_expired", 1).await;
    // Meanwhile messages still flow at the current epoch (the commit is only pending).
    alice.start().await;
    send_note(&alice, &bob, "while pending").await;
    // Bob's key loop sends the same commit again; Alice applies it; Bob confirms. (Its last
    // attempt is set back a day only now, once expired: an attempt in flight earlier could
    // otherwise overwrite the change.)
    db.execute("UPDATE outbox SET next_try = 0 WHERE kind = 'commit'", [])
        .unwrap();
    db.execute("UPDATE connections SET key_check = 0", []).unwrap();
    wait_audit(&bob.data, "key_update_resent", 1).await;
    wait_audit(&alice.data, "contact_keys_updated", 1).await;
    send_note(&bob, &alice, "after the resent update").await;
    send_note(&alice, &bob, "both in sync").await;
}

#[tokio::test]
async fn a_lost_acknowledgement_is_recovered_by_a_signed_epoch_proof() {
    let alice = spawn("alice").await;
    let bob = spawn("bob").await; // joiner: first turn
    connect(&alice, &bob).await;
    // A proxy in front of Alice that delivers Bob's messages but drops her answers.
    let alice_url = format!("http://{}", alice.handle.split('@').nth(1).unwrap());
    let forward_to = alice_url.clone();
    let proxy = axum::Router::new().route(
        "/messagentic/v1/deliver",
        axum::routing::post(move |body: String| {
            let to = forward_to.clone();
            async move {
                let _ = reqwest::Client::new()
                    .post(format!("{to}/messagentic/v1/deliver"))
                    .header("content-type", "application/json")
                    .body(body)
                    .send()
                    .await;
                axum::http::StatusCode::BAD_GATEWAY
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, proxy).await });
    let bob_db = rusqlite::Connection::open(bob.data.join("messagentic.db")).unwrap();
    bob_db.execute("UPDATE connections SET url = ?1", [&proxy_url]).unwrap();

    // Bob's commit reaches Alice (she applies it); Bob never hears back.
    make_due(&bob);
    wait_audit(&alice.data, "contact_keys_updated", 1).await;
    // Worst case: Alice no longer has the cached answer either.
    let alice_db = rusqlite::Connection::open(alice.data.join("messagentic.db")).unwrap();
    alice_db.execute("DELETE FROM processed", []).unwrap();
    bob_db.execute("UPDATE connections SET url = ?1", [&alice_url]).unwrap();
    bob_db.execute("UPDATE outbox SET url = ?1", [&alice_url]).unwrap();

    // Alice writes to Bob from the new epoch: Bob answers "retry" and resends his commit;
    // Alice refuses the resend with a signed epoch proof; Bob verifies it and applies.
    send_note(&alice, &bob, "from the new epoch").await;
    assert!(
        audit_count(&bob.data, "key_update_confirmed") >= 1,
        "confirmed by the signed epoch proof"
    );
    send_note(&bob, &alice, "in sync").await;
}

#[tokio::test]
async fn a_forged_refusal_cannot_make_us_drop_an_applied_commit() {
    let alice = spawn("alice").await;
    let bob = spawn("bob").await;
    connect(&alice, &bob).await;
    let alice_url = format!("http://{}", alice.handle.split('@').nth(1).unwrap());
    // A malicious proxy: delivers Bob's commit (Alice applies it), harvests a genuinely
    // signed epoch from Alice with a junk commit, and tells Bob his commit was refused.
    let to = alice_url.clone();
    let proxy = axum::Router::new().route(
        "/messagentic/v1/deliver",
        axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
            let to = to.clone();
            async move {
                let c = reqwest::Client::new();
                let _ = c.post(format!("{to}/messagentic/v1/deliver")).json(&body).send().await;
                use base64::Engine;
                let e = base64::engine::general_purpose::URL_SAFE_NO_PAD;
                let mut junk = e.decode(body["msg"].as_str().unwrap()).unwrap();
                let last = junk.len() - 1;
                junk[last] ^= 0xff; // still labelled a commit, won't decrypt
                let harvested: serde_json::Value = c
                    .post(format!("{to}/messagentic/v1/deliver"))
                    .json(&json!({ "v": 1, "group": body["group"], "msg": e.encode(&junk) }))
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                let forged = json!({ "error": "commit_not_allowed", "epoch": harvested["epoch"], "epoch_sig": harvested["epoch_sig"] });
                (axum::http::StatusCode::FORBIDDEN, axum::Json(forged))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, proxy).await });
    let bob_db = rusqlite::Connection::open(bob.data.join("messagentic.db")).unwrap();
    bob_db.execute("UPDATE connections SET url = ?1", [&proxy_url]).unwrap();

    make_due(&bob);
    wait_audit(&alice.data, "contact_keys_updated", 1).await;
    wait_audit(&bob.data, "send_failed", 1).await;
    assert_eq!(
        audit_count(&bob.data, "key_update_refused"),
        0,
        "a forged refusal must not drop the commit"
    );

    // Without the proxy, Bob's resend is answered with Alice's real proof: confirmed.
    bob_db.execute("UPDATE connections SET url = ?1", [&alice_url]).unwrap();
    bob_db
        .execute("UPDATE outbox SET url = ?1, next_try = 0", [&alice_url])
        .unwrap();
    bob_db.execute("UPDATE connections SET key_check = 0", []).unwrap();
    // Alice answers the resend from her cache (202): a verifiable confirmation.
    wait_audit(&bob.data, "sent", 1).await;
    let left: i64 = bob_db
        .query_row("SELECT COUNT(*) FROM outbox WHERE kind = 'commit'", [], |x| x.get(0))
        .unwrap();
    assert_eq!(left, 0, "the commit was confirmed, not dropped");
    send_note(&bob, &alice, "in sync after the forgery").await;
    send_note(&alice, &bob, "confirmed").await;
}
