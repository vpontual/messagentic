//! The owner's approval page, its sign-in tokens, and owner notifications.

mod common;

use common::{connect, spawn};
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[tokio::test]
async fn page_is_served_with_strict_headers() {
    let n = spawn("solo").await;
    let r = reqwest::get(format!("{}/ui", n.private)).await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let csp = r.headers()["content-security-policy"].to_str().unwrap().to_string();
    assert!(
        csp.contains("script-src 'self'") && csp.contains("frame-ancestors 'none'"),
        "{csp}"
    );
    let html = r.text().await.unwrap();
    assert!(html.contains("viewport-fit=cover"));
    assert!(!html.contains("<script>"), "no inline scripts (CSP forbids them)");
    for asset in ["/ui/app.js", "/ui/app.css", "/ui/manifest.webmanifest"] {
        assert_eq!(
            reqwest::get(format!("{}{asset}", n.private))
                .await
                .unwrap()
                .status()
                .as_u16(),
            200,
            "{asset}"
        );
    }
}

async fn sign_in(n: &common::TestNode) -> String {
    let (s, c) = n.admin("POST", "/admin/ui-code", None).await;
    assert_eq!(s, 200);
    let code = c["code"].as_str().unwrap().to_string();
    let r = reqwest::Client::new()
        .post(format!("{}/ui/session", n.private))
        .json(&json!({ "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let token = r.json::<serde_json::Value>().await.unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    // The code works once.
    let again = reqwest::Client::new()
        .post(format!("{}/ui/session", n.private))
        .json(&json!({ "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(again.status().as_u16(), 401, "a sign-in code must work only once");
    token
}

#[tokio::test]
async fn approval_page_session_is_narrow_and_revocable() {
    let n = spawn("solo").await;
    let session = sign_in(&n).await;
    // Can see and act on the approval queue…
    assert_eq!(n.call("GET", "/admin/approvals", &session, None).await.0, 200);
    assert_eq!(n.call("GET", "/admin/requests", &session, None).await.0, 200);
    assert_eq!(n.call("GET", "/admin/connections", &session, None).await.0, 200);
    // …and nothing else: no new tokens, sign-in codes, invites, policy or disconnects.
    for (method, path) in [
        ("POST", "/admin/tokens"),
        ("GET", "/admin/tokens"),
        ("POST", "/admin/ui-code"),
        ("POST", "/admin/invite"),
        ("POST", "/admin/policy"),
        ("POST", "/admin/disconnect"),
        ("POST", "/admin/accept"),
    ] {
        let (s, _) = n.call(method, path, &session, Some(json!({}))).await;
        assert!(
            s == 403 || s == 422,
            "{method} {path} must be refused for an approval session, got {s}"
        );
    }
    // Signing out revokes it on the node.
    assert_eq!(n.call("POST", "/admin/session/end", &session, None).await.0, 200);
    assert_eq!(n.call("GET", "/admin/approvals", &session, None).await.0, 401);
}

#[tokio::test]
async fn sessions_expire_and_tokens_can_be_revoked() {
    let n = spawn("solo").await;
    let session = sign_in(&n).await;
    let db = rusqlite::Connection::open(n.data.join("messagentic.db")).unwrap();
    db.execute(
        "UPDATE tokens SET expires = strftime('%s','now') - 1 WHERE scope = 'approver'",
        [],
    )
    .unwrap();
    assert_eq!(
        n.call("GET", "/admin/approvals", &session, None).await.0,
        401,
        "an expired session is refused"
    );

    let (_, t) = n
        .admin(
            "POST",
            "/admin/tokens",
            Some(json!({ "name": "old-agent", "scope": "agent" })),
        )
        .await;
    let agent = t["token"].as_str().unwrap().to_string();
    let (_, list) = n.admin("GET", "/admin/tokens", None).await;
    let tokens = list["tokens"].as_array().unwrap();
    assert!(
        tokens
            .iter()
            .all(|t| t.get("token").is_none() && t.get("hash").is_none()),
        "secrets are never listed"
    );
    let id = tokens.iter().find(|t| t["name"] == "old-agent").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        n.admin("POST", &format!("/admin/tokens/{id}/revoke"), None).await.0,
        200
    );
    assert_eq!(
        n.call("GET", "/agent/contacts", &agent, None).await.0,
        401,
        "a revoked token is refused"
    );
    // The last admin token can't be revoked (that would lock the owner out).
    let admin_id = tokens.iter().find(|t| t["scope"] == "admin").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(
        n.admin("POST", &format!("/admin/tokens/{admin_id}/revoke"), None)
            .await
            .0,
        200
    );
}

#[tokio::test]
async fn owner_is_notified_without_content() {
    // A tiny receiver standing in for ntfy or similar.
    let got: Arc<Mutex<Vec<String>>> = Arc::default();
    let sink = got.clone();
    let app = axum::Router::new().route(
        "/notify",
        axum::routing::post(move |body: String| {
            let sink = sink.clone();
            async move {
                sink.lock().unwrap().push(body);
                "ok"
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/notify", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });

    let alice = common::spawn_with("alice", |c| c.notify_url = Some(url.clone())).await;
    let bob = spawn("bob").await;
    connect(&alice, &bob).await;
    let secret = "the actual message text";
    let (_, sent) = alice
        .admin(
            "POST",
            "/agent/send",
            Some(json!({ "to": bob.handle, "type": "note@1", "body": { "text": secret } })),
        )
        .await;
    assert!(sent["approval"].is_string());
    // Wait until the send (and the earlier connection request) has been announced, then
    // check nothing is announced again.
    let db = rusqlite::Connection::open(alice.data.join("messagentic.db")).unwrap();
    for _ in 0..60 {
        let waiting: i64 = db
            .query_row("SELECT COUNT(*) FROM approvals WHERE notified = 0", [], |x| x.get(0))
            .unwrap();
        if waiting == 0 && !got.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let msgs = got.lock().unwrap().clone();
    assert!(msgs.iter().any(|m| m.contains("waiting for your approval")), "{msgs:?}");
    assert!(
        !msgs.iter().any(|m| m.contains(secret)),
        "notifications must not carry message content"
    );
    assert!(
        !msgs.iter().any(|m| m.contains("bob")),
        "notifications must not name contacts"
    );
    let before = msgs.len();
    tokio::time::sleep(Duration::from_millis(4500)).await;
    assert_eq!(
        got.lock().unwrap().len(),
        before,
        "each item is announced once, not on every pass"
    );
}

/// A tiny receiver standing in for ntfy: returns its URL and what it has received.
async fn notice_sink() -> (String, Arc<Mutex<Vec<String>>>) {
    let got: Arc<Mutex<Vec<String>>> = Arc::default();
    let sink = got.clone();
    let app = axum::Router::new().route(
        "/notify",
        axum::routing::post(move |body: String| {
            let sink = sink.clone();
            async move {
                sink.lock().unwrap().push(body);
                "ok"
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/notify", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (url, got)
}

/// Alice sends Bob a note without approval; returns once Bob's node has stored it.
async fn note_to(alice: &common::TestNode, bob: &common::TestNode, text: &str) {
    let (s, _) = alice
        .admin(
            "POST",
            "/admin/outbound",
            Some(json!({ "handle": bob.handle, "mode": "auto" })),
        )
        .await;
    assert_eq!(s, 200);
    let (s, _) = alice
        .admin(
            "POST",
            "/agent/send",
            Some(json!({ "to": bob.handle, "type": "note@1", "body": { "text": text } })),
        )
        .await;
    assert_eq!(s, 202);
    let db = rusqlite::Connection::open(bob.data.join("messagentic.db")).unwrap();
    for _ in 0..100 {
        let n: i64 = db.query_row("SELECT COUNT(*) FROM received", [], |x| x.get(0)).unwrap();
        if n > 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the note never arrived");
}

#[tokio::test]
async fn owner_is_told_when_a_message_arrives_for_their_agent() {
    let (url, got) = notice_sink().await;
    let alice = spawn("alice").await;
    let bob = common::spawn_with("bob", |c| c.notify_url = Some(url.clone())).await;
    connect(&alice, &bob).await;
    let secret = "new testflight build is up";
    note_to(&alice, &bob, secret).await;
    for _ in 0..60 {
        if got.lock().unwrap().iter().any(|m| m.contains("new message")) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let msgs = got.lock().unwrap().clone();
    assert!(
        msgs.iter().any(|m| m.contains("1 new message for your agent")),
        "{msgs:?}"
    );
    assert!(
        !msgs.iter().any(|m| m.contains(secret) || m.contains("alice")),
        "{msgs:?}"
    );
    let before = msgs.len();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(got.lock().unwrap().len(), before, "a message is announced once");
}

#[tokio::test]
async fn message_notices_can_be_turned_off() {
    let (url, got) = notice_sink().await;
    let alice = spawn("alice").await;
    let bob = common::spawn_with("bob", |c| {
        c.notify_url = Some(url.clone());
        c.notify_messages = false;
    })
    .await;
    connect(&alice, &bob).await;
    note_to(&alice, &bob, "hello").await;
    // Long enough for at least two notifier passes.
    tokio::time::sleep(Duration::from_millis(4500)).await;
    let msgs = got.lock().unwrap().clone();
    assert!(!msgs.iter().any(|m| m.contains("new message")), "{msgs:?}");
    // And the message was still marked, so turning notices on later won't announce it.
    let db = rusqlite::Connection::open(bob.data.join("messagentic.db")).unwrap();
    let unannounced: i64 = db
        .query_row("SELECT COUNT(*) FROM received WHERE notified = 0", [], |x| x.get(0))
        .unwrap();
    assert_eq!(unannounced, 0);
}

#[tokio::test]
async fn history_says_whether_a_message_was_pushed_to_the_agents_webhook() {
    let (url, got) = notice_sink().await;
    let alice = spawn("alice").await;
    // Bob has a webhook (the sink accepts any POST); Carol has none.
    let bob = common::spawn_with("bob", |c| c.webhook_url = Some(url.clone())).await;
    let carol = spawn("carol").await;
    connect(&alice, &bob).await;
    connect(&alice, &carol).await;
    note_to(&alice, &bob, "hello bob").await;
    note_to(&alice, &carol, "hello carol").await;
    let pushed = |h: &serde_json::Value| {
        h["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["dir"] == "in")
            .map(|m| m["pushed"].clone())
    };
    // Bob's node pushes within a second or two; wait for the history to show it.
    let mut bob_pushed = serde_json::Value::Null;
    for _ in 0..80 {
        let (_, h) = bob.admin("GET", "/admin/history", None).await;
        bob_pushed = pushed(&h).unwrap_or(serde_json::Value::Null);
        if bob_pushed == true {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(bob_pushed, true, "a message pushed to the webhook says so");
    assert!(!got.lock().unwrap().is_empty(), "the webhook was really called");
    let (_, h) = carol.admin("GET", "/admin/history", None).await;
    assert_eq!(
        pushed(&h),
        Some(serde_json::Value::Bool(false)),
        "no webhook, nothing pushed"
    );
}
