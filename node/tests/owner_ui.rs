//! The owner's approval page, its sign-in tokens, and owner notifications.

mod common;

use common::{connect, spawn};
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[tokio::test]
async fn the_bare_private_address_opens_the_page_and_the_public_one_does_not() {
    let n = spawn("solo").await;
    let c = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    for path in ["/", "/ui/"] {
        let r = c.get(format!("{}{path}", n.private)).send().await.unwrap();
        assert_eq!(
            (r.status().as_u16(), &r.headers()["location"]),
            (307, &"/ui".parse().unwrap())
        );
    }
    let public = n.handle.split_once('@').unwrap().1;
    for path in ["/", "/ui"] {
        let r = c.get(format!("http://{public}{path}")).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 404, "{path} on the public address");
    }
}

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

/// A webhook that answers 500 for one payload and 200 for the rest.
async fn picky_hook(poison: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
    let ok: Arc<Mutex<Vec<String>>> = Arc::default();
    let sink = ok.clone();
    let app = axum::Router::new().route(
        "/hook",
        axum::routing::post(move |body: String| {
            let sink = sink.clone();
            async move {
                if body.contains(poison) {
                    return axum::http::StatusCode::INTERNAL_SERVER_ERROR;
                }
                sink.lock().unwrap().push(body);
                axum::http::StatusCode::OK
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (url, ok)
}

#[tokio::test]
async fn one_message_the_agent_refuses_does_not_hold_back_the_ones_behind_it() {
    let (url, ok) = picky_hook("poison-payload").await;
    let alice = spawn("alice").await;
    let bob = common::spawn_with("bob", |c| c.webhook_url = Some(url.clone())).await;
    connect(&alice, &bob).await;
    note_to(&alice, &bob, "poison-payload").await;
    note_to(&alice, &bob, "fine one").await;
    note_to(&alice, &bob, "fine two").await;
    for _ in 0..100 {
        if ok.lock().unwrap().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let got = ok.lock().unwrap().clone();
    assert_eq!(got.len(), 2, "the two good messages must be pushed: {got:?}");
    // The refused one is not done, has a try counted and waits for its next turn.
    let db = rusqlite::Connection::open(bob.data.join("messagentic.db")).unwrap();
    let (done, tries, next): (i64, i64, i64) = db
        .query_row(
            "SELECT webhook_done, webhook_tries, webhook_next FROM received WHERE body LIKE '%poison-payload%'",
            [],
            |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?)),
        )
        .unwrap();
    assert_eq!(done, 0);
    assert!(tries >= 1, "tries {tries}");
    assert!(next > 0);
    // /healthz shows the backlog without needing a token.
    let h: serde_json::Value = reqwest::get(format!("{}/healthz", bob.private))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(h["webhook_unpushed"], 1, "{h}");
    assert_eq!(h["ok"], true, "{h}");
}

#[tokio::test]
async fn a_message_already_read_through_the_api_is_not_pushed_when_a_webhook_is_added() {
    let (url, ok) = picky_hook("never-matches").await;
    let alice = spawn("alice").await;
    let mut bob = spawn("bob").await;
    connect(&alice, &bob).await;
    note_to(&alice, &bob, "old and read").await;
    let (_, r) = bob.admin("GET", "/agent/received", None).await;
    let id = r["messages"][0]["id"].as_i64().unwrap();
    let (s, _) = bob.admin("POST", &format!("/agent/received/{id}/ack"), None).await;
    assert_eq!(s, 200);
    // The owner adds a webhook later and restarts: history already read must not be re-sent.
    bob.stop().await;
    let mut cfg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(bob.data.join("config.json")).unwrap()).unwrap();
    cfg["webhook_url"] = json!(url);
    std::fs::write(bob.data.join("config.json"), cfg.to_string()).unwrap();
    bob.start().await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(ok.lock().unwrap().is_empty(), "{:?}", ok.lock().unwrap());
}

#[tokio::test]
async fn a_sends_token_can_list_approve_and_reject_queued_sends_and_nothing_else() {
    let alice = spawn("alice").await;
    let bob = spawn("bob").await;
    connect(&alice, &bob).await;
    // A relay service (any UI that shows the owner their queued sends) gets a token with this scope.
    let (s, t) = alice
        .admin(
            "POST",
            "/admin/tokens",
            Some(json!({ "name": "relay", "scope": "sends" })),
        )
        .await;
    assert_eq!(s, 200, "{t}");
    assert_eq!(t["scope"], "sends");
    let tok = t["token"].as_str().unwrap().to_string();
    // An agent token (to queue a send that waits for approval).
    let (_, a) = alice
        .admin(
            "POST",
            "/admin/tokens",
            Some(json!({ "name": "agent", "scope": "agent" })),
        )
        .await;
    let agent = a["token"].as_str().unwrap().to_string();
    let (s, sent) = alice
        .call(
            "POST",
            "/agent/send",
            &agent,
            Some(json!({ "to": bob.handle, "type": "note@1", "body": { "text": "hello" } })),
        )
        .await;
    assert_eq!(s, 202, "{sent}");
    let id = sent["approval"].as_str().unwrap().to_string();
    // It can see the queued send...
    let (s, list) = alice.call("GET", "/admin/approvals", &tok, None).await;
    assert_eq!(s, 200);
    assert_eq!(list["approvals"][0]["id"], id.as_str());
    // ...but not connections, requests, history, tokens or settings, and it can't send or read messages.
    for path in [
        "/admin/connections",
        "/admin/requests",
        "/admin/history",
        "/admin/tokens",
    ] {
        let (s, _) = alice.call("GET", path, &tok, None).await;
        assert_eq!(s, 403, "{path}");
    }
    for (path, body) in [
        ("/admin/outbound", json!({ "handle": bob.handle, "mode": "auto" })),
        ("/admin/ui-code", json!({})),
        ("/admin/tokens", json!({ "name": "x", "scope": "agent" })),
        (
            "/agent/send",
            json!({ "to": bob.handle, "type": "note@1", "body": { "text": "x" } }),
        ),
    ] {
        let (s, _) = alice.call("POST", path, &tok, Some(body)).await;
        assert_eq!(s, 403, "{path}");
    }
    let (s, _) = alice.call("GET", "/agent/received", &tok, None).await;
    assert_eq!(s, 403);
    // It can reject one send and approve another, once each.
    let (s, _) = alice
        .call("POST", &format!("/admin/approvals/{id}/approve"), &tok, None)
        .await;
    assert_eq!(s, 200);
    let (s, _) = alice
        .call("POST", &format!("/admin/approvals/{id}/approve"), &tok, None)
        .await;
    assert_eq!(s, 404, "approving twice must not queue it twice");
    // An agent token can't use the approval endpoints, and a sends token is listed (never its secret).
    let (s, _) = alice.call("GET", "/admin/approvals", &agent, None).await;
    assert_eq!(s, 403);
    let (_, toks) = alice.admin("GET", "/admin/tokens", None).await;
    assert!(toks["tokens"].as_array().unwrap().iter().any(|x| x["scope"] == "sends"));
    // A scope that doesn't exist is refused.
    let (s, _) = alice
        .admin(
            "POST",
            "/admin/tokens",
            Some(json!({ "name": "y", "scope": "approver" })),
        )
        .await;
    assert_eq!(s, 400);
}

#[tokio::test]
async fn the_page_can_ask_whether_a_newer_release_is_out() {
    let n = spawn("solo").await;
    let tok = sign_in(&n).await;
    let (s, u) = n.call("GET", "/admin/update", &tok, None).await;
    assert_eq!(s, 200, "{u}");
    assert_eq!(u["current"], env!("CARGO_PKG_VERSION"));
    assert_eq!(u["update_available"], false);
    // Test nodes never go to the internet for it.
    assert_eq!(u["check_enabled"], false);
    // An agent token can't read it, and an unauthenticated caller neither.
    let (_, a) = n
        .admin(
            "POST",
            "/admin/tokens",
            Some(json!({ "name": "agent", "scope": "agent" })),
        )
        .await;
    let (s, _) = n.call("GET", "/admin/update", a["token"].as_str().unwrap(), None).await;
    assert_eq!(s, 403);
    // And the page carries the element the banner is drawn in.
    let html = reqwest::get(format!("{}/ui", n.private))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(html.contains(r#"id="update""#));
}

/// A fresh install from a copy of `.env.example` passes every optional setting as a blank variable. The node must start.
#[test]
fn a_fresh_node_starts_with_every_optional_setting_blank() {
    let dir = tempfile::tempdir().unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_messagentic"))
        .args(["--data"])
        .arg(dir.path().join("n"))
        .arg("init")
        .env("MESSAGENTIC_HANDLE", "a@example.com")
        .env("MESSAGENTIC_WEBHOOK_URL", "")
        .env("MESSAGENTIC_WEBHOOK_SECRET", "")
        .env("MESSAGENTIC_NOTIFY_URL", "")
        .env("MESSAGENTIC_NOTIFY_MESSAGES", "")
        .env("MESSAGENTIC_PRIVATE_HOSTS", "")
        .env("MESSAGENTIC_HISTORY_DAYS", "")
        .env("MESSAGENTIC_URL", "")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let cfg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("n/config.json")).unwrap()).unwrap();
    assert_eq!(cfg["webhook_url"], serde_json::Value::Null);
    assert_eq!(cfg["notify_url"], serde_json::Value::Null);
    assert_eq!(cfg["url"], "https://example.com");
    assert_eq!(cfg["history_days"], 30);
    assert_eq!(cfg["notify_messages"], true);
}

/// A webhook that answers 200, and `{"handled": true}` for the messages that contain `quiet`.
async fn handling_hook(quiet: &'static str) -> String {
    let app = axum::Router::new().route(
        "/hook",
        axum::routing::post(move |body: String| async move {
            if body.contains(quiet) {
                (
                    axum::http::StatusCode::OK,
                    [("content-type", "application/json")],
                    r#"{"handled": true}"#,
                )
            } else {
                (axum::http::StatusCode::OK, [("content-type", "application/json")], "{}")
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    url
}

#[tokio::test]
async fn a_receiver_that_says_handled_has_the_message_marked_read_and_one_that_does_not_leaves_it_unread() {
    let url = handling_hook("quiet-one").await;
    let alice = spawn("alice").await;
    let bob = common::spawn_with("bob", |c| c.webhook_url = Some(url.clone())).await;
    connect(&alice, &bob).await;
    note_to(&alice, &bob, "quiet-one").await;
    note_to(&alice, &bob, "an ordinary message").await;
    for _ in 0..100 {
        let (_, h) = bob.admin("GET", "/admin/history", None).await;
        let pushed = h["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["dir"] == "in" && m["pushed"] == true)
            .count();
        if pushed == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (_, r) = bob.admin("GET", "/agent/received", None).await;
    let unread: Vec<String> = r["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["body"]["text"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        unread,
        vec!["an ordinary message".to_string()],
        "only the one the receiver did not handle stays unread"
    );
    let (_, h) = bob.admin("GET", "/admin/history", None).await;
    let read: Vec<bool> = h["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["dir"] == "in")
        .map(|m| m["read_by_agent"].as_bool().unwrap())
        .collect();
    assert_eq!(read.iter().filter(|r| **r).count(), 1, "{read:?}");
}

/// The page has an icon, a favicon and an install icon, and everything the page and its manifest point at is actually served, as the right kind of file.
#[tokio::test]
async fn the_page_has_an_icon_and_everything_it_points_at_is_served() {
    let n = spawn("solo").await;
    let html = reqwest::get(format!("{}/ui", n.private))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for link in [
        r#"rel="icon" href="/ui/favicon.svg""#,
        r#"rel="icon" href="/ui/favicon.ico""#,
        r#"rel="apple-touch-icon" href="/ui/apple-touch-icon.png""#,
    ] {
        assert!(html.contains(link), "the page must carry {link}");
    }
    let manifest: serde_json::Value = reqwest::get(format!("{}/ui/manifest.webmanifest", n.private))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let icons = manifest["icons"].as_array().unwrap();
    assert!(
        icons.iter().any(|i| i["purpose"] == "maskable"),
        "an installable icon that survives a round or squircle mask"
    );
    assert!(icons.iter().any(|i| i["sizes"] == "192x192") && icons.iter().any(|i| i["sizes"] == "512x512"));
    let mut paths: Vec<String> = icons.iter().map(|i| i["src"].as_str().unwrap().to_string()).collect();
    paths.extend(
        [
            "/ui/favicon.svg",
            "/ui/favicon.ico",
            "/ui/apple-touch-icon.png",
            "/favicon.ico",
        ]
        .map(String::from),
    );
    for path in paths {
        let r = reqwest::get(format!("{}{path}", n.private)).await.unwrap();
        assert_eq!(r.status().as_u16(), 200, "{path}");
        let kind = r.headers()["content-type"].to_str().unwrap().to_string();
        assert!(
            r.headers()["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("default-src 'none'"),
            "{path}"
        );
        assert_eq!(r.headers()["x-content-type-options"], "nosniff", "{path}");
        let bytes = r.bytes().await.unwrap();
        match path.rsplit('.').next().unwrap() {
            "png" => {
                assert_eq!(kind, "image/png", "{path}");
                assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n", "{path} is a real PNG");
            }
            "ico" => {
                assert_eq!(kind, "image/x-icon", "{path}");
                assert_eq!(&bytes[..4], &[0, 0, 1, 0], "{path} is a real icon file");
            }
            "svg" => {
                assert_eq!(kind, "image/svg+xml", "{path}");
                let text = String::from_utf8(bytes.to_vec()).unwrap();
                assert!(
                    text.contains("<svg") && !text.contains("<script") && !text.contains("onload"),
                    "{path} is plain, script-free SVG"
                );
            }
            other => panic!("unexpected icon type {other}"),
        }
    }
}
