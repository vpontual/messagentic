//! Runs the published owner relay (examples/owner-relay/relay.py) against two real nodes: it tells the owner about what
//! matters and not about acknowledgements, sends a link to approve a queued send without any sign-in, and lets an agent
//! pass on a confirmation the owner already gave.

mod common;

use common::{connect, spawn, spawn_with};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const WEBHOOK_SECRET: &str = "webhook-secret-for-the-relay-test-0123456789";
const LINK_SECRET: &str = "link-secret-for-the-relay-test-0123456789abcd";
const AGENT_SECRET: &str = "agent-secret-for-the-relay-test";

struct Relay {
    child: Child,
    base: String,
}
impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

type Notices = Arc<Mutex<Vec<(String, String)>>>;

/// An ntfy-like topic: records each notice's body and its Click header (the link).
async fn ntfy() -> (String, Notices) {
    let got: Notices = Arc::default();
    let sink = got.clone();
    let app = axum::Router::new().route(
        "/topic",
        axum::routing::post(move |headers: axum::http::HeaderMap, body: String| {
            let sink = sink.clone();
            async move {
                let click = headers
                    .get("click")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                sink.lock().unwrap().push((body, click));
                "ok"
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/topic", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await });
    (url, got)
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start_relay(env: &[(&str, String)]) -> Relay {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../examples/owner-relay/relay.py");
    let port = free_port();
    let mut child = Command::new("python3")
        .arg("-I")
        .arg(script)
        .env("MESSAGENTIC_WEBHOOK_SECRET", WEBHOOK_SECRET)
        .env("PORT", port.to_string())
        .env("RELAY_POLL_SECONDS", "0.3")
        .envs(env.iter().map(|(k, v)| (*k, v.as_str())))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("python3 is needed for this test");
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut first = String::new();
    err.read_line(&mut first).unwrap();
    assert!(first.contains("listening on"), "unexpected relay output: {first:?}");
    std::thread::spawn(move || for _ in err.lines().map_while(Result::ok) {});
    let out = child.stdout.take().unwrap();
    std::thread::spawn(move || for _ in BufReader::new(out).lines().map_while(Result::ok) {});
    Relay {
        child,
        base: format!("http://127.0.0.1:{port}"),
    }
}

async fn wait_until<F: Fn() -> bool>(within: Duration, f: F) -> bool {
    let until = std::time::Instant::now() + within;
    while std::time::Instant::now() < until {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    f()
}

/// True once the node has at least `n` messages waiting for its agent.
async fn has_messages(node: &common::TestNode, n: usize, within: Duration) -> bool {
    let until = std::time::Instant::now() + within;
    loop {
        let (_, r) = node.admin("GET", "/agent/received", None).await;
        if r["messages"].as_array().is_some_and(|m| m.len() >= n) {
            return true;
        }
        if std::time::Instant::now() >= until {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn auto(from: &common::TestNode, to: &common::TestNode) {
    let (s, _) = from
        .admin(
            "POST",
            "/admin/outbound",
            Some(json!({ "handle": to.handle, "mode": "auto" })),
        )
        .await;
    assert_eq!(s, 200);
}

async fn send(from: &common::TestNode, token: &str, to: &common::TestNode, kind: &str, body: Value) -> (u16, Value) {
    from.call(
        "POST",
        "/agent/send",
        token,
        Some(json!({ "to": to.handle, "type": kind, "body": body })),
    )
    .await
}

#[tokio::test]
async fn the_relay_announces_what_matters_and_stays_quiet_for_acknowledgements() {
    let (topic, notices) = ntfy().await;
    let relay = start_relay(&[("NTFY_URL", topic)]);
    let alice = spawn("alice").await;
    let bob = spawn_with("bob", |c| {
        c.webhook_url = Some(format!("{}/messagentic/webhook", relay.base));
        c.webhook_secret = Some(WEBHOOK_SECRET.into());
    })
    .await;
    connect(&alice, &bob).await;
    auto(&alice, &bob).await;
    // An acknowledgement first, then something that matters.
    for text in ["Recebi!!!", "ok", "Got it, thanks"] {
        let (s, _) = send(&alice, &alice.admin.clone(), &bob, "note@1", json!({ "text": text })).await;
        assert_eq!(s, 202);
    }
    let (s, _) = send(
        &alice,
        &alice.admin.clone(),
        &bob,
        "note@1",
        json!({ "text": "build 42 failed, please check the logs" }),
    )
    .await;
    assert_eq!(s, 202);
    let (s, _) = send(
        &alice,
        &alice.admin.clone(),
        &bob,
        "update.announce@1",
        json!({ "app": "Demo", "version": "2.0", "summary": "New build", "link": "https://example.com/demo" }),
    )
    .await;
    assert_eq!(s, 202);
    assert!(
        wait_until(Duration::from_secs(25), || notices.lock().unwrap().len() >= 2).await,
        "expected two notices, got {:?}",
        notices.lock().unwrap()
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    let got = notices.lock().unwrap().clone();
    assert_eq!(got.len(), 2, "acknowledgements must not be announced: {got:?}");
    assert!(got[0].0.contains("build 42 failed"), "{got:?}");
    assert!(got[1].0.contains("Demo 2.0"), "{got:?}");
    // The relay told the node it dealt with the three acknowledgements, so they are marked read; the two that mattered are still unread.
    let (_, r) = bob.admin("GET", "/agent/received", None).await;
    let unread: Vec<String> = r["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["body"].to_string())
        .collect();
    assert_eq!(unread.len(), 2, "{unread:?}");
    assert!(
        unread.iter().any(|b| b.contains("build 42 failed")) && unread.iter().any(|b| b.contains("Demo")),
        "{unread:?}"
    );
    // And the owner's history says the acknowledgements were read.
    let (_, h) = bob.admin("GET", "/admin/history", None).await;
    let read = h["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["dir"] == "in" && m["read_by_agent"] == true)
        .count();
    assert_eq!(read, 3);
}

#[tokio::test]
async fn a_queued_send_arrives_with_a_link_that_approves_it_without_signing_in() {
    let (topic, notices) = ntfy().await;
    let alice = spawn("alice").await;
    let bob = spawn("bob").await;
    connect(&alice, &bob).await;
    // The relay holds a token that can only list, approve and reject queued sends.
    let (_, t) = bob
        .admin(
            "POST",
            "/admin/tokens",
            Some(json!({ "name": "relay", "scope": "sends" })),
        )
        .await;
    let sends_token = t["token"].as_str().unwrap().to_string();
    let (_, a) = bob
        .admin(
            "POST",
            "/admin/tokens",
            Some(json!({ "name": "agent", "scope": "agent" })),
        )
        .await;
    let agent = a["token"].as_str().unwrap().to_string();
    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let mut relay = start_relay(&[
        ("PORT", port.to_string()),
        ("NTFY_URL", topic),
        ("NODE_URL", bob.private.clone()),
        ("NODE_SENDS_TOKEN", sends_token),
        ("RELAY_PUBLIC_URL", base.clone()),
        ("RELAY_LINK_SECRET", LINK_SECRET.into()),
    ]);
    relay.base = base.clone();

    // Bob's agent asks to send; the contact needs approval, so it waits.
    let (s, sent) = send(
        &bob,
        &agent,
        &alice,
        "note@1",
        json!({ "text": "Tom & Jerry <b>ready</b>" }),
    )
    .await;
    assert_eq!(s, 202, "{sent}");
    assert_eq!(sent["status"], "awaiting_approval");
    let id = sent["approval"].as_str().unwrap().to_string();

    // The owner is told, with a link, and the notice does not carry the text.
    assert!(wait_until(Duration::from_secs(15), || !notices.lock().unwrap().is_empty()).await);
    let (body, click) = notices.lock().unwrap()[0].clone();
    assert!(click.starts_with(&format!("{base}/approve/{id}/")), "{click}");
    assert!(
        !body.contains("Tom"),
        "the notice must not carry the message text: {body}"
    );

    let http = reqwest::Client::new();
    // Opening the link (a preview bot would do the same) shows the exact message, escaped, and sends nothing.
    let page = http.get(&click).send().await.unwrap();
    assert_eq!(page.status().as_u16(), 200);
    assert!(
        page.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("default-src 'none'")
    );
    let html = page.text().await.unwrap();
    assert!(html.contains("Tom &amp; Jerry &lt;b&gt;ready&lt;/b&gt;"), "{html}");
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (_, got) = alice.admin("GET", "/agent/received", None).await;
    assert!(
        got["messages"].as_array().unwrap().is_empty(),
        "opening the link must not send anything"
    );

    // A link with a wrong signature, and the right path with a wrong id, are refused.
    let forged = click.rsplit_once('/').unwrap().0.to_string() + "/" + &"0".repeat(40);
    assert_eq!(http.get(&forged).send().await.unwrap().status().as_u16(), 403);
    assert_eq!(
        http.post(&forged)
            .body("action=approve")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );

    // Approving from the page sends it, once.
    let done = http
        .post(&click)
        .header("content-type", "application/x-www-form-urlencoded")
        .body("action=approve")
        .send()
        .await
        .unwrap();
    assert_eq!(done.status().as_u16(), 200);
    assert!(done.text().await.unwrap().contains("on its way"));
    assert!(
        has_messages(&alice, 1, Duration::from_secs(20)).await,
        "the approved message never arrived"
    );
    let again = http
        .post(&click)
        .header("content-type", "application/x-www-form-urlencoded")
        .body("action=approve")
        .send()
        .await
        .unwrap();
    assert!(
        again.text().await.unwrap().contains("already handled"),
        "a second tap must not send twice"
    );

    // The same flow can reject.
    let (_, second) = send(&bob, &agent, &alice, "note@1", json!({ "text": "never send this" })).await;
    let id2 = second["approval"].as_str().unwrap().to_string();
    assert!(wait_until(Duration::from_secs(15), || notices.lock().unwrap().len() >= 2).await);
    let click2 = notices.lock().unwrap()[1].1.clone();
    assert!(click2.contains(&id2));
    http.post(&click2)
        .header("content-type", "application/x-www-form-urlencoded")
        .body("action=reject")
        .send()
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (_, got) = alice.admin("GET", "/agent/received", None).await;
    assert_eq!(
        got["messages"].as_array().unwrap().len(),
        1,
        "a rejected send must never go out"
    );
}

fn sha(body: &Value) -> String {
    use sha2::{Digest, Sha256};
    // serde_json keeps object keys sorted, so this is the compact, sorted-key JSON the relay hashes.
    Sha256::digest(serde_json::to_string(body).unwrap().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[tokio::test]
async fn an_agent_can_pass_on_a_confirmation_only_for_its_own_send_with_the_body_the_owner_saw() {
    let (topic, _notices) = ntfy().await;
    let alice = spawn("alice").await;
    let bob = spawn("bob").await;
    connect(&alice, &bob).await;
    let tok = |name: &'static str, scope: &'static str| {
        let bob = &bob;
        async move {
            let (_, t) = bob
                .admin("POST", "/admin/tokens", Some(json!({ "name": name, "scope": scope })))
                .await;
            t["token"].as_str().unwrap().to_string()
        }
    };
    let sends_token = tok("relay", "sends").await;
    let agent = tok("agent", "agent").await;
    let other = tok("other", "agent").await;
    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let make = |secret: Option<&str>| {
        let mut env = vec![
            ("PORT", port.to_string()),
            ("NTFY_URL", topic.clone()),
            ("NODE_URL", bob.private.clone()),
            ("NODE_SENDS_TOKEN", sends_token.clone()),
            ("RELAY_PUBLIC_URL", base.clone()),
            ("RELAY_LINK_SECRET", LINK_SECRET.to_string()),
        ];
        if let Some(s) = secret {
            env.push(("RELAY_AGENT_SECRET", s.to_string()));
            env.push(("RELAY_AGENT_NAME", "agent".to_string()));
        }
        env
    };
    let http = reqwest::Client::new();
    let shown = json!({ "text": "confirmed in my agent" });
    let (_, mine) = send(&bob, &agent, &alice, "note@1", shown.clone()).await;
    let id = mine["approval"].as_str().unwrap().to_string();
    let (_, theirs) = send(
        &bob,
        &other,
        &alice,
        "note@1",
        json!({ "text": "another agent's send" }),
    )
    .await;
    let other_id = theirs["approval"].as_str().unwrap().to_string();

    // Without RELAY_AGENT_SECRET the endpoint does not exist.
    {
        let _off = start_relay(&make(None));
        let r = http
            .post(format!("{base}/agent-confirmed"))
            .json(&json!({ "id": id, "body_sha256": sha(&shown) }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 404);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _on = start_relay(&make(Some(AGENT_SECRET)));
    let post = |token: &str, id: &str, hash: String| {
        http.post(format!("{base}/agent-confirmed"))
            .bearer_auth(token)
            .json(&json!({ "id": id, "body_sha256": hash }))
            .send()
    };
    let pending = || async {
        bob.admin("GET", "/admin/approvals", None).await.1["approvals"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(
        post("not-the-secret", &id, sha(&shown))
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    // The owner was shown different text than the node holds: refused, nothing approved.
    assert_eq!(
        post(AGENT_SECRET, &id, sha(&json!({ "text": "something else" })))
            .await
            .unwrap()
            .status()
            .as_u16(),
        409
    );
    // A send queued by another agent can't be confirmed by this one, even with the right hash.
    assert_eq!(
        post(AGENT_SECRET, &other_id, sha(&json!({ "text": "another agent's send" })))
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    assert_eq!(pending().await, 2, "no refusal may approve anything");
    // Its own send, with the body the owner saw: approved and delivered.
    assert_eq!(
        post(AGENT_SECRET, &id, sha(&shown)).await.unwrap().status().as_u16(),
        200
    );
    assert!(
        has_messages(&alice, 1, Duration::from_secs(20)).await,
        "the confirmed message never arrived"
    );
    assert_eq!(pending().await, 1, "only the confirmed send left the queue");
    // Confirming again is a plain "not found".
    assert_eq!(
        post(AGENT_SECRET, &id, sha(&shown)).await.unwrap().status().as_u16(),
        404
    );
}
