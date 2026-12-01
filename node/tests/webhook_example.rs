//! Runs the published example receiver (examples/webhook-receiver/receiver.py) against a
//! real node, so the example and the signature format can't drift apart.

mod common;

use common::{connect, spawn, spawn_with};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

const SECRET: &str = "test-secret-1234";

struct Receiver {
    child: Child,
    url: String,
    lines: mpsc::Receiver<String>,
}

impl Drop for Receiver {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

fn start_receiver() -> Receiver {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../examples/webhook-receiver/receiver.py");
    let mut child = Command::new("python3")
        .arg("-I")
        .arg(script)
        .env("MESSAGENTIC_WEBHOOK_SECRET", SECRET)
        .env("PORT", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("python3 is needed for this test");
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut first = String::new();
    err.read_line(&mut first).unwrap();
    let url = first
        .trim()
        .strip_prefix("listening on ")
        .unwrap_or_else(|| panic!("unexpected receiver output: {first:?}"))
        .to_string();
    let (tx, lines) = mpsc::channel();
    let out = child.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    Receiver { child, url, lines }
}

/// Wait for the receiver's next line without blocking the runtime the nodes run on.
async fn next_line(rx: &Receiver, within: Duration) -> Option<String> {
    let until = std::time::Instant::now() + within;
    while std::time::Instant::now() < until {
        if let Ok(line) = rx.lines.try_recv() {
            return Some(line);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    None
}

#[tokio::test]
async fn the_example_receiver_gets_real_pushes_and_refuses_forged_ones() {
    let rx = start_receiver();
    let alice = spawn("alice").await;
    let bob = spawn_with("bob", |c| {
        c.webhook_url = Some(rx.url.clone());
        c.webhook_secret = Some(SECRET.into());
    })
    .await;
    connect(&alice, &bob).await;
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
            Some(json!({ "to": bob.handle, "type": "note@1", "body": { "text": "new build is up" } })),
        )
        .await;
    assert_eq!(s, 202);

    let line = next_line(&rx, Duration::from_secs(20))
        .await
        .expect("the receiver never printed the message");
    let msg: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(msg["from"], json!(alice.handle));
    assert_eq!(msg["body"]["text"], "new build is up");

    // A push the node didn't sign is refused, and not printed.
    let client = reqwest::Client::new();
    let forged = json!({ "id": 999, "from": "mallory@evil", "body": { "text": "hi" } }).to_string();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    for (ts, sig) in [
        (now.to_string(), "sha256=00".to_string()),
        (
            now.to_string(),
            messagentic_node::node::webhook_signature("wrong-secret", now, forged.as_bytes()),
        ),
        // Correctly signed but stale: a replay.
        (
            (now - 3600).to_string(),
            messagentic_node::node::webhook_signature(SECRET, now - 3600, forged.as_bytes()),
        ),
    ] {
        let r = client
            .post(&rx.url)
            .header("x-messagentic-timestamp", ts)
            .header("x-messagentic-signature", sig)
            .body(forged.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
    }
    let r = client.post(&rx.url).body(forged.clone()).send().await.unwrap();
    assert_eq!(r.status(), 401, "unsigned pushes are refused");

    // A correctly signed repeat of a delivered message is accepted but not handled twice.
    let again = line.clone();
    let r = client
        .post(&rx.url)
        .header("x-messagentic-timestamp", now.to_string())
        .header(
            "x-messagentic-signature",
            messagentic_node::node::webhook_signature(SECRET, now, again.as_bytes()),
        )
        .body(again)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(
        next_line(&rx, Duration::from_millis(500)).await.is_none(),
        "nothing else should have been printed"
    );
}
