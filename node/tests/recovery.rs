//! Recovery after a compromise: the owner rotates to a new identity with the offline
//! recovery key, and contacts follow without a new invite.

mod common;

use common::{connect, spawn, wait_for};
use messagentic_node::node;
use messagentic_node::recovery;
use serde_json::{Value, json};

async fn identity_of(n: &common::TestNode) -> String {
    let r = reqwest::get(format!(
        "http://{}/.well-known/messagentic",
        n.handle.split('@').nth(1).unwrap()
    ))
    .await
    .unwrap();
    r.json::<Value>().await.unwrap()["identity"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn contacts_follow_a_recovered_identity() {
    let mut alice = spawn("alice").await;
    let bob = spawn("bob").await;
    connect(&alice, &bob).await;
    // Bob has a custom policy for Alice; it must survive her rotation.
    bob.admin(
        "POST",
        "/admin/policy",
        Some(json!({ "handle": alice.handle, "inbound": ["note@1"] })),
    )
    .await;

    // Alice exported her recovery key at setup (the helper does it, as the guide says).
    let secret = alice.recovery_secret.clone();
    let old_identity = identity_of(&alice).await;
    let old_admin = alice.admin.clone();
    // What a thief would have copied from her node.
    let stolen_identity_key = std::fs::read(alice.data.join("identity.key")).unwrap();

    // A wrong recovery key is refused.
    alice.stop().await;
    let wrong = recovery::export_secret(&[9u8; 32]);
    assert!(node::recover(&alice.data, &wrong).is_err());

    let r = node::recover(&alice.data, &secret).unwrap();
    assert_eq!(r.old_identity, old_identity);
    assert_eq!(r.contacts, 1);
    // A new recovery key was created for next time (and isn't the old one).
    let new_key_file = alice.data.join(node::RECOVERY_KEY_FILE);
    let new_key = std::fs::read_to_string(&new_key_file).unwrap();
    assert_ne!(new_key, secret);
    alice.start().await;
    assert_eq!(identity_of(&alice).await, r.new_identity);

    // Until Alice exports her new recovery key, her contacts aren't moved (they would pin a
    // commitment whose key is still on her node).
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    let (_, still) = bob.admin("GET", "/admin/connections", None).await;
    assert_eq!(
        still["connections"][0]["identity"],
        old_identity.as_str(),
        "not moved before export"
    );
    std::fs::remove_file(&new_key_file).unwrap(); // `messagentic recovery-key`

    // Bob's node moves the connection to Alice's new identity, keeping his policy.
    let got = wait_for(&bob, &bob.admin, "/admin/connections", |v| {
        v["connections"][0]["identity"].as_str() == Some(r.new_identity.as_str())
    })
    .await;
    assert_eq!(got["connections"].as_array().unwrap().len(), 1);
    assert_eq!(got["connections"][0]["inbound"], json!(["note@1"]));
    let (_, a) = alice.admin("GET", "/admin/connections", None).await;
    assert_eq!(a["connections"][0]["handle"], bob.handle);
    assert_eq!(
        a["connections"][0]["safety_code"], got["connections"][0]["safety_code"],
        "both sides share the new connection"
    );

    // Every old token is dead; the new admin token works.
    assert_eq!(alice.call("GET", "/admin/connections", &old_admin, None).await.0, 401);

    // Messages flow both ways over the new connection.
    let (_, s) = alice
        .admin(
            "POST",
            "/agent/send",
            Some(json!({ "to": bob.handle, "type": "note@1", "body": { "text": "it's me, recovered" } })),
        )
        .await;
    alice
        .admin(
            "POST",
            &format!("/admin/approvals/{}/approve", s["approval"].as_str().unwrap()),
            None,
        )
        .await;
    let (_, t) = bob
        .admin("POST", "/admin/tokens", Some(json!({ "name": "a", "scope": "agent" })))
        .await;
    let bob_agent = t["token"].as_str().unwrap().to_string();
    let got = wait_for(&bob, &bob_agent, "/agent/received", |v| {
        v["messages"].as_array().is_some_and(|m| !m.is_empty())
    })
    .await;
    assert_eq!(got["messages"][0]["body"]["text"], "it's me, recovered");
    let (_, s) = bob
        .admin(
            "POST",
            "/agent/send",
            Some(json!({ "to": alice.handle, "type": "note@1", "body": { "text": "welcome back" } })),
        )
        .await;
    bob.admin(
        "POST",
        &format!("/admin/approvals/{}/approve", s["approval"].as_str().unwrap()),
        None,
    )
    .await;
    let (_, t) = alice
        .admin("POST", "/admin/tokens", Some(json!({ "name": "a", "scope": "agent" })))
        .await;
    let alice_agent = t["token"].as_str().unwrap().to_string();
    let got = wait_for(&alice, &alice_agent, "/agent/received", |v| {
        v["messages"].as_array().is_some_and(|m| !m.is_empty())
    })
    .await;
    assert_eq!(got["messages"][0]["body"]["text"], "welcome back");

    // The thief can't rotate Alice's identity: a rotation signed with the stolen identity
    // key (not the recovery key) is refused. Replaying the real rotation does nothing either.
    let bob_public = bob.handle.split('@').nth(1).unwrap().to_string();
    let post_rotation = |rotation: Value| {
        let url = format!("http://{bob_public}/messagentic/v1/rotate");
        let body =
            json!({ "v": 1, "handle": alice.handle, "rotations": [rotation], "key_package": "AAAA", "sig": "AAAA" });
        async move {
            let r = reqwest::Client::new().post(url).json(&body).send().await.unwrap();
            let status = r.status().as_u16();
            (
                status,
                r.json::<Value>().await.unwrap_or(Value::Null)["error"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
            )
        }
    };
    let thief = ed25519_dalek::SigningKey::from_bytes(&stolen_identity_key.try_into().unwrap());
    let forged = recovery::sign_rotation(
        &r.new_identity,
        &thief,
        &ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]),
        &recovery::commitment(&[4u8; 32]),
    );
    assert_eq!(
        post_rotation(serde_json::to_value(&forged).unwrap()).await,
        (403, "refused".to_string()),
        "a rotation not signed by the committed recovery key is refused (the reason isn't disclosed)"
    );
    let record = node::read_record(&alice.data).unwrap();
    let replay = serde_json::to_value(&record.rotations[0]).unwrap();
    assert_eq!(
        post_rotation(replay).await,
        (403, "refused".to_string()),
        "a replayed rotation doesn't start from what bob now pins"
    );
    let (_, after) = bob.admin("GET", "/admin/connections", None).await;
    assert_eq!(
        after["connections"][0]["identity"],
        r.new_identity.as_str(),
        "nothing changed"
    );
}

/// Wait until `contact`'s connection to `of` is pinned to `identity`.
async fn wait_pinned(contact: &common::TestNode, of: &common::TestNode, identity: &str) {
    wait_for(contact, &contact.admin, "/admin/connections", |v| {
        v["connections"].as_array().is_some_and(|cs| {
            cs.iter()
                .any(|c| c["handle"] == of.handle.as_str() && c["identity"].as_str() == Some(identity))
        })
    })
    .await;
}

#[tokio::test]
async fn an_offline_contact_catches_up_even_after_two_recoveries() {
    let mut alice = spawn("alice").await;
    let mut bob = spawn("bob").await;
    connect(&alice, &bob).await;
    bob.stop().await; // Bob is away for a long time.

    // Alice recovers twice (say, compromised again) while Bob is offline.
    alice.stop().await;
    let r1 = node::recover(&alice.data, &alice.recovery_secret).unwrap();
    let second_key = std::fs::read_to_string(alice.data.join(node::RECOVERY_KEY_FILE)).unwrap();
    std::fs::remove_file(alice.data.join(node::RECOVERY_KEY_FILE)).unwrap();
    let r2 = node::recover(&alice.data, &second_key).unwrap();
    assert_eq!(
        r2.contacts, 1,
        "the contact the first recovery hadn't moved is queued again"
    );
    std::fs::remove_file(alice.data.join(node::RECOVERY_KEY_FILE)).unwrap();
    assert_ne!(r1.new_identity, r2.new_identity);
    // Her push window passes before Bob returns.
    let db = rusqlite::Connection::open(alice.data.join("messagentic.db")).unwrap();
    db.execute("UPDATE rotations_out SET state = 'expired'", []).unwrap();
    alice.start().await;

    // Bob comes back. His periodic check notices Alice's identity moved, verifies the
    // chain from what he pinned (two rotations), and asks her to resend.
    let bob_db = rusqlite::Connection::open(bob.data.join("messagentic.db")).unwrap();
    bob_db.execute("UPDATE connections SET checked = 0", []).unwrap();
    bob.start().await;
    wait_pinned(&bob, &alice, &r2.new_identity).await;
    let (_, a) = alice.admin("GET", "/admin/connections", None).await;
    assert_eq!(a["connections"][0]["handle"], bob.handle);
}

#[tokio::test]
async fn connections_need_the_recovery_key_exported_first() {
    let alice = spawn("alice").await;
    // Put a recovery key back on disk, as if it had never been exported.
    std::fs::write(alice.data.join(node::RECOVERY_KEY_FILE), &alice.recovery_secret).unwrap();
    let (s, v) = alice.admin("POST", "/admin/invite", None).await;
    assert_eq!((s, v["error"].as_str()), (409, Some("export_recovery_key_first")));
}

#[tokio::test]
async fn junk_rotation_requests_cannot_block_the_real_one() {
    let mut alice = spawn("alice").await;
    let bob = spawn("bob").await;
    connect(&alice, &bob).await;
    alice.stop().await;
    let r = node::recover(&alice.data, &alice.recovery_secret).unwrap();
    std::fs::remove_file(alice.data.join(node::RECOVERY_KEY_FILE)).unwrap();

    // While Alice's node is still down, an attacker replays her public chain with a valid
    // KeyPackage of their own (credential = her new identity, their own key), unsigned.
    let chain = node::read_record(&alice.data).unwrap().rotations;
    let dir = tempfile::tempdir().unwrap();
    let attacker_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let mls = messagentic_node::mls::Mls::open(
        &dir.path().join("mls.db"),
        &r.new_identity,
        &[7u8; 32],
        &attacker_key.verifying_key().to_bytes(),
    )
    .unwrap();
    let kp = mls.key_package().unwrap();
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let junk =
        json!({ "v": 1, "handle": alice.handle, "rotations": chain, "key_package": b64(&kp), "sig": b64(&[0u8; 64]) });
    let url = format!("http://{}/messagentic/v1/rotate", bob.handle.split('@').nth(1).unwrap());
    for _ in 0..3 {
        let resp = reqwest::Client::new().post(&url).json(&junk).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 403);
        assert_eq!(resp.json::<Value>().await.unwrap()["error"], "refused");
    }

    // Alice comes back: her genuine rotation is not held up by the junk.
    alice.start().await;
    wait_pinned(&bob, &alice, &r.new_identity).await;
}
