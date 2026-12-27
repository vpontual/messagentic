//! The MCP endpoint, driven by the official MCP client over Streamable HTTP.

mod common;

use common::{connect, spawn};
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, ClientConfig};
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use serde_json::{Value, json};

fn text_of(r: &rmcp::model::CallToolResult) -> Value {
    let t = r.content[0].as_text().expect("text content");
    serde_json::from_str(&t.text).unwrap()
}

#[tokio::test]
async fn agent_uses_node_through_mcp() {
    let alice = spawn("alice").await;
    let bob = spawn("bob").await;
    connect(&alice, &bob).await;
    let (_, t) = bob
        .admin(
            "POST",
            "/admin/tokens",
            Some(json!({ "name": "test-agent", "scope": "agent" })),
        )
        .await;
    let token = t["token"].as_str().unwrap().to_string();

    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(format!("{}/mcp", bob.private)).auth_header(token.clone()),
    );
    let client = ClientConfig::default().serve(transport).await.expect("MCP handshake");

    // Tools and their read-only hints (ChatGPT and Claude use these to decide on prompts).
    let tools = client.list_all_tools().await.unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    for want in [
        "messagentic_contacts",
        "messagentic_send",
        "messagentic_received",
        "messagentic_ack",
    ] {
        assert!(names.contains(&want), "missing {want} in {names:?}");
    }
    let read_only = |n: &str| {
        tools
            .iter()
            .find(|t| t.name == n)
            .unwrap()
            .annotations
            .as_ref()
            .unwrap()
            .read_only_hint
    };
    assert_eq!(read_only("messagentic_contacts"), Some(true));
    assert_eq!(read_only("messagentic_received"), Some(true));
    assert_eq!(read_only("messagentic_send"), Some(false));

    // Contacts.
    let r = client
        .call_tool(CallToolRequestParams::new("messagentic_contacts"))
        .await
        .unwrap();
    assert_eq!(text_of(&r)["contacts"][0]["handle"], alice.handle);

    // Send → waits for the owner's approval, attributed to the agent's token name.
    let key = "ab".repeat(32);
    let args = json!({ "receipt_key":key,"to": alice.handle, "type": "note@1", "body": { "text": "via mcp" } });
    let r = client
        .call_tool(CallToolRequestParams::new("messagentic_send").with_arguments(args.as_object().unwrap().clone()))
        .await
        .unwrap();
    assert_ne!(r.is_error, Some(true));
    assert_eq!(text_of(&r)["status"], "awaiting_approval");
    let (_, pending) = bob.admin("GET", "/admin/approvals", None).await;
    assert_eq!(pending["approvals"][0]["requested_by"], "test-agent");
    assert_eq!(pending["approvals"][0]["envelope"]["body"]["text"], "via mcp");

    let sent = text_of(&r);
    let approval = sent["approval"].as_str().unwrap();
    let path = format!("/agent/delivery/{key}");
    assert_eq!(
        bob.call("GET", &path, &token, None).await,
        (200, json!({"receipt_key":key,"status":"pending"}))
    );
    let (_, other) = bob
        .admin(
            "POST",
            "/admin/tokens",
            Some(json!({"name":"test-agent","scope":"agent"})),
        )
        .await;
    let hidden = bob.call("GET", &path, other["token"].as_str().unwrap(), None).await;
    assert_eq!(hidden.0, 404);
    assert_eq!(
        hidden,
        bob.call("GET", &format!("/agent/delivery/{}", "cc".repeat(32)), &token, None)
            .await
    );
    assert_eq!(bob.call("GET", &path, "bad", None).await.0, 401);
    bob.admin("POST", &format!("/admin/approvals/{approval}/reject"), None)
        .await;
    assert_eq!(bob.call("GET", &path, &token, None).await.1["status"], "rejected");

    // A bad body is reported to the model as a tool error, not a protocol failure.
    let bad = json!({ "to": alice.handle, "type": "note@1", "body": { "text": "x", "cmd": "y" } });
    let r = client
        .call_tool(CallToolRequestParams::new("messagentic_send").with_arguments(bad.as_object().unwrap().clone()))
        .await
        .unwrap();
    assert_eq!(r.is_error, Some(true));

    // Received messages are labeled untrusted.
    let (_, at) = alice
        .admin("POST", "/admin/tokens", Some(json!({ "name": "a", "scope": "agent" })))
        .await;
    let (_, s) = alice
        .call(
            "POST",
            "/agent/send",
            at["token"].as_str().unwrap(),
            Some(json!({ "receipt_key":key,"to": bob.handle, "type": "note@1", "body": { "text": "hello agent" } })),
        )
        .await;
    alice
        .admin(
            "POST",
            &format!("/admin/approvals/{}/approve", s["approval"].as_str().unwrap()),
            None,
        )
        .await;
    let mut got = Value::Null;
    for _ in 0..40 {
        let r = client
            .call_tool(CallToolRequestParams::new("messagentic_received"))
            .await
            .unwrap();
        got = text_of(&r);
        if got["messages"].as_array().is_some_and(|m| !m.is_empty()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert_eq!(got["messages"][0]["body"]["text"], "hello agent");
    assert_eq!(got["messages"][0]["untrusted"], true);

    let mut receipt = Value::Null;
    for _ in 0..40 {
        receipt = alice
            .call(
                "GET",
                &format!("/agent/delivery/{key}"),
                at["token"].as_str().unwrap(),
                None,
            )
            .await
            .1;
        if receipt["status"] == "delivered" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(receipt, json!({"receipt_key":key,"status":"delivered"}));

    let id = got["messages"][0]["id"].as_i64().unwrap();
    let r = client
        .call_tool(
            CallToolRequestParams::new("messagentic_ack")
                .with_arguments(json!({ "id": id }).as_object().unwrap().clone()),
        )
        .await
        .unwrap();
    assert_eq!(text_of(&r)["status"], "acked");
    let _ = client.cancel().await;
}

#[tokio::test]
async fn mcp_requires_a_token_and_a_known_host() {
    let node = spawn("solo").await;
    let init = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "t", "version": "1" } } });
    let c = reqwest::Client::new();
    let post = |token: Option<&str>, host: Option<&str>| {
        let mut r = c
            .post(format!("{}/mcp", node.private))
            .header("accept", "application/json, text/event-stream")
            .json(&init);
        if let Some(t) = token {
            r = r.bearer_auth(t);
        }
        if let Some(h) = host {
            r = r.header("host", h);
        }
        r.send()
    };
    assert_eq!(post(None, None).await.unwrap().status().as_u16(), 401);
    assert_eq!(post(Some("wrong"), None).await.unwrap().status().as_u16(), 401);
    assert_eq!(post(Some(&node.admin), None).await.unwrap().status().as_u16(), 200);
    // A browser tricked by DNS rebinding sends its own Host header: refused even with a token.
    let rebound = post(Some(&node.admin), Some("evil.example.com"))
        .await
        .unwrap()
        .status()
        .as_u16();
    assert!(rebound == 403 || rebound == 421 || rebound == 400, "got {rebound}");
}
