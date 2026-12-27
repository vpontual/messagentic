//! The private API behind the owner's one trusted reverse proxy, and everything that is still refused.
mod common;
use common::{TestNode, spawn, spawn_with};
use serde_json::{Value, json};

const HOST: &str = "ui.example.com";

async fn behind(ip: &str) -> TestNode {
    let ip = ip.to_string();
    spawn_with("alice", |c| {
        c.trusted_proxy = Some(ip);
        c.trusted_proxy_host = Some(HOST.into());
    })
    .await
}

async fn get(n: &TestNode, path: &str, token: &str, headers: &[(&str, &str)]) -> (u16, Value) {
    let mut r = reqwest::Client::new()
        .get(format!("{}{path}", n.private))
        .bearer_auth(token);
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    let r = r.send().await.unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
}

const GOOD: [(&str, &str); 3] = [
    ("host", HOST),
    ("x-forwarded-for", "10.0.0.7"),
    ("x-forwarded-proto", "https"),
];

#[tokio::test]
async fn the_trusted_proxy_is_let_in_and_a_token_is_still_needed() {
    let n = behind("127.0.0.1").await;
    assert_eq!(get(&n, "/admin/approvals", &n.admin, &GOOD).await.0, 200);
    let with_port = [("host", "UI.example.com:443"), GOOD[1], GOOD[2]];
    assert_eq!(get(&n, "/admin/approvals", &n.admin, &with_port).await.0, 200);
    assert_eq!(get(&n, "/admin/approvals", "wrong", &GOOD).await.0, 401);
    // The direct address keeps working.
    assert_eq!(n.admin("GET", "/admin/approvals", None).await.0, 200);
}

#[tokio::test]
async fn signing_in_through_the_proxy_works_once() {
    let n = behind("127.0.0.1").await;
    let (_, code) = n.admin("POST", "/admin/ui-code", None).await;
    let sign_in = || {
        let mut r = reqwest::Client::new()
            .post(format!("{}/ui/session", n.private))
            .json(&json!({ "code": code["code"] }));
        for (k, v) in GOOD {
            r = r.header(k, v);
        }
        r.send()
    };
    let r = sign_in().await.unwrap();
    assert_eq!(r.status(), 200);
    let token = r.json::<Value>().await.unwrap()["token"].as_str().unwrap().to_string();
    assert_eq!(get(&n, "/admin/approvals", &token, &GOOD).await.0, 200);
    assert_ne!(sign_in().await.unwrap().status(), 200, "the code works once");
}

#[tokio::test]
async fn anything_else_with_proxy_headers_is_refused() {
    let n = behind("127.0.0.1").await;
    let [host, xff, proto] = GOOD;
    let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("another host", vec![("host", "other.example.com"), xff, proto]),
        ("a longer host", vec![("host", "ui.example.com.evil.test"), xff, proto]),
        ("plain http", vec![host, xff, ("x-forwarded-proto", "http")]),
        ("no scheme", vec![host, xff]),
        ("no client address", vec![host, proto]),
        ("two hops", vec![host, ("x-forwarded-for", "1.2.3.4, 10.0.0.7"), proto]),
        ("two headers", vec![host, ("x-forwarded-for", "1.2.3.4"), xff, proto]),
        ("not an address", vec![host, ("x-forwarded-for", "unknown"), proto]),
        ("cloudflare ray", vec![host, xff, proto, ("cf-ray", "1")]),
        (
            "cloudflare client",
            vec![host, xff, proto, ("cf-connecting-ip", "1.2.3.4")],
        ),
        ("via", vec![host, xff, proto, ("via", "1.1 x")]),
        ("forwarded", vec![host, xff, proto, ("forwarded", "for=1.2.3.4")]),
        ("real ip", vec![host, xff, proto, ("x-real-ip", "1.2.3.4")]),
        ("true client", vec![host, xff, proto, ("true-client-ip", "1.2.3.4")]),
        ("forwarded host", vec![host, xff, proto, ("x-forwarded-host", HOST)]),
    ];
    for (name, headers) in cases {
        let (s, v) = get(&n, "/admin/approvals", &n.admin, &headers).await;
        assert_eq!((s, &v["error"]), (403, &json!("private_api_via_proxy")), "{name}");
    }
}

#[tokio::test]
async fn the_same_headers_from_another_address_or_without_the_setting_are_refused() {
    for n in [behind("10.0.0.1").await, spawn("bob").await] {
        let (s, v) = get(&n, "/admin/approvals", &n.admin, &GOOD).await;
        assert_eq!((s, &v["error"]), (403, &json!("private_api_via_proxy")));
    }
}

/// Agents keep using the direct address, even when the proxy's name is also listed for MCP.
#[tokio::test]
async fn mcp_is_not_opened_by_the_setting() {
    let n = spawn_with("alice", |c| {
        c.trusted_proxy = Some("127.0.0.1".into());
        c.trusted_proxy_host = Some(HOST.into());
        c.private_hosts = vec![HOST.into()];
    })
    .await;
    let (_, t) = n
        .admin(
            "POST",
            "/admin/tokens",
            Some(json!({ "name": "agent", "scope": "agent" })),
        )
        .await;
    let ask = |path: &str, headers: &[(&'static str, &'static str)]| {
        let mut r = reqwest::Client::new()
            .post(format!("{}{path}", n.private))
            .bearer_auth(t["token"].as_str().unwrap())
            .header("accept", "application/json, text/event-stream")
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }));
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        r.send()
    };
    assert_ne!(
        ask("/mcp", &GOOD[..1]).await.unwrap().status(),
        403,
        "the host name itself is allowed"
    );
    for path in ["/mcp", "/mcp/"] {
        assert_eq!(ask(path, &GOOD).await.unwrap().status(), 403, "{path}");
    }
}

#[tokio::test]
async fn an_ipv4_mapped_address_is_the_same_address() {
    let n = behind("::ffff:127.0.0.1").await;
    assert_eq!(get(&n, "/admin/approvals", &n.admin, &GOOD).await.0, 200);
}

/// `off` clears a saved setting; a blank variable leaves it, like every other setting.
#[test]
fn the_setting_is_read_checked_and_can_be_turned_off() {
    let run = |ip: &str, host: &str| {
        let dir = tempfile::tempdir().unwrap();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_messagentic"))
            .arg("--data")
            .arg(dir.path().join("n"))
            .arg("init")
            .env("MESSAGENTIC_HANDLE", "a@example.com")
            .env("MESSAGENTIC_TRUSTED_PROXY", ip)
            .env("MESSAGENTIC_TRUSTED_PROXY_HOST", host)
            .output()
            .unwrap();
        let cfg = std::fs::read_to_string(dir.path().join("n/config.json"))
            .map(|s| serde_json::from_str::<Value>(&s).unwrap())
            .unwrap_or(Value::Null);
        (out.status.success(), cfg)
    };
    let (ok, cfg) = run("10.0.0.1", HOST);
    assert!(ok);
    assert_eq!(
        (&cfg["trusted_proxy"], &cfg["trusted_proxy_host"]),
        (&json!("10.0.0.1"), &json!(HOST))
    );
    for (ip, host) in [("", ""), ("off", HOST), ("", HOST)] {
        let (ok, cfg) = run(ip, host);
        assert!(ok);
        assert_eq!(
            (&cfg["trusted_proxy"], &cfg["trusted_proxy_host"]),
            (&Value::Null, &Value::Null)
        );
    }
    for (ip, host) in [
        ("10.0.0.1", ""),
        ("0.0.0.0", HOST),
        ("10.0.0.0/8", HOST),
        ("10.0.0.1", "https://x"),
        ("10.0.0.1", "x:443"),
    ] {
        assert!(!run(ip, host).0, "{ip:?} {host:?} must be rejected");
    }
}
