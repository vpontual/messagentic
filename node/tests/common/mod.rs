//! Shared helpers: spawn real nodes on loopback and drive their private APIs.
#![allow(dead_code)]

use messagentic_node::node::{self, Config};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;

pub struct TestNode {
    pub handle: String,
    pub data: PathBuf,
    pub private: String,
    pub admin: String,
    /// The recovery key, "exported" right after init as the setup guide says.
    pub recovery_secret: String,
    pub_addr: std::net::SocketAddr,
    priv_addr: std::net::SocketAddr,
    task: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
    _dir: tempfile::TempDir,
}

pub async fn spawn(name: &str) -> TestNode {
    spawn_with(name, |_| {}).await
}

/// Spawn a node, letting the test adjust its config before it starts.
pub async fn spawn_with(name: &str, adjust: impl FnOnce(&mut Config)) -> TestNode {
    let public = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let private = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pub_addr = public.local_addr().unwrap();
    let priv_addr = private.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let data: PathBuf = dir.path().join("data");
    let handle = format!("{name}@{pub_addr}");
    let mut cfg = Config {
        handle: handle.clone(),
        url: format!("http://{pub_addr}"),
        public_listen: pub_addr.to_string(),
        private_listen: priv_addr.to_string(),
        insecure_dev: true,
        webhook_url: None,
        private_hosts: vec![],
        trusted_proxy: None,
        trusted_proxy_host: None,
        notify_url: None,
        notify_messages: true,
        webhook_secret: None,
        history_days: node::DEFAULT_HISTORY_DAYS,
    };
    adjust(&mut cfg);
    node::init(&data, &cfg).unwrap();
    let admin = std::fs::read_to_string(data.join("admin.token")).unwrap();
    let recovery_secret = std::fs::read_to_string(data.join(node::RECOVERY_KEY_FILE)).unwrap();
    std::fs::remove_file(data.join(node::RECOVERY_KEY_FILE)).unwrap();
    let n = node::load(&data).unwrap();
    let task = tokio::spawn(node::serve(n, public, private));
    TestNode {
        handle,
        data: data.clone(),
        private: format!("http://{priv_addr}"),
        admin,
        recovery_secret,
        pub_addr,
        priv_addr,
        task: Some(task),
        _dir: dir,
    }
}

impl TestNode {
    /// Stop the node (as `docker compose stop` would). Its data and ports are kept.
    pub async fn stop(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort();
            let _ = t.await;
        }
    }

    /// Start it again on the same data and addresses.
    pub async fn start(&mut self) {
        let public = tokio::net::TcpListener::bind(self.pub_addr).await.unwrap();
        let private = tokio::net::TcpListener::bind(self.priv_addr).await.unwrap();
        self.admin = std::fs::read_to_string(self.data.join("admin.token")).unwrap();
        let n = node::load(&self.data).unwrap();
        self.task = Some(tokio::spawn(node::serve(n, public, private)));
    }

    pub async fn call(&self, method: &str, path: &str, token: &str, body: Option<Value>) -> (u16, Value) {
        let c = reqwest::Client::new();
        let url = format!("{}{}", self.private, path);
        let req = match method {
            "GET" => c.get(url),
            _ => c.post(url).json(&body.unwrap_or(json!({}))),
        };
        let r = req.bearer_auth(token).send().await.unwrap();
        let s = r.status().as_u16();
        (s, r.json().await.unwrap_or(Value::Null))
    }
    pub async fn admin(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        self.call(method, path, &self.admin.clone(), body).await
    }
}

pub async fn wait_for<F: Fn(&Value) -> bool>(n: &TestNode, token: &str, path: &str, pred: F) -> Value {
    for _ in 0..40 {
        let (_, v) = n.call("GET", path, token, None).await;
        if pred(&v) {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("timed out waiting on {path}");
}

/// Alice invites Bob; returns the invite URL after the connection is made.
pub async fn connect(alice: &TestNode, bob: &TestNode) -> String {
    let (s, inv) = alice.admin("POST", "/admin/invite", None).await;
    assert_eq!(s, 200);
    let invite = inv["invite"].as_str().unwrap().to_string();
    let (s, acc) = bob
        .admin("POST", "/admin/accept", Some(json!({ "invite": invite })))
        .await;
    assert_eq!(s, 200, "{acc}");
    let (_, reqs) = alice.admin("GET", "/admin/requests", None).await;
    let req_id = reqs["requests"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(reqs["requests"][0]["handle"], bob.handle);
    let (s, ok) = alice
        .admin("POST", &format!("/admin/requests/{req_id}/approve"), None)
        .await;
    assert_eq!(s, 200, "{ok}");
    invite
}
