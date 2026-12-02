//! Tells the owner when a newer release of Messagentic is out.
//!
//! Once a few hours the node asks the project's release page for its latest release and remembers
//! the version number. The owner page and `messagentic status` then say "version X is available".
//! No handle or account information is sent (only the User-Agent, with the version; the release host sees the node's IP address like any web request), the answer
//! is reduced to a plain `x.y.z` before it is stored, and it never changes anything by itself: updating
//! is the owner's act (`deploy/update.sh`).
//!
//! `MESSAGENTIC_UPDATE_CHECK=false` turns it off. `MESSAGENTIC_UPDATE_URL` points it at another
//! release endpoint with the same JSON shape (GitHub and Forgejo both answer `tag_name`, `html_url`),
//! for a fork. It is also off for `insecure_dev` nodes (tests, local development).

use super::{Shared, auth_any};
use crate::util::{Error, LockExt, now};
use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use serde_json::{Value, json};

/// The version this node runs.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Where the project publishes releases.
pub const DEFAULT_URL: &str = "https://api.github.com/repos/vpontual/messagentic/releases/latest";
const CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(6 * 3600);
const FIRST_CHECK_AFTER: std::time::Duration = std::time::Duration::from_secs(90);
const MAX_BODY: usize = 256 * 1024;

#[derive(Default, Clone, Debug)]
pub struct UpdateState {
    /// Unix time of the last successful check (0: none yet).
    pub checked: i64,
    /// Latest release as `x.y.z`, only ever a validated version number.
    pub latest: Option<String>,
    /// Release page, only if it is a plain https URL.
    pub url: Option<String>,
}

/// `v1.2.3` or `1.2.3` as numbers. Anything else (pre-releases, extra parts, text) is not a release we announce.
pub fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let s = s.trim().strip_prefix('v').unwrap_or(s.trim());
    let mut it = s.split('.');
    let mut next = || {
        let p = it.next()?;
        (!p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit())).then(|| p.parse::<u64>().ok())?
    };
    let v = (next()?, next()?, next()?);
    it.next().is_none().then_some(v)
}

pub fn newer(latest: &str, current: &str) -> bool {
    matches!((parse_version(latest), parse_version(current)), (Some(l), Some(c)) if l > c)
}

fn plain_https(u: &str) -> bool {
    u.len() <= 300 && u.starts_with("https://") && u.bytes().all(|b| (0x21..0x7f).contains(&b))
}

fn enabled(n: &Shared) -> bool {
    !n.cfg.insecure_dev
        && !matches!(
            std::env::var("MESSAGENTIC_UPDATE_CHECK")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "false" | "0" | "no" | "off"
        )
}

fn endpoint() -> String {
    std::env::var("MESSAGENTIC_UPDATE_URL")
        .ok()
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_URL.to_string())
}

/// Ask a release endpoint for its latest release: `(x.y.z, release page if plain https)`.
async fn fetch(client: &reqwest::Client, url: &str) -> Result<(String, Option<String>), String> {
    let resp = client
        .get(url)
        .header("accept", "application/json")
        .header("user-agent", format!("messagentic/{VERSION}"))
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("answered {}", resp.status()));
    }
    let bytes = crate::net::read_limited(resp, MAX_BODY)
        .await
        .map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let tag = v["tag_name"].as_str().unwrap_or_default();
    let (a, b, c) = parse_version(tag).ok_or("no release version in the answer")?;
    Ok((
        format!("{a}.{b}.{c}"),
        v["html_url"].as_str().filter(|u| plain_https(u)).map(String::from),
    ))
}

async fn check(n: &Shared) -> Result<(), String> {
    // Its own client: the node's webhook client refuses redirects, but a renamed or moved repository answers with one.
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()
        .map_err(|e| e.to_string())?;
    let (latest, url) = fetch(&client, &endpoint()).await?;
    let was = n.update.locked().latest.clone();
    *n.update.locked() = UpdateState {
        checked: now(),
        latest: Some(latest.clone()),
        url,
    };
    if was.as_deref() != Some(latest.as_str()) && newer(&latest, VERSION) {
        tracing::info!("Messagentic {latest} is available (this node runs {VERSION}): run deploy/update.sh");
    }
    Ok(())
}

/// Background loop. Failures are quiet (a node with no route to the internet is fine): the last answer stays.
pub async fn run(n: Shared) {
    if !enabled(&n) {
        return;
    }
    tokio::time::sleep(FIRST_CHECK_AFTER).await;
    loop {
        if let Err(e) = check(&n).await {
            tracing::debug!("update check: {e}");
        }
        tokio::time::sleep(CHECK_EVERY).await;
    }
}

/// What the owner page and `status` show.
pub fn info(n: &Shared) -> Value {
    let s = n.update.locked().clone();
    let available = s.latest.as_deref().is_some_and(|l| newer(l, VERSION));
    json!({
        "current": VERSION,
        "latest": s.latest,
        "update_available": available,
        "release_url": if available { s.url } else { None },
        "checked": s.checked,
        "check_enabled": enabled(n),
    })
}

pub(super) async fn get(State(n): State<Shared>, h: HeaderMap) -> Result<Json<Value>, Error> {
    auth_any(&n, &h, &["approver", "sends"])?;
    Ok(Json(info(&n)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_release_numbers_count() {
        assert_eq!(parse_version("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("0.10.0"), Some((0, 10, 0)));
        for bad in [
            "",
            "v1.2",
            "1.2.3.4",
            "1.2.3-rc1",
            "v1.2.x",
            "latest",
            "1.2.3 ; rm",
            "1..3",
            "9999999.0.0",
        ] {
            assert_eq!(parse_version(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn newer_compares_numbers_not_text() {
        assert!(newer("0.10.0", "0.9.0"));
        assert!(newer("1.0.0", "0.99.99"));
        assert!(!newer("0.1.0", "0.1.0"));
        assert!(!newer("0.1.0", "0.2.0"));
        assert!(!newer("junk", "0.1.0"));
    }

    async fn serve(status: u16, body: &'static str) -> String {
        let app = axum::Router::new().route(
            "/latest",
            axum::routing::get(move || async move {
                (
                    axum::http::StatusCode::from_u16(status).unwrap(),
                    [("content-type", "application/json")],
                    body,
                )
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/latest", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await });
        url
    }

    #[tokio::test]
    async fn the_answer_is_reduced_to_a_version_and_a_plain_link() {
        let c = reqwest::Client::new();
        let ok = serve(
            200,
            r#"{"tag_name":"v2.3.4","html_url":"https://example.com/r/v2.3.4","body":"<script>x</script>"}"#,
        )
        .await;
        assert_eq!(
            fetch(&c, &ok).await.unwrap(),
            ("2.3.4".into(), Some("https://example.com/r/v2.3.4".into()))
        );
        // A hostile or broken answer yields no announcement and no link.
        let evil = serve(200, r#"{"tag_name":"v2.3.4","html_url":"javascript:alert(1)"}"#).await;
        assert_eq!(fetch(&c, &evil).await.unwrap(), ("2.3.4".into(), None));
        for body in [
            r#"{"tag_name":"<img src=x onerror=1>"}"#,
            r#"{"tag_name":"v1.2.3-rc1"}"#,
            r#"{}"#,
            "not json",
        ] {
            let u = serve(200, body).await;
            assert!(fetch(&c, &u).await.is_err(), "{body}");
        }
        let missing = serve(404, "{}").await;
        assert!(fetch(&c, &missing).await.is_err());
    }

    #[test]
    fn a_release_link_must_be_plain_https() {
        assert!(plain_https(
            "https://github.com/example/messagentic/releases/tag/v1.0.0"
        ));
        for bad in [
            "http://x.example/",
            "javascript:alert(1)",
            "https://x.example/a b",
            "https://x.example/\u{202e}x",
        ] {
            assert!(!plain_https(bad), "{bad:?}");
        }
    }
}
