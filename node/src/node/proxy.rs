//! The one reverse proxy the owner may put in front of the private API.
//!
//! The private API refuses any request that carries forwarding headers (`refuse_proxied`). When the
//! owner names a trusted proxy, the two headers that proxy adds are removed here, and only for a
//! request that provably came through it. Everything else, Cloudflare's headers included, is left
//! in place and refused as before.

use super::{Config, Shared};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::HeaderMap;
use axum::http::header::HOST;
use axum::middleware::Next;
use axum::response::Response;
use std::net::{IpAddr, SocketAddr};

const FOR: &str = "x-forwarded-for";
const PROTO: &str = "x-forwarded-proto";

/// The header's value if it appears exactly once.
fn only<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut all = h.get_all(name).iter();
    let first = all.next()?;
    if all.next().is_some() {
        return None;
    }
    first.to_str().ok().map(str::trim)
}

/// Did this request come from the trusted proxy, for its host name, over HTTPS, in a single hop?
fn came_through(cfg: &Config, peer: IpAddr, h: &HeaderMap) -> bool {
    let (Some(ip), Some(name)) = (&cfg.trusted_proxy, &cfg.trusted_proxy_host) else {
        return false;
    };
    let host = only(h, HOST.as_str()).map(|v| v.strip_suffix(":443").unwrap_or(v));
    // The connection's own address, never a header: a header can be written by anyone.
    ip.parse::<IpAddr>().is_ok_and(|ip| ip.to_canonical() == peer.to_canonical())
        && host.is_some_and(|v| v.eq_ignore_ascii_case(name))
        && only(h, PROTO) == Some("https")
        // One address means one hop. A list, or a second header, means another proxy sits in front.
        && only(h, FOR).is_some_and(|v| v.parse::<IpAddr>().is_ok())
}

pub(super) async fn admit(State(n): State<Shared>, mut req: Request, next: Next) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    // Agents use the direct address: MCP stays closed here even if the owner also lists this host name for it.
    let path = req.uri().path();
    let mcp = path == "/mcp" || path.starts_with("/mcp/");
    if !mcp && peer.is_some_and(|p| came_through(&n.cfg, p, req.headers())) {
        req.headers_mut().remove(FOR);
        req.headers_mut().remove(PROTO);
    }
    next.run(req).await
}
