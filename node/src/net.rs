//! Outbound HTTP to other nodes, with SSRF protection.
//!
//! Every request to a peer goes through [`Outbound::client_for`], which resolves
//! the host once, refuses non-public addresses, and pins the vetted address so a
//! second DNS lookup can't point the connection somewhere else.

use crate::util::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const USER_AGENT: &str = concat!("messagentic-node/", env!("CARGO_PKG_VERSION"));

pub struct Outbound {
    /// Allow http:// and private addresses (tests and local development only).
    pub insecure_dev: bool,
}

fn v4_is_public(v: Ipv4Addr) -> bool {
    let o = v.octets();
    !(v.is_private()
        || v.is_loopback()
        || v.is_link_local()
        || v.is_unspecified()
        || v.is_broadcast()
        || v.is_multicast()
        || v.is_documentation()
        || o[0] == 0                                  // 0.0.0.0/8
        || (o[0] == 100 && (o[1] & 0xc0) == 64)       // 100.64.0.0/10 shared address space
        || (o[0] == 198 && (o[1] & 0xfe) == 18)       // 198.18.0.0/15 benchmarking
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)    // 192.0.0.0/24 protocol assignments
        || o[0] >= 240) // 240.0.0.0/4 reserved
}

fn v6_is_public(v: Ipv6Addr) -> bool {
    if let Some(v4) = v.to_ipv4_mapped() {
        return v4_is_public(v4);
    }
    let s = v.segments();
    if s[..4] == [0, 0, 0, 0] && s[4] == 0xffff && s[5] == 0 {
        return false; // ::ffff:0:0/96 IPv4-translated
    }
    !(v.is_loopback()
        || v.is_unspecified()
        || v.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00                  // fc00::/7 unique local
        || (s[0] & 0xffc0) == 0xfe80                  // fe80::/10 link local
        || (s[0] & 0xffc0) == 0xfec0                  // fec0::/10 site local (deprecated)
        || (s[0] == 0x64 && s[1] == 0xff9b)           // 64:ff9b::/96 NAT64
        || s[0] == 0x2002                             // 2002::/16 6to4
        || (s[0] == 0x2001 && s[1] == 0x0db8)         // documentation
        || s[..6] == [0, 0, 0, 0, 0, 0]) // IPv4-compatible (deprecated)
}

pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v4_is_public(v),
        IpAddr::V6(v) => v6_is_public(v),
    }
}

impl Outbound {
    /// A client for one request to `url`: scheme checked, address vetted and pinned.
    pub async fn client_for(&self, url: &str) -> Result<reqwest::Client, Error> {
        let parsed = reqwest::Url::parse(url).map_err(|_| Error::bad("bad_url"))?;
        let builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy() // a proxy would bypass the address vetting below
            .timeout(TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .user_agent(USER_AGENT);
        if self.insecure_dev {
            return builder.build().map_err(Error::internal);
        }
        if parsed.scheme() != "https" {
            return Err(Error::bad("https_required"));
        }
        let host = parsed.host_str().ok_or(Error::bad("bad_url"))?.to_string();
        let port = parsed.port_or_known_default().unwrap_or(443);
        let lookup = tokio::net::lookup_host((host.as_str(), port));
        let addrs: Vec<SocketAddr> = tokio::time::timeout(DNS_TIMEOUT, lookup)
            .await
            .map_err(|_| Error::bad("dns_timeout"))?
            .map_err(|_| Error::bad("dns_failed"))?
            .collect();
        if addrs.is_empty() {
            return Err(Error::bad("dns_failed"));
        }
        if addrs.iter().any(|a| !is_public(a.ip())) {
            return Err(Error::forbidden("private_address"));
        }
        builder.resolve_to_addrs(&host, &addrs).build().map_err(Error::internal)
    }
}

/// Read a response body, refusing anything larger than `max` bytes.
pub async fn read_limited(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>, Error> {
    if resp.content_length().is_some_and(|n| n as usize > max) {
        return Err(Error::bad("response_too_large"));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| Error::bad("read_failed"))? {
        if out.len() + chunk.len() > max {
            return Err(Error::bad("response_too_large"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::is_public;

    #[test]
    fn address_classification() {
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.1",
            "172.16.5.5",
            "169.254.1.1",
            "0.0.0.0",
            "0.1.2.3",
            "100.64.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:a00:1::1",
            "::127.0.0.1",
            "::ffff:0:a00:1",
            "fec0::1",
        ] {
            assert!(!is_public(private.parse().unwrap()), "{private} must be refused");
        }
        for public in ["1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "::ffff:1.1.1.1"] {
            assert!(is_public(public.parse().unwrap()), "{public} must be allowed");
        }
    }
}
