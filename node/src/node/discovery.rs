//! Fetch and verify another node's discovery document (SPEC §3).

use super::{DiscoveryDoc, Node};
use crate::identity;
use crate::util::{Error, now, split_handle};

/// Upper bound for a discovery document; real ones are well under 2 KiB.
const MAX_DISCOVERY_BYTES: usize = 16 * 1024;

pub struct Peer {
    pub handle: String,
    pub identity: String,
    pub url: String,
    pub node_key: Vec<u8>,
    /// The peer's recovery commitment, signed into its certificate; pinned at connect time.
    pub recovery: String,
    /// The peer's published rotation chain (used to notice a contact that recovered).
    pub rotations: Vec<crate::recovery::Rotation>,
}

impl Node {
    /// Base URL for a handle (SPEC §3): https://host, or http:// in dev mode.
    fn base_for(&self, handle: &str) -> Result<String, Error> {
        let (_, host) = split_handle(handle)?;
        Ok(if self.cfg.insecure_dev {
            format!("http://{host}")
        } else {
            format!("https://{host}")
        })
    }

    /// Fetch and verify a peer's discovery document (SPEC §3).
    pub async fn discover(&self, handle: &str, expected_identity: Option<&str>) -> Result<Peer, Error> {
        let base = self.base_for(handle)?;
        let url = format!("{base}/.well-known/messagentic");
        let resp = self
            .out
            .client_for(&url)
            .await?
            .get(&url)
            .send()
            .await
            .map_err(|_| Error::bad("discovery_failed"))?;
        if !resp.status().is_success() {
            return Err(Error::bad("discovery_failed"));
        }
        let bytes = crate::net::read_limited(resp, MAX_DISCOVERY_BYTES).await?;
        let doc: DiscoveryDoc = serde_json::from_slice(&bytes).map_err(|_| Error::bad("bad_discovery"))?;
        if expected_identity.is_some_and(|exp| doc.identity != exp) {
            return Err(Error::forbidden("identity_mismatch"));
        }
        let (p, node_key) = identity::verify_cert(&doc.cert, &doc.identity, now())?;
        if p.handle != handle || p.url.trim_end_matches('/') != base {
            return Err(Error::forbidden("cert_location_mismatch"));
        }
        Ok(Peer {
            handle: handle.to_string(),
            identity: doc.identity,
            url: base,
            node_key: node_key.to_vec(),
            recovery: p.recovery,
            rotations: doc.rotations,
        })
    }
}
