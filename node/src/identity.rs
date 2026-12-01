//! Identity keys, did:key, node certificates and domain-separated signatures (SPEC §1–2).

use crate::util::{Error, b64d, b64e, now, random_bytes};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const CERT_TAG: &str = "messagentic/v1/cert";
pub const MAX_CERT_LIFETIME: i64 = 7 * 24 * 3600;
pub const CLOCK_SKEW: i64 = 300;

pub fn new_seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    s.copy_from_slice(&random_bytes(32));
    s
}

pub fn did_from_public(pk: &[u8; 32]) -> String {
    let mut raw = vec![0xed, 0x01];
    raw.extend_from_slice(pk);
    format!("did:key:z{}", bs58::encode(raw).into_string())
}

pub fn public_from_did(did: &str) -> Result<[u8; 32], Error> {
    let rest = did.strip_prefix("did:key:z").ok_or(Error::bad("bad_did"))?;
    let raw = bs58::decode(rest).into_vec().map_err(|_| Error::bad("bad_did"))?;
    if raw.len() != 34 || raw[0] != 0xed || raw[1] != 0x01 {
        return Err(Error::bad("bad_did"));
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&raw[2..]);
    Ok(pk)
}

fn tagged(tag: &str, msg: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(tag.len() + 1 + msg.len());
    v.extend_from_slice(tag.as_bytes());
    v.push(0);
    v.extend_from_slice(msg);
    v
}

pub fn sign(key: &SigningKey, tag: &str, msg: &[u8]) -> Vec<u8> {
    key.sign(&tagged(tag, msg)).to_bytes().to_vec()
}

pub fn verify(pk: &[u8], tag: &str, msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = <[u8; 32]>::try_from(pk) else { return false };
    let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(sig) else {
        return false;
    };
    vk.verify_strict(&tagged(tag, msg), &sig).is_ok()
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SignedCert {
    pub payload_b64: String,
    pub sig: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CertPayload {
    pub v: u32,
    pub iss: String,
    pub sub_sig: String,
    pub url: String,
    pub handle: String,
    /// Commitment to the identity's recovery key (see `recovery`). Contacts pin it.
    pub recovery: String,
    pub nbf: i64,
    pub exp: i64,
    pub serial: String,
}

/// What a node certificate binds to its identity, besides the node key.
pub struct CertSubject<'a> {
    pub url: &'a str,
    pub handle: &'a str,
    pub recovery_commitment: &'a str,
}

pub fn issue_cert(identity: &SigningKey, node_pub: &[u8; 32], subject: &CertSubject, at: i64) -> SignedCert {
    let payload = CertPayload {
        v: 1,
        iss: did_from_public(&identity.verifying_key().to_bytes()),
        sub_sig: b64e(node_pub),
        url: subject.url.to_string(),
        handle: subject.handle.to_string(),
        recovery: subject.recovery_commitment.to_string(),
        nbf: at,
        exp: at + MAX_CERT_LIFETIME,
        serial: b64e(&random_bytes(16)),
    };
    let bytes = serde_json::to_vec(&payload).expect("serialize cert");
    SignedCert {
        payload_b64: b64e(&bytes),
        sig: b64e(&sign(identity, CERT_TAG, &bytes)),
    }
}

/// Verify a cert against the identity we expect. Returns the payload and node key.
pub fn verify_cert(cert: &SignedCert, expected_identity: &str, at: i64) -> Result<(CertPayload, [u8; 32]), Error> {
    let bytes = b64d(&cert.payload_b64)?;
    let root = public_from_did(expected_identity)?;
    if !verify(&root, CERT_TAG, &bytes, &b64d(&cert.sig)?) {
        return Err(Error::bad("bad_cert"));
    }
    let p: CertPayload = serde_json::from_slice(&bytes).map_err(|_| Error::bad("bad_cert"))?;
    if p.v != 1 || p.iss != expected_identity || p.exp - p.nbf > MAX_CERT_LIFETIME {
        return Err(Error::bad("bad_cert"));
    }
    if at + CLOCK_SKEW < p.nbf || at - CLOCK_SKEW > p.exp {
        return Err(Error::bad("cert_expired"));
    }
    let node: [u8; 32] = b64d(&p.sub_sig)?.try_into().map_err(|_| Error::bad("bad_cert"))?;
    Ok((p, node))
}

/// 8-digit safety code from an MLS epoch authenticator (SPEC §5.6).
pub fn safety_code(epoch_authenticator: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(tagged("messagentic/v1/safety", epoch_authenticator));
    let n = u64::from_be_bytes(h[..8].try_into().unwrap()) % 100_000_000;
    let s = format!("{n:08}");
    format!("{} {}", &s[..4], &s[4..])
}

pub fn current_cert_valid(cert: &SignedCert, identity: &str) -> bool {
    verify_cert(cert, identity, now() + 24 * 3600).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_round_trip_and_cert() {
        let id = SigningKey::from_bytes(&new_seed());
        let node = SigningKey::from_bytes(&new_seed());
        let did = did_from_public(&id.verifying_key().to_bytes());
        assert!(did.starts_with("did:key:z6Mk"));
        assert_eq!(public_from_did(&did).unwrap(), id.verifying_key().to_bytes());
        let subject = CertSubject {
            url: "https://x",
            handle: "a@x",
            recovery_commitment: "rc",
        };
        let c = issue_cert(&id, &node.verifying_key().to_bytes(), &subject, 1000);
        let (p, k) = verify_cert(&c, &did, 1000).unwrap();
        assert_eq!(k, node.verifying_key().to_bytes());
        assert_eq!(p.handle, "a@x");
        assert_eq!(p.recovery, "rc");
        // wrong identity
        let other = did_from_public(&node.verifying_key().to_bytes());
        assert!(verify_cert(&c, &other, 1000).is_err());
        // expired
        assert!(verify_cert(&c, &did, 1000 + MAX_CERT_LIFETIME + 301).is_err());
    }

    #[test]
    fn safety_code_format() {
        let c = safety_code(b"abc");
        assert_eq!(c.len(), 9);
        assert_eq!(c, safety_code(b"abc"));
        assert_ne!(c, safety_code(b"abd"));
    }
}
