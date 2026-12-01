//! Identity recovery with pre-rotation (SPEC §11).
//!
//! At setup a node creates a **recovery key** and publishes only a commitment to it
//! (`SHA-256(tag || recovery public key)`) inside its signed node certificate. Contacts pin
//! that commitment when they connect. If the node is compromised, its owner uses the offline
//! recovery key to sign a **rotation**: old identity → new identity, plus a commitment to the
//! *next* recovery key. Contacts accept a rotation only if the recovery key matches the
//! commitment they pinned, so whoever stole the node's keys can't rotate it themselves.

use crate::identity::{self, did_from_public, public_from_did};
use crate::util::{Error, b64d, b64e, now};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const COMMIT_TAG: &str = "messagentic/v1/recovery-commitment";
pub const ROTATION_TAG: &str = "messagentic/v1/rotation";
/// Prefix of a printed recovery key, so it's recognisable wherever it's stored.
pub const SECRET_PREFIX: &str = "messagentic-recovery-";

/// The commitment to a recovery public key, as published and pinned.
pub fn commitment(recovery_pub: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(COMMIT_TAG.as_bytes());
    h.update([0]);
    h.update(recovery_pub);
    b64e(&h.finalize())
}

/// Render a recovery key for the owner to store offline.
pub fn export_secret(seed: &[u8; 32]) -> String {
    format!("{SECRET_PREFIX}{}", b64e(seed))
}

/// Parse a recovery key the owner typed or pasted.
pub fn import_secret(s: &str) -> Result<SigningKey, Error> {
    let raw = s
        .trim()
        .strip_prefix(SECRET_PREFIX)
        .ok_or(Error::bad("bad_recovery_key"))?;
    let seed: [u8; 32] = b64d(raw)?.try_into().map_err(|_| Error::bad("bad_recovery_key"))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// A signed rotation from one identity to the next.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rotation {
    pub payload_b64: String,
    /// Signature by the recovery key whose commitment the old identity published.
    pub sig_recovery: String,
    /// Signature by the new identity key: the new key consents to the rotation.
    pub sig_new: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RotationPayload {
    pub v: u32,
    pub old: String,
    pub new: String,
    /// The recovery public key being used (must match the old identity's commitment).
    pub recovery_pub: String,
    /// Commitment to the next recovery key, for the new identity.
    pub next_commitment: String,
    pub at: i64,
}

/// Sign a rotation. `recovery` must be the key behind the old identity's commitment.
pub fn sign_rotation(
    old_identity: &str,
    recovery: &SigningKey,
    new_identity: &SigningKey,
    next_commitment: &str,
) -> Rotation {
    let payload = RotationPayload {
        v: 1,
        old: old_identity.to_string(),
        new: did_from_public(&new_identity.verifying_key().to_bytes()),
        recovery_pub: b64e(&recovery.verifying_key().to_bytes()),
        next_commitment: next_commitment.to_string(),
        at: now(),
    };
    let bytes = serde_json::to_vec(&payload).expect("serialize rotation");
    Rotation {
        payload_b64: b64e(&bytes),
        sig_recovery: b64e(&identity::sign(recovery, ROTATION_TAG, &bytes)),
        sig_new: b64e(&identity::sign(new_identity, ROTATION_TAG, &bytes)),
    }
}

/// Verify a rotation against what we pinned for a contact: their current identity and
/// their recovery commitment. Returns the new identity and its next commitment.
pub fn verify_rotation(r: &Rotation, pinned_identity: &str, pinned_commitment: &str) -> Result<RotationPayload, Error> {
    let bytes = b64d(&r.payload_b64)?;
    let p: RotationPayload = serde_json::from_slice(&bytes).map_err(|_| Error::bad("bad_rotation"))?;
    if p.v != 1 || p.old != pinned_identity {
        return Err(Error::forbidden("rotation_not_for_this_identity"));
    }
    let recovery_pub: [u8; 32] = b64d(&p.recovery_pub)?
        .try_into()
        .map_err(|_| Error::bad("bad_rotation"))?;
    if pinned_commitment.is_empty() || commitment(&recovery_pub) != pinned_commitment {
        return Err(Error::forbidden("recovery_key_not_committed"));
    }
    if !identity::verify(&recovery_pub, ROTATION_TAG, &bytes, &b64d(&r.sig_recovery)?) {
        return Err(Error::forbidden("bad_recovery_signature"));
    }
    let new_pub = public_from_did(&p.new)?;
    if !identity::verify(&new_pub, ROTATION_TAG, &bytes, &b64d(&r.sig_new)?) {
        return Err(Error::forbidden("bad_new_identity_signature"));
    }
    if p.new == p.old || b64d(&p.next_commitment)?.len() != 32 {
        return Err(Error::bad("bad_rotation"));
    }
    Ok(p)
}

/// Walk a rotation chain (oldest first) from what we pinned for a contact. Rotations
/// before the pinned identity are skipped; from there each step must verify against the
/// previous step's commitment. Returns the final identity and its commitment.
pub fn verify_chain(
    chain: &[Rotation],
    pinned_identity: &str,
    pinned_commitment: &str,
) -> Result<(String, String), Error> {
    let mut identity = pinned_identity.to_string();
    let mut commitment_now = pinned_commitment.to_string();
    let mut started = false;
    for r in chain {
        let claimed: RotationPayload =
            serde_json::from_slice(&b64d(&r.payload_b64)?).map_err(|_| Error::bad("bad_rotation"))?;
        if !started && claimed.old != identity {
            continue;
        }
        started = true;
        let p = verify_rotation(r, &identity, &commitment_now)?;
        identity = p.new;
        commitment_now = p.next_commitment;
    }
    if !started {
        return Err(Error::forbidden("rotation_not_for_this_identity"));
    }
    Ok((identity, commitment_now))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::new_seed;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&new_seed())
    }

    #[test]
    fn secret_round_trip() {
        let seed = new_seed();
        let k = import_secret(&format!("  {}\n", export_secret(&seed))).unwrap();
        assert_eq!(k.to_bytes(), seed);
        assert!(import_secret("not-a-key").is_err());
    }

    #[test]
    fn rotation_accepted_only_with_the_committed_recovery_key() {
        let old_id = key();
        let old_did = did_from_public(&old_id.verifying_key().to_bytes());
        let recovery = key();
        let pinned = commitment(&recovery.verifying_key().to_bytes());
        let new_id = key();
        let next = commitment(&key().verifying_key().to_bytes());

        let r = sign_rotation(&old_did, &recovery, &new_id, &next);
        let p = verify_rotation(&r, &old_did, &pinned).unwrap();
        assert_eq!(p.new, did_from_public(&new_id.verifying_key().to_bytes()));
        assert_eq!(p.next_commitment, next);

        // Someone who stole the node (identity key) but not the recovery key.
        let forged = sign_rotation(&old_did, &old_id, &key(), &next);
        assert!(verify_rotation(&forged, &old_did, &pinned).is_err());
        // A rotation for someone else, or once already applied (identity moved on).
        let other = did_from_public(&key().verifying_key().to_bytes());
        assert!(verify_rotation(&r, &other, &pinned).is_err());
        // No commitment pinned: never accept.
        assert!(verify_rotation(&r, &old_did, "").is_err());
        // Tampered payload, or a new key that didn't sign.
        let mut t = r.clone();
        t.sig_new = sign_rotation(&old_did, &recovery, &key(), &next).sig_new;
        assert!(verify_rotation(&t, &old_did, &pinned).is_err());
    }

    #[test]
    fn chains_are_walked_from_the_pinned_identity() {
        let id0 = key();
        let did0 = did_from_public(&id0.verifying_key().to_bytes());
        let (rec0, rec1, rec2) = (key(), key(), key());
        let (id1, id2) = (key(), key());
        let c = |k: &SigningKey| commitment(&k.verifying_key().to_bytes());
        let r1 = sign_rotation(&did0, &rec0, &id1, &c(&rec1));
        let did1 = did_from_public(&id1.verifying_key().to_bytes());
        let r2 = sign_rotation(&did1, &rec1, &id2, &c(&rec2));
        let did2 = did_from_public(&id2.verifying_key().to_bytes());
        let chain = [r1.clone(), r2.clone()];
        // A contact still on identity 0 walks both steps; one on identity 1 walks the last.
        assert_eq!(
            verify_chain(&chain, &did0, &c(&rec0)).unwrap(),
            (did2.clone(), c(&rec2))
        );
        assert_eq!(
            verify_chain(&chain, &did1, &c(&rec1)).unwrap(),
            (did2.clone(), c(&rec2))
        );
        // Already current, or a chain with a broken link, or a gap: refused.
        assert!(verify_chain(&chain, &did2, &c(&rec2)).is_err());
        let bad_link = sign_rotation(&did1, &key(), &id2, &c(&rec2));
        assert!(verify_chain(&[r1.clone(), bad_link], &did0, &c(&rec0)).is_err());
        assert!(verify_chain(&[r2], &did0, &c(&rec0)).is_err());
    }
}
