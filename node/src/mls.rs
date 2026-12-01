//! MLS (RFC 9420) via OpenMLS: one two-member group per connection (SPEC §5–6).

use crate::util::Error;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::RustCrypto;
use openmls_sqlite_storage::{Codec, Connection, SqliteStorageProvider};
use openmls_traits::OpenMlsProvider;
use openmls_traits::types::SignatureScheme;

pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
/// Past epochs kept so a message the contact sent just before a key update still
/// decrypts. Small on purpose: past epoch secrets weaken forward secrecy.
const MAX_PAST_EPOCHS: usize = 2;

/// What an incoming message turned out to be (SPEC §12).
pub enum Incoming {
    /// Application data from the contact.
    App(Vec<u8>),
    /// The contact refreshed its own keys (a commit on its turn); merged.
    Commit,
}

#[derive(Default)]
pub struct JsonCodec;
impl Codec for JsonCodec {
    type Error = serde_json::Error;
    fn to_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }
    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

pub struct Provider {
    crypto: RustCrypto,
    storage: SqliteStorageProvider<JsonCodec, Connection>,
}

impl OpenMlsProvider for Provider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = SqliteStorageProvider<JsonCodec, Connection>;
    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }
    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }
    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

/// Is this an MLS PrivateMessage carrying a commit? (The content type is in the clear.)
pub fn is_commit(bytes: &[u8]) -> bool {
    match MlsMessageIn::tls_deserialize_exact(bytes).map(|m| m.extract()) {
        Ok(MlsMessageBodyIn::PrivateMessage(pm)) => ProtocolMessage::from(pm).content_type() == ContentType::Commit,
        _ => false,
    }
}

pub struct Mls {
    provider: Provider,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
}

/// A group created for an approved connection request.
pub struct NewGroup {
    pub group_id: Vec<u8>,
    /// TLS-serialized Welcome to send to the peer.
    pub welcome: Vec<u8>,
    /// Input for the safety code (SPEC §5.6).
    pub epoch_authenticator: Vec<u8>,
}

/// What we learn about the other member when a group is set up.
pub struct PeerLeaf {
    pub identity: String,
    pub signature_key: Vec<u8>,
}

fn e<T: std::fmt::Display>(code: &'static str) -> impl FnOnce(T) -> Error {
    move |err| {
        tracing::warn!("mls {code}: {err}");
        Error::bad(code)
    }
}

impl Mls {
    pub fn open(
        path: &std::path::Path,
        identity_did: &str,
        node_seed: &[u8; 32],
        node_pub: &[u8; 32],
    ) -> anyhow::Result<Self> {
        let conn = Connection::open(path)?;
        let mut storage = SqliteStorageProvider::<JsonCodec, Connection>::new(conn);
        storage.run_migrations()?;
        let provider = Provider {
            crypto: RustCrypto::default(),
            storage,
        };
        let signer = SignatureKeyPair::from_raw(SignatureScheme::ED25519, node_seed.to_vec(), node_pub.to_vec());
        signer.store(provider.storage())?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(identity_did.as_bytes().to_vec()).into(),
            signature_key: node_pub.to_vec().into(),
        };
        Ok(Self {
            provider,
            signer,
            credential,
        })
    }

    /// Settings for creating a group. OpenMLS builds create and join settings separately;
    /// they must match (`create_and_join_settings_match` checks).
    fn create_config() -> MlsGroupCreateConfig {
        MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .padding_size(256)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(20, 1000))
            .max_past_epochs(MAX_PAST_EPOCHS)
            .build()
    }

    fn join_config() -> MlsGroupJoinConfig {
        MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .padding_size(256)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(20, 1000))
            .max_past_epochs(MAX_PAST_EPOCHS)
            .build()
    }

    /// A fresh KeyPackage (TLS bytes) for accepting an invite.
    pub fn key_package(&self) -> Result<Vec<u8>, Error> {
        let bundle = KeyPackage::builder()
            .build(CIPHERSUITE, &self.provider, &self.signer, self.credential.clone())
            .map_err(Error::internal)?;
        bundle.key_package().tls_serialize_detached().map_err(Error::internal)
    }

    /// Validate a peer's KeyPackage; return it with the identity + key in its leaf.
    pub fn validate_key_package(&self, bytes: &[u8]) -> Result<(KeyPackage, PeerLeaf), Error> {
        let kp_in = KeyPackageIn::tls_deserialize_exact(bytes).map_err(e("bad_key_package"))?;
        let kp = kp_in
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(e("bad_key_package"))?;
        if kp.ciphersuite() != CIPHERSUITE {
            return Err(Error::bad("bad_ciphersuite"));
        }
        let leaf = kp.leaf_node();
        let identity =
            String::from_utf8(leaf.credential().serialized_content().to_vec()).map_err(e("bad_credential"))?;
        let peer = PeerLeaf {
            identity,
            signature_key: leaf.signature_key().as_slice().to_vec(),
        };
        Ok((kp, peer))
    }

    /// Create the group for an approved request and add the peer.
    pub fn create_group_with(&self, kp: KeyPackage) -> Result<NewGroup, Error> {
        let config = Self::create_config();
        let gid = GroupId::from_slice(&crate::util::random_bytes(16));
        let mut group = MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &config,
            gid.clone(),
            self.credential.clone(),
        )
        .map_err(Error::internal)?;
        let (_commit, welcome, _info) = group
            .add_members(&self.provider, &self.signer, core::slice::from_ref(&kp))
            .map_err(Error::internal)?;
        group.merge_pending_commit(&self.provider).map_err(Error::internal)?;
        let welcome = welcome.to_bytes().map_err(Error::internal)?;
        Ok(NewGroup {
            group_id: gid.as_slice().to_vec(),
            welcome,
            epoch_authenticator: group.epoch_authenticator().as_slice().to_vec(),
        })
    }

    /// Join from a Welcome. Returns (group id, the other member, safety code input).
    /// The caller must check the peer and call `delete_group` if it doesn't match.
    pub fn join(&self, welcome: &[u8]) -> Result<(Vec<u8>, PeerLeaf, Vec<u8>), Error> {
        let msg = MlsMessageIn::tls_deserialize_exact(welcome).map_err(e("bad_welcome"))?;
        let MlsMessageBodyIn::Welcome(w) = msg.extract() else {
            return Err(Error::bad("bad_welcome"));
        };
        let staged =
            StagedWelcome::new_from_welcome(&self.provider, &Self::join_config(), w, None).map_err(e("bad_welcome"))?;
        let group = staged.into_group(&self.provider).map_err(e("bad_welcome"))?;
        let members: Vec<Member> = group.members().collect();
        let me = group.own_leaf_index();
        if members.len() != 2 {
            let _ = self.delete_group(group.group_id().as_slice());
            return Err(Error::bad("bad_group_size"));
        }
        let other = members.iter().find(|m| m.index != me).ok_or(Error::bad("bad_group"))?;
        let identity =
            String::from_utf8(other.credential.serialized_content().to_vec()).map_err(e("bad_credential"))?;
        let peer = PeerLeaf {
            identity,
            signature_key: other.signature_key.clone(),
        };
        Ok((
            group.group_id().as_slice().to_vec(),
            peer,
            group.epoch_authenticator().as_slice().to_vec(),
        ))
    }

    pub fn delete_group(&self, gid: &[u8]) -> Result<(), Error> {
        if let Some(mut g) = self.load(gid)? {
            g.delete(self.provider.storage()).map_err(Error::internal)?;
        }
        Ok(())
    }

    fn load(&self, gid: &[u8]) -> Result<Option<MlsGroup>, Error> {
        MlsGroup::load(self.provider.storage(), &GroupId::from_slice(gid)).map_err(Error::internal)
    }

    pub fn encrypt(&self, gid: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut g = self.load_current(gid)?;
        let out = g
            .create_message(&self.provider, &self.signer, plaintext)
            .map_err(Error::internal)?;
        out.to_bytes().map_err(Error::internal)
    }

    /// Load a group with the current join configuration (so groups made by older builds
    /// also keep past epochs).
    fn load_current(&self, gid: &[u8]) -> Result<MlsGroup, Error> {
        let mut g = self.load(gid)?.ok_or(Error::not_found("unknown_group"))?;
        if g.configuration() != &Self::join_config() {
            g.set_configuration(self.provider.storage(), &Self::join_config())
                .map_err(Error::internal)?;
        }
        // Proposals are never used now; an earlier build could have stored some, and a
        // pending proposal blocks sending and would ride along in our commits.
        if g.pending_proposals().next().is_some() {
            g.clear_pending_proposals(self.provider.storage())
                .map_err(Error::internal)?;
        }
        Ok(g)
    }

    /// Whose turn it is to commit a key update: the member at leaf `epoch % 2`. Turns
    /// alternate with every commit, so the two members can never commit in the same epoch
    /// (no forks) and neither can commit twice in a row.
    fn turn_of(g: &MlsGroup) -> u32 {
        (g.epoch().as_u64() % 2) as u32
    }

    /// Process a message from the contact (`peer`: its identity and node key, as pinned).
    /// Only application data, or a commit that refreshes the contact's own keys on its turn,
    /// is accepted; anything else is refused and the group is left unchanged. Our own
    /// pending commit is never confirmed here, only by verifiable signals (`confirm_update`).
    pub fn process(&self, gid: &[u8], bytes: &[u8], peer: &PeerLeaf) -> Result<Incoming, Error> {
        let mut g = self.load_current(gid)?;
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(e("bad_message"))?;
        let MlsMessageBodyIn::PrivateMessage(pm) = msg.extract() else {
            return Err(Error::bad("not_private_message"));
        };
        let pm = ProtocolMessage::from(pm);
        // A message from the next epoch while our commit is pending suggests the contact
        // applied it, but the epoch number is unauthenticated: never apply on it. The caller
        // answers "retry" and resends our commit, whose answer is verifiable.
        if g.pending_commit().is_some() && pm.epoch().as_u64() > g.epoch().as_u64() {
            return Err(Error::new(axum::http::StatusCode::CONFLICT, "behind_pending_commit"));
        }
        let processed = g.process_message(&self.provider, pm).map_err(e("decrypt_failed"))?;
        let me = g.own_leaf_index();
        let sender = match processed.sender() {
            Sender::Member(i) if *i != me => *i,
            _ => return Err(Error::forbidden("sender_mismatch")),
        };
        if processed.credential().serialized_content() != peer.identity.as_bytes() {
            return Err(Error::forbidden("sender_mismatch"));
        }
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => Ok(Incoming::App(m.into_bytes())),
            ProcessedMessageContent::StagedCommitMessage(sc) => {
                // The contact's current leaf, before the commit.
                let before = g.public_group().leaf(sender).ok_or(Error::bad("unknown_sender"))?;
                let unchanged = |after: &LeafNode| {
                    after.credential() == before.credential()
                        && after.credential().serialized_content() == peer.identity.as_bytes()
                        && after.signature_key().as_slice() == peer.signature_key.as_slice()
                        && after.capabilities() == before.capabilities()
                        && after.extensions() == before.extensions()
                };
                let allowed = Self::turn_of(&g) == sender.u32()
                    && sc.queued_proposals().next().is_none()
                    && sc.update_path_leaf_node().is_some_and(unchanged);
                if !allowed {
                    return Err(Error::forbidden("commit_not_allowed"));
                }
                g.merge_staged_commit(&self.provider, *sc).map_err(Error::internal)?;
                Ok(Incoming::Commit)
            }
            _ => Err(Error::forbidden("unsupported_message")),
        }
    }

    /// Start refreshing our keys, if it's our turn and no update is in flight. The commit
    /// stays **pending** (not merged) until the contact confirms it (`confirm_update`), so a
    /// commit that never arrives can't desynchronise the group (`abandon_update`).
    pub fn start_update(&self, gid: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let mut g = self.load_current(gid)?;
        if g.pending_commit().is_some() || Self::turn_of(&g) != g.own_leaf_index().u32() {
            return Ok(None);
        }
        let bundle = g
            .self_update(&self.provider, &self.signer, LeafNodeParameters::default())
            .map_err(Error::internal)?;
        Ok(Some(bundle.into_commit().to_bytes().map_err(Error::internal)?))
    }

    /// The contact accepted our commit: apply it. Returns false if there was nothing pending
    /// (already applied, e.g. confirmed by the contact's signed epoch statement).
    /// `from_epoch` is the epoch the commit was made at: an answer about an older commit never
    /// applies a newer pending one.
    pub fn confirm_update(&self, gid: &[u8], from_epoch: u64) -> Result<bool, Error> {
        let mut g = self.load_current(gid)?;
        if g.pending_commit().is_none() || g.epoch().as_u64() != from_epoch {
            return Ok(false);
        }
        g.merge_pending_commit(&self.provider).map_err(Error::internal)?;
        Ok(true)
    }

    /// Drop a pending commit that was never sent (e.g. left by a crash). Never use it on a
    /// commit the contact may have received: it could have applied it.
    pub fn abandon_update(&self, gid: &[u8]) -> Result<(), Error> {
        let mut g = self.load_current(gid)?;
        g.clear_pending_commit(self.provider.storage()).map_err(Error::internal)
    }

    pub fn has_pending_update(&self, gid: &[u8]) -> Result<bool, Error> {
        Ok(self.load_current(gid)?.pending_commit().is_some())
    }

    /// The current epoch (for tests and diagnostics).
    pub fn epoch(&self, gid: &[u8]) -> Result<u64, Error> {
        Ok(self.load_current(gid)?.epoch().as_u64())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{did_from_public, new_seed};
    use ed25519_dalek::SigningKey;

    struct Party {
        mls: Mls,
        leaf: PeerLeaf,
        _dir: tempfile::TempDir,
    }

    fn party() -> Party {
        let dir = tempfile::tempdir().unwrap();
        let id = SigningKey::from_bytes(&new_seed());
        let did = did_from_public(&id.verifying_key().to_bytes());
        let seed = new_seed();
        let pubk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let mls = Mls::open(&dir.path().join("mls.db"), &did, &seed, &pubk).unwrap();
        Party {
            mls,
            leaf: PeerLeaf {
                identity: did,
                signature_key: pubk.to_vec(),
            },
            _dir: dir,
        }
    }

    /// Creator (inviter) and joiner in one group.
    fn pair() -> (Party, Party, Vec<u8>) {
        let (a, b) = (party(), party());
        let (kp, _) = a.mls.validate_key_package(&b.mls.key_package().unwrap()).unwrap();
        let g = a.mls.create_group_with(kp).unwrap();
        let (gid, _, _) = b.mls.join(&g.welcome).unwrap();
        assert_eq!(gid, g.group_id);
        (a, b, gid)
    }

    fn app(p: &Party, from: &Party, gid: &[u8], text: &[u8]) -> Vec<u8> {
        let ct = from.mls.encrypt(gid, text).unwrap();
        match p.mls.process(gid, &ct, &from.leaf).unwrap() {
            Incoming::App(pt) => pt,
            _ => panic!("expected application data"),
        }
    }

    /// `from` starts an update on its turn; `to` processes it; `from` confirms.
    fn update(from: &Party, to: &Party, gid: &[u8]) {
        let commit = from.mls.start_update(gid).unwrap().expect("my turn");
        assert!(matches!(
            to.mls.process(gid, &commit, &from.leaf).unwrap(),
            Incoming::Commit
        ));
        let e = from.mls.epoch(gid).unwrap();
        from.mls.confirm_update(gid, e).unwrap();
    }

    #[test]
    fn members_take_turns_refreshing_their_own_keys() {
        let (a, b, gid) = pair();
        let e0 = a.mls.epoch(&gid).unwrap();
        // Epoch 1 after joining: the joiner (leaf 1) goes first; the creator must wait.
        assert!(a.mls.start_update(&gid).unwrap().is_none(), "not the creator's turn");
        update(&b, &a, &gid);
        assert!(
            b.mls.start_update(&gid).unwrap().is_none(),
            "not the joiner's turn twice in a row"
        );
        update(&a, &b, &gid);
        update(&b, &a, &gid);
        assert_eq!(a.mls.epoch(&gid).unwrap(), e0 + 3);
        assert_eq!(b.mls.epoch(&gid).unwrap(), e0 + 3);
        assert_eq!(app(&b, &a, &gid, b"hi"), b"hi");
        assert_eq!(app(&a, &b, &gid, b"hello"), b"hello");
    }

    #[test]
    fn an_undelivered_commit_is_abandoned_without_desync() {
        let (a, b, gid) = pair();
        let e0 = b.mls.epoch(&gid).unwrap();
        let _lost = b.mls.start_update(&gid).unwrap().expect("joiner's turn");
        assert!(b.mls.has_pending_update(&gid).unwrap());
        b.mls.abandon_update(&gid).unwrap();
        assert_eq!(b.mls.epoch(&gid).unwrap(), e0, "nothing applied");
        assert_eq!(app(&a, &b, &gid, b"still in sync"), b"still in sync");
        update(&b, &a, &gid); // and a fresh attempt works
    }

    #[test]
    fn a_message_sent_just_before_an_update_still_decrypts() {
        let (a, b, gid) = pair();
        let late = a.mls.encrypt(&gid, b"sent at the old epoch").unwrap();
        update(&b, &a, &gid);
        match b.mls.process(&gid, &late, &a.leaf).unwrap() {
            Incoming::App(pt) => assert_eq!(pt, b"sent at the old epoch"),
            _ => panic!("expected application data"),
        }
    }

    #[test]
    fn out_of_turn_or_wider_commits_are_refused() {
        // A commit out of turn (the creator at epoch 1) is refused, group unchanged.
        let (a, b, gid) = pair();
        let e0 = b.mls.epoch(&gid).unwrap();
        let mut g = a.mls.load_current(&gid).unwrap();
        let bundle = g
            .self_update(&a.mls.provider, &a.mls.signer, LeafNodeParameters::default())
            .unwrap();
        let commit = bundle.into_commit().to_bytes().unwrap();
        assert_eq!(
            b.mls.process(&gid, &commit, &a.leaf).err().expect("refused").code,
            "commit_not_allowed"
        );
        assert_eq!(b.mls.epoch(&gid).unwrap(), e0);

        // A commit on the contact's turn that adds a member is refused.
        let (a, b, gid) = pair();
        update(&b, &a, &gid); // now the creator's turn
        let c = party();
        let (kp, _) = a.mls.validate_key_package(&c.mls.key_package().unwrap()).unwrap();
        let mut g = a.mls.load_current(&gid).unwrap();
        let (commit, _, _) = g.add_members(&a.mls.provider, &a.mls.signer, &[kp]).unwrap();
        let e1 = b.mls.epoch(&gid).unwrap();
        let err = b
            .mls
            .process(&gid, &commit.to_bytes().unwrap(), &a.leaf)
            .err()
            .expect("refused");
        assert_eq!(err.code, "commit_not_allowed");
        assert_eq!(b.mls.epoch(&gid).unwrap(), e1);

        // Proposals are never accepted.
        let (a, b, gid) = pair();
        let mut g = a.mls.load_current(&gid).unwrap();
        let (proposal, _) = g
            .propose_self_update(&a.mls.provider, &a.mls.signer, LeafNodeParameters::default())
            .unwrap();
        let err = b
            .mls
            .process(&gid, &proposal.to_bytes().unwrap(), &a.leaf)
            .err()
            .expect("refused");
        assert_eq!(err.code, "unsupported_message");
    }

    #[test]
    fn a_next_epoch_message_never_applies_our_commit_by_itself() {
        // Our commit reached the contact, but its acknowledgement didn't reach us.
        let (a, b, gid) = pair();
        let commit = b.mls.start_update(&gid).unwrap().expect("joiner's turn");
        assert!(matches!(
            a.mls.process(&gid, &commit, &b.leaf).unwrap(),
            Incoming::Commit
        ));
        let ct = a.mls.encrypt(&gid, b"after your update").unwrap();
        let e0 = b.mls.epoch(&gid).unwrap();
        // Unauthenticated epoch hint: refused with a retryable error, nothing applied.
        let err = b.mls.process(&gid, &ct, &a.leaf).err().expect("retry later");
        assert_eq!((err.status.as_u16(), err.code.as_str()), (409, "behind_pending_commit"));
        assert_eq!(b.mls.epoch(&gid).unwrap(), e0);
        // Once confirmed (by a verifiable signal), the same message decrypts.
        assert!(b.mls.confirm_update(&gid, e0).unwrap());
        assert!(matches!(b.mls.process(&gid, &ct, &a.leaf).unwrap(), Incoming::App(_)));
    }

    #[test]
    fn proposals_stored_by_an_earlier_build_are_cleared() {
        let (a, b, gid) = pair();
        // The earlier build stored the contact's Update proposal on the creator.
        let mut gb = b.mls.load_current(&gid).unwrap();
        let (proposal, _) = gb
            .propose_self_update(&b.mls.provider, &b.mls.signer, LeafNodeParameters::default())
            .unwrap();
        let mut ga = a.mls.load_current(&gid).unwrap();
        let pm = match MlsMessageIn::tls_deserialize_exact(proposal.to_bytes().unwrap())
            .unwrap()
            .extract()
        {
            MlsMessageBodyIn::PrivateMessage(pm) => ProtocolMessage::from(pm),
            _ => unreachable!(),
        };
        let ProcessedMessageContent::ProposalMessage(qp) =
            ga.process_message(&a.mls.provider, pm).unwrap().into_content()
        else {
            panic!("expected a proposal")
        };
        ga.store_pending_proposal(a.mls.provider.storage(), *qp).unwrap();
        // Loading clears it, so sending works.
        let r = a.mls.encrypt(&gid, b"not blocked");
        assert!(r.is_ok(), "{:?}", r.err());
    }

    #[test]
    fn messages_from_anyone_but_the_contact_are_refused() {
        let (a, b, gid) = pair();
        let ct = a.mls.encrypt(&gid, b"x").unwrap();
        let stranger = party();
        assert_eq!(
            b.mls.process(&gid, &ct, &stranger.leaf).err().expect("refused").code,
            "sender_mismatch"
        );
    }

    #[test]
    fn create_and_join_settings_match() {
        assert_eq!(Mls::create_config().join_config(), &Mls::join_config());
    }
}
