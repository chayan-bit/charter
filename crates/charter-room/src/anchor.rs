//! Where a room meets the record of its work item: the binding it serves and the place its
//! host attests the log head. One `AnchorBackend` per mode; rooms never depend on any of
//! them (docs/p7/room.md, "Anchors").

use crate::entry::{decode, public_key, to_vec};
use crate::{AnchorError, RoomError, RoomState, z};
use charter_crypto::{Alg, Hash32, SecretKey, Sig, h};
use minicbor::{Decode, Encode};
use std::path::PathBuf;

const ATTEST_CTX: &[u8] = b"charter-room/attest/1";
/// Prefix of an attestation in text form, as GitHub comments and Charter ops carry it.
pub const ATTEST_TAG: &str = "chart-room-attestation-v1:";

/// The work item a room is bound to, as its backend reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomBinding {
    pub repo_id: String,
    pub object_id: String,
    pub title: String,
    pub open: bool,
    /// Where a person finds the item; empty in P2P mode.
    pub url: String,
}

/// The host's signed statement of a room's log head, so anyone holding a log copy can match
/// it against what was published next to the work item.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct RoomAttestation {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    pub room: Hash32,
    #[n(1)]
    pub repo_id: String,
    #[n(2)]
    pub object_id: String,
    #[n(3)]
    pub len: u64,
    #[n(4)]
    #[cbor(with = "minicbor::bytes")]
    pub head: Hash32,
    /// A one-line summary from the host, at most 280 bytes.
    #[n(5)]
    pub note: String,
    #[n(6)]
    #[cbor(with = "minicbor::bytes")]
    pub key: Vec<u8>,
    #[n(7)]
    #[cbor(with = "minicbor::bytes")]
    pub sig: Vec<u8>,
}

impl RoomAttestation {
    /// Signs the current head of a room this key hosts.
    pub fn new(state: &RoomState, note: &str, host: &SecretKey) -> Result<Self, RoomError> {
        if host.public_key().nid() != state.host {
            return Err(RoomError::Rejected(
                "only the room host attests its log".into(),
            ));
        }
        if note.len() > 280 {
            return Err(RoomError::Rejected("note over 280 bytes".into()));
        }
        let mut a = RoomAttestation {
            room: state.room,
            repo_id: state.repo_id.clone(),
            object_id: state.object_id.clone(),
            len: state.len,
            head: state.head,
            note: note.into(),
            key: host.public_key().as_bytes().to_vec(),
            sig: Vec::new(),
        };
        a.sig = host.sign(&a.signed(), ATTEST_CTX)?.as_bytes().to_vec();
        Ok(a)
    }

    fn signed(&self) -> Vec<u8> {
        to_vec(&RoomAttestation {
            sig: Vec::new(),
            ..self.clone()
        })
    }

    /// Checks the signature; returns the host's nid.
    pub fn verify(&self) -> Result<Hash32, RoomError> {
        let key = public_key(&self.key)?;
        let sig = Sig::from_bytes(Alg::MlDsa65Ed25519, &self.sig)?;
        key.verify(&self.signed(), ATTEST_CTX, &sig)
            .map_err(|_| RoomError::BadSignature("attestation"))?;
        Ok(key.nid())
    }

    /// Whether this attests `state`'s room at a point its log has reached.
    pub fn matches(&self, state: &RoomState) -> Result<(), RoomError> {
        if self.verify()? != state.host || self.room != state.room {
            return Err(RoomError::Rejected(
                "attestation is for another room or host".into(),
            ));
        }
        if self.len > state.len {
            return Err(RoomError::Rejected(
                "attestation is ahead of this copy".into(),
            ));
        }
        Ok(())
    }

    /// `ATTEST_TAG` followed by the base58 CBOR, for a comment or an op payload.
    pub fn to_text(&self) -> String {
        format!("{ATTEST_TAG}{}", bs58::encode(to_vec(self)).into_string())
    }

    /// Finds and decodes the first attestation in `text`; the signature is not checked.
    pub fn from_text(text: &str) -> Result<Self, RoomError> {
        let at = text
            .find(ATTEST_TAG)
            .ok_or_else(|| RoomError::Decode("no attestation in text".into()))?;
        let b58: String = text[at + ATTEST_TAG.len()..]
            .chars()
            .take_while(char::is_ascii_alphanumeric)
            .collect();
        let bytes = bs58::decode(b58)
            .into_vec()
            .map_err(|e| RoomError::Decode(e.to_string()))?;
        decode(&bytes)
    }

    /// The text a person reads next to the work item.
    pub fn summary(&self) -> String {
        format!(
            "chart-room {} at entry {} (head {}): {}",
            z(&self.room),
            self.len,
            z(&self.head),
            self.note
        )
    }
}

/// One mode's anchor. `publish_handoff` joins it in Phase 2 with the handoff schema and the
/// mandatory secret scanner; nothing may post a handoff before that scanner exists.
#[async_trait::async_trait]
pub trait AnchorBackend: Send + Sync {
    async fn fetch_binding(
        &self,
        repo_id: &str,
        object_id: &str,
    ) -> Result<RoomBinding, AnchorError>;
    /// Publishes the attestation next to its work item; returns where it went.
    async fn publish_attestation(&self, attest: RoomAttestation) -> Result<String, AnchorError>;
}

/// Pure P2P: no external record. Any `p2p:` binding is accepted as named, and attestations
/// are written as files under `dir`, for a peer or a later anchor to pick up.
pub struct LocalAnchor {
    pub dir: PathBuf,
}

#[async_trait::async_trait]
impl AnchorBackend for LocalAnchor {
    async fn fetch_binding(
        &self,
        repo_id: &str,
        object_id: &str,
    ) -> Result<RoomBinding, AnchorError> {
        if !repo_id.starts_with("p2p:") {
            return Err(AnchorError::WrongRepo(repo_id.into()));
        }
        Ok(RoomBinding {
            repo_id: repo_id.into(),
            object_id: object_id.into(),
            title: object_id.into(),
            open: true,
            url: String::new(),
        })
    }

    async fn publish_attestation(&self, a: RoomAttestation) -> Result<String, AnchorError> {
        a.verify()?;
        let bytes = to_vec(&a);
        let path = self
            .dir
            .join(format!("{}.att", z(&h("charter-room/attest-file", &bytes))));
        std::fs::create_dir_all(&self.dir).map_err(|e| AnchorError::Backend(e.to_string()))?;
        std::fs::write(&path, bytes).map_err(|e| AnchorError::Backend(e.to_string()))?;
        Ok(path.display().to_string())
    }
}
