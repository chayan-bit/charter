//! Who may read a room over the network: a member, the host, or no one. A reader signs a
//! short-lived token per request; the host checks it against the room's members.

use crate::entry::{decode, public_key, to_vec};
use crate::{RoomError, RoomState, TrustTier};
use charter_crypto::{Alg, Hash32, SecretKey, Sig};
use minicbor::{Decode, Encode};

const READ_CTX: &[u8] = b"charter-room/read/1";
/// The host's refusal for a reader who is neither the host nor a member.
pub(crate) const NOT_MEMBER: &str = "only members read this room";
/// Longest token life the host accepts, in seconds; bounds replay of a captured token.
pub const MAX_TOKEN_SECS: u64 = 600;

/// A signed ask for entries from `from` on, waiting up to `wait` seconds for new ones.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct ReadToken {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    pub room: Hash32,
    #[n(1)]
    pub from: u64,
    #[n(2)]
    pub wait: u32,
    /// Unix seconds on the reader's clock; the host refuses it after this or too far ahead.
    #[n(3)]
    pub not_after: u64,
    #[n(4)]
    #[cbor(with = "minicbor::bytes")]
    pub key: Vec<u8>,
    #[n(5)]
    #[cbor(with = "minicbor::bytes")]
    pub sig: Vec<u8>,
}

impl ReadToken {
    pub fn new(
        room: Hash32,
        from: u64,
        wait: u32,
        now: u64,
        reader: &SecretKey,
    ) -> Result<Self, RoomError> {
        let mut t = ReadToken {
            room,
            from,
            wait,
            not_after: now + 120,
            key: reader.public_key().as_bytes().to_vec(),
            sig: Vec::new(),
        };
        t.sig = reader.sign(&t.signed(), READ_CTX)?.as_bytes().to_vec();
        Ok(t)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RoomError> {
        decode(bytes)
    }

    pub fn encode(&self) -> Vec<u8> {
        to_vec(self)
    }

    fn signed(&self) -> Vec<u8> {
        to_vec(&ReadToken {
            sig: Vec::new(),
            ..self.clone()
        })
    }

    /// Checks the signature, the room, the time window and that the reader is the host or a
    /// member; returns the reader's nid.
    pub fn check(&self, state: &RoomState, now: u64) -> Result<Hash32, RoomError> {
        let key = public_key(&self.key)?;
        let sig = Sig::from_bytes(Alg::MlDsa65Ed25519, &self.sig)?;
        key.verify(&self.signed(), READ_CTX, &sig)
            .map_err(|_| RoomError::BadSignature("read token"))?;
        if self.room != state.room {
            return Err(RoomError::Rejected("read token is for another room".into()));
        }
        if now > self.not_after || self.not_after > now + MAX_TOKEN_SECS {
            return Err(RoomError::Rejected(
                "read token expired or too far ahead; check the clocks".into(),
            ));
        }
        let nid = key.nid();
        if nid != state.host && state.tier(&nid) < TrustTier::Member {
            return Err(RoomError::Rejected(NOT_MEMBER.into()));
        }
        Ok(nid)
    }
}
