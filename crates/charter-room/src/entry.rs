//! Wire formats: canonical CBOR arrays, decoded by re-encode comparison as in charter-core.

use crate::{RoomError, TrustTier};
use charter_crypto::{Alg, Hash32, PublicKey, SecretKey, Sig, h};
use minicbor::{Decode, Encode};

/// Kind of the first entry, which names the host, the binding and the members.
pub const CREATE: &str = "room.create";
/// Room messages are control-plane text; bulk data moves out of band.
pub const MAX_BODY: usize = 64 * 1024;
const MAX_KIND: usize = 64;

const SUBMIT_CTX: &[u8] = b"charter-room/submit/1";
const HOST_CTX: &[u8] = b"charter-room/host/1";

/// What an author signs.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct Message {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    pub room: Hash32,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub author: Hash32,
    #[n(2)]
    pub kind: String,
    #[n(3)]
    #[cbor(with = "minicbor::bytes")]
    pub body: Vec<u8>,
    /// Highest `seq` the author had seen; orders replies without trusting clocks.
    #[n(4)]
    pub seen: u64,
}

/// A signed message as its author hands it to the host.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct Submission {
    #[n(0)]
    pub msg: Message,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub key: Vec<u8>,
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    pub sig: Vec<u8>,
}

/// One countersigned log entry.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct Entry {
    #[n(0)]
    pub seq: u64,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub prev: Hash32,
    #[n(2)]
    pub msg: Message,
    /// The author's public key on their first entry in this log, empty afterwards.
    #[n(3)]
    #[cbor(with = "minicbor::bytes")]
    pub key: Vec<u8>,
    #[n(4)]
    #[cbor(with = "minicbor::bytes")]
    pub sig: Vec<u8>,
    #[n(5)]
    #[cbor(with = "minicbor::bytes")]
    pub host_sig: Vec<u8>,
}

/// Body of the `room.create` entry.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct Create {
    #[n(0)]
    pub repo_id: String,
    #[n(1)]
    pub object_id: String,
    #[n(2)]
    pub members: Vec<Member>,
}

#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct Member {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    pub nid: Hash32,
    #[n(1)]
    pub tier: u8,
}

#[derive(Encode)]
#[cbor(array)]
struct RoomKey<'a> {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    host: &'a Hash32,
    #[n(1)]
    repo_id: &'a str,
    #[n(2)]
    object_id: &'a str,
}

pub(crate) fn to_vec<T: Encode<()>>(v: &T) -> Vec<u8> {
    minicbor::to_vec(v).unwrap_or_else(|_| unreachable!("encoding into a Vec cannot fail"))
}

/// Rejects trailing bytes and any non-canonical encoding, so one value has one byte string.
pub(crate) fn decode<T>(bytes: &[u8]) -> Result<T, RoomError>
where
    T: Encode<()> + for<'b> Decode<'b, ()>,
{
    let mut d = minicbor::Decoder::new(bytes);
    let v: T = d.decode().map_err(|e| RoomError::Decode(e.to_string()))?;
    if d.position() != bytes.len() || to_vec(&v) != bytes {
        return Err(RoomError::Decode("trailing or non-canonical bytes".into()));
    }
    Ok(v)
}

pub(crate) fn public_key(bytes: &[u8]) -> Result<PublicKey, RoomError> {
    Ok(PublicKey::from_bytes(Alg::MlDsa65Ed25519, bytes)?)
}

fn sig(bytes: &[u8]) -> Result<Sig, RoomError> {
    Ok(Sig::from_bytes(Alg::MlDsa65Ed25519, bytes)?)
}

impl Create {
    /// The room id binds the host to exactly one `(repo_id, object_id)`.
    pub fn room_id(&self, host: &Hash32) -> Hash32 {
        let key = RoomKey {
            host,
            repo_id: &self.repo_id,
            object_id: &self.object_id,
        };
        h("charter-room/room", &to_vec(&key))
    }

    pub fn new(repo_id: &str, object_id: &str, members: &[(Hash32, TrustTier)]) -> Self {
        let members = members
            .iter()
            .map(|(nid, t)| Member {
                nid: *nid,
                tier: t.code(),
            })
            .collect();
        Create {
            repo_id: repo_id.into(),
            object_id: object_id.into(),
            members,
        }
    }
}

impl Message {
    pub fn sign(self, key: &SecretKey) -> Result<Submission, RoomError> {
        let s = key.sign(&to_vec(&self), SUBMIT_CTX)?;
        Ok(Submission {
            msg: self,
            key: key.public_key().as_bytes().to_vec(),
            sig: s.as_bytes().to_vec(),
        })
    }

    pub(crate) fn check_shape(&self) -> Result<(), RoomError> {
        if self.kind.is_empty() || self.kind.len() > MAX_KIND {
            return Err(RoomError::Rejected(format!(
                "kind must be 1..={MAX_KIND} bytes"
            )));
        }
        if self.body.len() > MAX_BODY {
            return Err(RoomError::Rejected(format!("body over {MAX_BODY} bytes")));
        }
        Ok(())
    }

    pub(crate) fn verify(&self, key: &PublicKey, s: &[u8]) -> Result<(), RoomError> {
        if key.nid() != self.author {
            return Err(RoomError::BadSignature("key does not match the author nid"));
        }
        key.verify(&to_vec(self), SUBMIT_CTX, &sig(s)?)
            .map_err(|_| RoomError::BadSignature("author"))
    }
}

impl Submission {
    pub fn decode(bytes: &[u8]) -> Result<Self, RoomError> {
        decode(bytes)
    }

    pub fn encode(&self) -> Vec<u8> {
        to_vec(self)
    }

    /// Checks shape and the author's signature; returns the author's key.
    pub fn verify(&self) -> Result<PublicKey, RoomError> {
        self.msg.check_shape()?;
        let key = public_key(&self.key)?;
        self.msg.verify(&key, &self.sig)?;
        Ok(key)
    }
}

impl Entry {
    pub fn decode(bytes: &[u8]) -> Result<Self, RoomError> {
        decode(bytes)
    }

    pub fn encode(&self) -> Vec<u8> {
        to_vec(self)
    }

    /// What the next entry's `prev` must be.
    pub fn hash(&self) -> Hash32 {
        h("charter-room/entry", &self.encode())
    }

    /// Identifies the author's signed message, so the same submission is never logged twice.
    pub fn message_id(&self) -> Hash32 {
        message_id(&self.msg, &self.sig)
    }

    fn host_payload(&self) -> Vec<u8> {
        to_vec(&Entry {
            host_sig: Vec::new(),
            ..self.clone()
        })
    }

    pub(crate) fn countersign(mut self, host: &SecretKey) -> Result<Self, RoomError> {
        self.host_sig = host
            .sign(&self.host_payload(), HOST_CTX)?
            .as_bytes()
            .to_vec();
        Ok(self)
    }

    pub(crate) fn verify_host(&self, host: &PublicKey) -> Result<(), RoomError> {
        host.verify(&self.host_payload(), HOST_CTX, &sig(&self.host_sig)?)
            .map_err(|_| RoomError::BadSignature("host"))
    }
}

pub(crate) fn message_id(msg: &Message, sig: &[u8]) -> Hash32 {
    let mut x = to_vec(msg);
    x.extend_from_slice(sig);
    h("charter-room/message", &x)
}
