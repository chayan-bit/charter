//! Off-chain leases: a resource owner signs who may do what, under which URI, until when.
//! Only the owner checks a lease, against the owner's own key and clock; nothing goes on chain.

use crate::RoomError;
use crate::entry::{decode, public_key, to_vec};
use charter_crypto::{Alg, Hash32, PublicKey, SecretKey, Sig};
use minicbor::{Decode, Encode};

const LEASE_CTX: &[u8] = b"charter-room/lease/1";
const REQUEST_CTX: &[u8] = b"charter-room/request/1";

/// What the owner grants.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct Grant {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    pub owner: Hash32,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub grantee: Hash32,
    /// A resource URI; the lease covers it and everything below it.
    #[n(2)]
    pub scope: String,
    #[n(3)]
    pub verbs: Vec<String>,
    /// Unix seconds on the owner's clock; the lease is dead after this second.
    #[n(4)]
    pub not_after: u64,
    #[n(5)]
    #[cbor(with = "minicbor::bytes")]
    pub room: Hash32,
    #[n(6)]
    pub object_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct Lease {
    #[n(0)]
    pub grant: Grant,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub sig: Vec<u8>,
}

/// A grantee's signed ask for one verb on one URI.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct Request {
    #[n(0)]
    pub uri: String,
    #[n(1)]
    pub verb: String,
    #[n(2)]
    pub lease: Lease,
    #[n(3)]
    #[cbor(with = "minicbor::bytes")]
    pub key: Vec<u8>,
    #[n(4)]
    #[cbor(with = "minicbor::bytes")]
    pub sig: Vec<u8>,
}

fn sig(bytes: &[u8]) -> Result<Sig, RoomError> {
    Ok(Sig::from_bytes(Alg::MlDsa65Ed25519, bytes)?)
}

fn denied(why: &str) -> RoomError {
    RoomError::Rejected(format!("lease: {why}"))
}

/// `uri` is `scope` or lies under it on a path boundary.
pub(crate) fn covers(scope: &str, uri: &str) -> bool {
    let scope = scope.trim_end_matches('/');
    uri == scope
        || uri
            .strip_prefix(scope)
            .is_some_and(|rest| rest.starts_with('/'))
}

impl Grant {
    pub fn sign(self, owner: &SecretKey) -> Result<Lease, RoomError> {
        let s = owner.sign(&to_vec(&self), LEASE_CTX)?;
        Ok(Lease {
            grant: self,
            sig: s.as_bytes().to_vec(),
        })
    }
}

impl Lease {
    /// Checks the owner's signature and that the lease allows `verb` on `uri` for `grantee` at `now`.
    pub fn check(
        &self,
        owner: &PublicKey,
        grantee: &Hash32,
        verb: &str,
        uri: &str,
        now: u64,
    ) -> Result<(), RoomError> {
        let g = &self.grant;
        if g.owner != owner.nid() {
            return Err(denied("issued by another owner"));
        }
        owner
            .verify(&to_vec(g), LEASE_CTX, &sig(&self.sig)?)
            .map_err(|_| RoomError::BadSignature("lease"))?;
        if g.grantee != *grantee {
            return Err(denied("granted to someone else"));
        }
        if now > g.not_after {
            return Err(denied("expired"));
        }
        if !g.verbs.iter().any(|v| v == verb) {
            return Err(denied("verb not granted"));
        }
        if !covers(&g.scope, uri) {
            return Err(denied("outside the granted scope"));
        }
        Ok(())
    }
}

impl Request {
    pub fn new(
        uri: &str,
        verb: &str,
        lease: Lease,
        grantee: &SecretKey,
    ) -> Result<Self, RoomError> {
        let mut r = Request {
            uri: uri.into(),
            verb: verb.into(),
            lease,
            key: grantee.public_key().as_bytes().to_vec(),
            sig: Vec::new(),
        };
        r.sig = grantee.sign(&r.signed(), REQUEST_CTX)?.as_bytes().to_vec();
        Ok(r)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RoomError> {
        decode(bytes)
    }

    pub fn encode(&self) -> Vec<u8> {
        to_vec(self)
    }

    fn signed(&self) -> Vec<u8> {
        to_vec(&Request {
            sig: Vec::new(),
            ..self.clone()
        })
    }

    /// Checks the requester's signature; returns the requester's nid.
    pub fn verify(&self) -> Result<Hash32, RoomError> {
        let key = public_key(&self.key)?;
        key.verify(&self.signed(), REQUEST_CTX, &sig(&self.sig)?)
            .map_err(|_| RoomError::BadSignature("request"))?;
        Ok(key.nid())
    }
}

#[cfg(test)]
mod tests {
    use super::covers;

    #[test]
    fn scope_matches_on_path_boundaries() {
        assert!(covers("peer://z1/src", "peer://z1/src"));
        assert!(covers("peer://z1/src", "peer://z1/src/a.rs"));
        assert!(!covers("peer://z1/src", "peer://z1/src2/a.rs"));
        assert!(covers("peer://z1/src/", "peer://z1/src/a.rs"));
        assert!(!covers("", "peer://z1/src"));
    }
}
