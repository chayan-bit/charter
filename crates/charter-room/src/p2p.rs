//! Pure P2P mode: members come from a static `members.toml`; no chain, wallet or GitHub.
//!
//! ```toml
//! [[member]]
//! nid = "z6Mk..."      # `chart keys show`
//! tier = "maintainer"  # maintainer | agent | member
//! name = "alice"       # optional, for people only
//! ```

use crate::entry::to_vec;
use crate::{AuthError, IdentityProvider, Submission, TrustTier, VerifiedEnvelope, parse_z, z};
use charter_crypto::{Hash32, SecretKey};
use std::collections::BTreeMap;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MembersFile {
    #[serde(default)]
    member: Vec<Row>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    nid: String,
    tier: TrustTier,
    #[serde(default)]
    #[allow(dead_code)]
    name: Option<String>,
}

pub struct P2pIdentity {
    key: SecretKey,
    members: BTreeMap<Hash32, TrustTier>,
}

impl P2pIdentity {
    /// `members_toml` is the file's text; `key` is this machine's signing key.
    pub fn new(key: SecretKey, members_toml: &str) -> Result<Self, AuthError> {
        let file: MembersFile =
            toml::from_str(members_toml).map_err(|e| AuthError::Members(e.to_string()))?;
        let mut members = BTreeMap::new();
        for r in file.member {
            let nid = parse_z(&r.nid).ok_or_else(|| AuthError::BadId(r.nid.clone()))?;
            if r.tier == TrustTier::Unknown {
                return Err(AuthError::Members(format!(
                    "{} cannot be listed as unknown",
                    r.nid
                )));
            }
            if members.insert(nid, r.tier).is_some() {
                return Err(AuthError::Members(format!("{} listed twice", r.nid)));
            }
        }
        Ok(P2pIdentity { key, members })
    }

    /// Members in the form `HostLog::create` takes.
    pub fn members(&self) -> Vec<(Hash32, TrustTier)> {
        self.members.iter().map(|(n, t)| (*n, *t)).collect()
    }

    pub fn nid(&self) -> Hash32 {
        self.key.public_key().nid()
    }

    fn tier(&self, nid: &Hash32) -> TrustTier {
        self.members.get(nid).copied().unwrap_or(TrustTier::Unknown)
    }
}

#[async_trait::async_trait]
impl IdentityProvider for P2pIdentity {
    async fn verify(&self, raw: &[u8]) -> Result<VerifiedEnvelope, AuthError> {
        let s = Submission::decode(raw)?;
        s.verify()?;
        Ok(VerifiedEnvelope {
            author_id: z(&s.msg.author),
            tier: self.tier(&s.msg.author),
            signature: s.sig,
            payload: to_vec(&s.msg),
        })
    }

    /// One members file per repo, so `repo_id` does not change the answer here.
    async fn resolve_tier(&self, _repo_id: &str, author_id: &str) -> Result<TrustTier, AuthError> {
        let nid = parse_z(author_id).ok_or_else(|| AuthError::BadId(author_id.into()))?;
        Ok(self.tier(&nid))
    }

    async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, AuthError> {
        let msg = crate::entry::decode(payload)?;
        Ok(crate::Message::sign(msg, &self.key)?.sig)
    }
}
