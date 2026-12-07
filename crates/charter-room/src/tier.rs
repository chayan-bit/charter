use crate::AuthError;

/// What an author may do in a room. Ordered: a higher tier never has fewer rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustTier {
    /// Data only; anything it writes taints the session that reads it.
    Unknown,
    /// Named in the room's create record.
    Member,
    /// A scoped agent key; never treated as a maintainer.
    #[serde(rename = "agent")]
    GrantedAgent,
    /// Repo delegate, GitHub Write+ or P2P admin.
    Maintainer,
}

impl TrustTier {
    pub fn as_str(self) -> &'static str {
        match self {
            TrustTier::Unknown => "unknown",
            TrustTier::Member => "member",
            TrustTier::GrantedAgent => "agent",
            TrustTier::Maintainer => "maintainer",
        }
    }

    pub(crate) fn code(self) -> u8 {
        match self {
            TrustTier::Unknown => 0,
            TrustTier::Member => 1,
            TrustTier::GrantedAgent => 2,
            TrustTier::Maintainer => 3,
        }
    }

    pub(crate) fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            0 => TrustTier::Unknown,
            1 => TrustTier::Member,
            2 => TrustTier::GrantedAgent,
            3 => TrustTier::Maintainer,
            _ => return None,
        })
    }
}

/// A submission whose signature checked out, with the author's tier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEnvelope {
    /// nid (`z...`), GitHub handle, or another backend's id.
    pub author_id: String,
    pub tier: TrustTier,
    pub signature: Vec<u8>,
    /// The encoded `Message` the signature covers.
    pub payload: Vec<u8>,
}

/// Who an author is and what tier they hold; one implementation per backend mode.
#[async_trait::async_trait]
pub trait IdentityProvider: Send + Sync {
    /// Checks an encoded `Submission` and resolves its author's tier.
    async fn verify(&self, raw: &[u8]) -> Result<VerifiedEnvelope, AuthError>;
    async fn resolve_tier(&self, repo_id: &str, author_id: &str) -> Result<TrustTier, AuthError>;
    /// Signs an encoded `Message` as this machine's identity.
    async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, AuthError>;
}
