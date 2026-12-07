#[derive(Debug, thiserror::Error)]
pub enum RoomError {
    #[error("malformed: {0}")]
    Decode(String),
    #[error("bad signature: {0}")]
    BadSignature(&'static str),
    #[error("broken chain at seq {seq}: {why}")]
    Chain { seq: u64, why: String },
    #[error("rejected: {0}")]
    Rejected(String),
    #[error("io: {0}")]
    Io(String),
    #[error(transparent)]
    Crypto(#[from] charter_crypto::CryptoError),
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error(transparent)]
    Room(#[from] RoomError),
    #[error("bad author id {0:?}")]
    BadId(String),
    #[error("members file: {0}")]
    Members(String),
}

#[derive(Debug, thiserror::Error)]
pub enum AnchorError {
    #[error(transparent)]
    Room(#[from] RoomError),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("{0} is not a repo id this backend serves")]
    WrongRepo(String),
    #[error("backend: {0}")]
    Backend(String),
}
