//! Live collaboration room (docs/p7/room.md).
//!
//! One host per room keeps an append-only log. Every entry is signed by its author and
//! countersigned by the host with a monotonic `seq` and the hash of the previous entry, so any
//! peer holding a copy can verify the whole chain offline. Signatures are Charter's composite
//! ML-DSA-65 + Ed25519 in every backend; identities are nids, as in Charter.

pub mod anchor;
mod auth;
pub mod bridge;
#[cfg(feature = "charter")]
pub mod charter;
pub mod client;
mod entry;
mod error;
#[cfg(feature = "github")]
pub mod github;
pub mod host;
mod lease;
mod log;
pub mod mcp;
mod p2p;
mod replica;
mod resource;
mod sandbox;
mod state;
mod taint;
mod tier;
pub mod ui;
pub mod view;
mod z;

pub use auth::{MAX_TOKEN_SECS, ReadToken};
pub use replica::Replica;

pub use entry::{CREATE, Create, Entry, MAX_BODY, Member, Message, Submission};
pub use error::{AnchorError, AuthError, RoomError};
pub use lease::{Grant, Lease, Request};
pub use log::{HostLog, frame, read_entries, unframe, verify_file, write_export};
pub use p2p::P2pIdentity;
pub use resource::{Exports, MAX_FILE, PeerUri};
pub use sandbox::Sandbox;
pub use state::RoomState;
pub use taint::{GUARD_ALLOW, Session, TAINTED_ALLOW, guard_allows, is_tainted, taint_dir};
pub use tier::{IdentityProvider, TrustTier, VerifiedEnvelope};
pub use z::{parse_z, z};
