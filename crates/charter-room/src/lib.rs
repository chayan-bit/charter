//! Live collaboration room (docs/p7/room.md).
//!
//! One host per room keeps an append-only log. Every entry is signed by its author and
//! countersigned by the host with a monotonic `seq` and the hash of the previous entry, so any
//! peer holding a copy can verify the whole chain offline. Signatures are Charter's composite
//! ML-DSA-65 + Ed25519 in every backend; identities are nids, as in Charter.

mod entry;
mod error;
mod lease;
mod log;
mod p2p;
mod resource;
mod sandbox;
mod state;
mod taint;
mod tier;
mod z;

pub use entry::{CREATE, Create, Entry, MAX_BODY, Member, Message, Submission};
pub use error::{AuthError, RoomError};
pub use lease::{Grant, Lease, Request};
pub use log::{HostLog, read_entries, verify_file};
pub use p2p::P2pIdentity;
pub use resource::{Exports, MAX_FILE, PeerUri};
pub use sandbox::Sandbox;
pub use state::RoomState;
pub use taint::{Session, TAINTED_ALLOW};
pub use tier::{IdentityProvider, TrustTier, VerifiedEnvelope};
pub use z::{parse_z, z};
