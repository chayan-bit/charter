//! The hard taint rule: once anything from an `Unknown` author enters a session, the session
//! keeps only read-only tools for the rest of its life. Enforced here, in code, on every tool
//! call; no prompt wording or model obedience is involved.

use crate::{RoomError, TrustTier};

/// Tools a tainted session may still call. An allowlist, so a tool added later is denied to
/// tainted sessions until someone decides otherwise. Posting is not on it: a tainted agent's
/// post would carry injected text into the room under a trusted key.
pub const TAINTED_ALLOW: &[&str] = &["room_read", "ctx_compile"];

#[derive(Clone, Debug, Default)]
pub struct Session {
    tainted: bool,
}

impl Session {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that the session took in an item written by an author of `tier`.
    pub fn read(&mut self, tier: TrustTier) {
        self.tainted |= tier == TrustTier::Unknown;
    }

    pub fn is_tainted(&self) -> bool {
        self.tainted
    }

    /// Refuses `tool` for a tainted session unless it is read-only.
    pub fn check(&self, tool: &str) -> Result<(), RoomError> {
        if self.tainted && !TAINTED_ALLOW.contains(&tool) {
            return Err(RoomError::Rejected(format!(
                "{tool}: session is tainted by Unknown-tier input; only {TAINTED_ALLOW:?} remain"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_input_taints_for_good() {
        let mut s = Session::new();
        s.read(TrustTier::Maintainer);
        assert!(s.check("git_push").is_ok());
        s.read(TrustTier::Unknown);
        s.read(TrustTier::Maintainer);
        assert!(s.is_tainted());
        for t in [
            "git_push",
            "op_post",
            "attach_proof",
            "room_post",
            "request_file",
            "shell",
        ] {
            assert!(s.check(t).is_err(), "{t}");
        }
        assert!(s.check("room_read").is_ok());
    }
}
