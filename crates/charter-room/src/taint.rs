//! The hard taint rule: once anything from an `Unknown` author enters a session, the session
//! keeps only read-only tools for the rest of its life. Enforced here, in code, on every tool
//! call; no prompt wording or model obedience is involved.

use crate::{RoomError, TrustTier};
use std::path::{Path, PathBuf};

/// Tools a tainted session may still call. An allowlist, so a tool added later is denied to
/// tainted sessions until someone decides otherwise. Posting is not on it: a tainted agent's
/// post would carry injected text into the room under a trusted key.
pub const TAINTED_ALLOW: &[&str] = &["room_read", "ctx_compile"];

/// Built-in agent tools that only read, which `chart-room guard` still lets a tainted agent
/// call. Anything that writes files, runs commands or reaches the network is not here.
pub const GUARD_ALLOW: &[&str] = &["Read", "Glob", "Grep", "LS", "TodoWrite"];

/// Where an identity's room taints are recorded, one file per room (`chart-room mcp`).
pub fn taint_dir(home: &Path) -> PathBuf {
    home.join("rooms").join("taint")
}

/// Whether any room has tainted this identity's agent. Fails closed: a directory that
/// exists but cannot be read counts as tainted.
pub fn is_tainted(home: &Path) -> bool {
    match std::fs::read_dir(taint_dir(home)) {
        Ok(mut it) => it.next().is_some(),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// The agent-side check behind `chart-room guard`: a tainted agent keeps read-only built-ins
/// and the `TAINTED_ALLOW` tools of any MCP server (`mcp__<server>__room_read`).
pub fn guard_allows(tool: &str) -> bool {
    GUARD_ALLOW.contains(&tool)
        || tool
            .rsplit_once("__")
            .is_some_and(|(server, t)| server.starts_with("mcp__") && TAINTED_ALLOW.contains(&t))
}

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

    #[test]
    fn guard_keeps_only_read_only_tools() {
        for t in [
            "Read",
            "Grep",
            "mcp__chart-room__room_read",
            "mcp__x__ctx_compile",
        ] {
            assert!(guard_allows(t), "{t}");
        }
        for t in [
            "Bash",
            "Write",
            "Edit",
            "WebFetch",
            "WebSearch",
            "mcp__chart-room__room_post",
            "mcp__charter__git_push",
            "room_read",
            "mcp__room_read",
        ] {
            assert!(!guard_allows(t), "{t}");
        }
    }
}
