//! Entries as agents and people read them, and the leases a room log carries.

use crate::entry::decode;
use crate::{CREATE, Create, Entry, Lease, Replica, RoomState, TrustTier, z};
use charter_crypto::Hash32;
use serde_json::{Value, json};

/// A peer asks a resource owner for access with this kind; the body is JSON `{uri, verb, why}`.
pub const LEASE_REQUEST: &str = "lease.request";
/// The owner answers with this kind; the body is the CBOR `Lease`.
pub const LEASE_GRANT: &str = "lease.grant";
/// A bridge records the T3 thread it started for a room with this kind; the body is its id.
pub const AGENT_THREAD: &str = "agent.thread";
/// Ordinary room text.
pub const CHAT: &str = "chat";

/// One entry for display; `untrusted` marks text from an `Unknown` author.
pub fn entry_json(e: &Entry, s: &RoomState) -> Value {
    let m = &e.msg;
    let tier = s.tier(&m.author);
    let text = match m.kind.as_str() {
        CREATE => match decode::<Create>(&m.body) {
            Ok(c) => format!("room for {} {}", c.repo_id, c.object_id),
            Err(_) => String::new(),
        },
        LEASE_GRANT => match decode::<Lease>(&m.body) {
            Ok(l) => format!(
                "lease: {} on {} to {} until {}",
                l.grant.verbs.join(","),
                l.grant.scope,
                z(&l.grant.grantee),
                l.grant.not_after
            ),
            Err(_) => "lease: unreadable".into(),
        },
        _ => String::from_utf8_lossy(&m.body).into_owned(),
    };
    json!({
        "seq": e.seq,
        "author": z(&m.author),
        "tier": tier.as_str(),
        "kind": m.kind,
        "seen": m.seen,
        "text": text,
        "untrusted": tier == TrustTier::Unknown,
    })
}

/// Leases in the log that `owner` posted for `grantee`, newest first. Each is still checked
/// by the owner, against its own clock, when it is used.
pub fn leases_for(r: &Replica, owner: &Hash32, grantee: &Hash32) -> Vec<Lease> {
    r.entries()
        .iter()
        .rev()
        .filter(|e| e.msg.kind == LEASE_GRANT && e.msg.author == *owner)
        .filter_map(|e| decode::<Lease>(&e.msg.body).ok())
        .filter(|l| l.grant.owner == *owner && l.grant.grantee == *grantee)
        .collect()
}

/// `text` names `@name` as a whole word.
pub fn mentions(text: &str, name: &str) -> bool {
    let tag = format!("@{name}");
    text.match_indices(&tag).any(|(at, _)| {
        let next = text[at + tag.len()..].chars().next();
        !next.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '-')
    })
}

#[cfg(test)]
mod tests {
    use super::mentions;

    #[test]
    fn mentions_match_whole_names() {
        assert!(mentions("@kratos please look", "kratos"));
        assert!(mentions("hey @kratos.", "kratos"));
        assert!(!mentions("@kratos2 look", "kratos"));
        assert!(!mentions("kratos look", "kratos"));
        assert!(!mentions("@krat", "kratos"));
    }
}
