use crate::entry::{decode, public_key};
use crate::{CREATE, Create, Entry, RoomError, TrustTier};
use charter_crypto::{Hash32, PublicKey};
use std::collections::{BTreeMap, HashSet};

/// What a verified log says: the binding, the members, and the chain head.
/// The host and every peer build it with the same code, entry by entry.
#[derive(Clone, Debug)]
pub struct RoomState {
    pub room: Hash32,
    pub host: Hash32,
    pub repo_id: String,
    pub object_id: String,
    pub members: BTreeMap<Hash32, TrustTier>,
    /// Number of entries; also the next `seq`.
    pub len: u64,
    /// Hash of the last entry.
    pub head: Hash32,
    keys: BTreeMap<Hash32, PublicKey>,
    logged: HashSet<Hash32>,
}

fn broken(seq: u64, why: impl Into<String>) -> RoomError {
    RoomError::Chain {
        seq,
        why: why.into(),
    }
}

impl RoomState {
    /// Verifies a whole log copy offline, from its create entry to its head.
    pub fn verify_chain<B: AsRef<[u8]>>(entries: &[B]) -> Result<Self, RoomError> {
        let (first, rest) = entries
            .split_first()
            .ok_or_else(|| broken(0, "empty log"))?;
        let mut state = Self::genesis(&Entry::decode(first.as_ref())?)?;
        for raw in rest {
            state.apply(&Entry::decode(raw.as_ref())?)?;
        }
        Ok(state)
    }

    /// The host made the room and orders its log, so it is a maintainer even if unlisted.
    pub fn tier(&self, nid: &Hash32) -> TrustTier {
        match self.members.get(nid) {
            Some(t) => *t,
            None if *nid == self.host => TrustTier::Maintainer,
            None => TrustTier::Unknown,
        }
    }

    pub(crate) fn knows_key(&self, nid: &Hash32) -> bool {
        self.keys.contains_key(nid)
    }

    pub(crate) fn has_logged(&self, message_id: &Hash32) -> bool {
        self.logged.contains(message_id)
    }

    pub(crate) fn genesis(e: &Entry) -> Result<Self, RoomError> {
        let m = &e.msg;
        if e.seq != 0 || e.prev != [0; 32] || m.kind != CREATE || m.seen != 0 {
            return Err(broken(0, "first entry must be a room.create at seq 0"));
        }
        let key = public_key(&e.key)?;
        m.verify(&key, &e.sig)?;
        e.verify_host(&key)?;
        let create: Create = decode(&m.body)?;
        if m.room != create.room_id(&m.author) {
            return Err(broken(0, "room id does not match host and binding"));
        }
        let mut members = BTreeMap::new();
        for x in &create.members {
            let tier = TrustTier::from_code(x.tier)
                .filter(|t| *t != TrustTier::Unknown)
                .ok_or_else(|| broken(0, "member with an invalid tier"))?;
            if members.insert(x.nid, tier).is_some() {
                return Err(broken(0, "member listed twice"));
            }
        }
        Ok(RoomState {
            room: m.room,
            host: m.author,
            repo_id: create.repo_id,
            object_id: create.object_id,
            members,
            len: 1,
            head: e.hash(),
            keys: BTreeMap::from([(m.author, key)]),
            logged: HashSet::from([e.message_id()]),
        })
    }

    pub(crate) fn apply(&mut self, e: &Entry) -> Result<(), RoomError> {
        let (seq, m) = (e.seq, &e.msg);
        if seq != self.len || e.prev != self.head {
            return Err(broken(seq, "seq or prev does not follow the head"));
        }
        if m.room != self.room || m.kind == CREATE || m.seen >= seq {
            return Err(broken(
                seq,
                "wrong room, second create, or seen from the future",
            ));
        }
        m.check_shape()?;
        let fresh = match (self.keys.get(&m.author), e.key.is_empty()) {
            (Some(_), true) => None,
            (None, false) => Some(public_key(&e.key)?),
            _ => {
                return Err(broken(
                    seq,
                    "key must appear exactly on an author's first entry",
                ));
            }
        };
        let key = fresh
            .as_ref()
            .or_else(|| self.keys.get(&m.author))
            .ok_or_else(|| broken(seq, "unknown author key"))?;
        m.verify(key, &e.sig)?;
        let host = self
            .keys
            .get(&self.host)
            .ok_or_else(|| broken(seq, "host key missing"))?;
        e.verify_host(host)?;
        if !self.logged.insert(e.message_id()) {
            return Err(broken(seq, "message logged twice"));
        }
        if let Some(k) = fresh {
            self.keys.insert(m.author, k);
        }
        self.len += 1;
        self.head = e.hash();
        Ok(())
    }
}
