//! The host's copy of a room log: one SQLite table of encoded entries, in `seq` order.

use crate::entry::to_vec;
use crate::{CREATE, Create, Entry, Message, RoomError, RoomState, Submission, TrustTier};
use charter_crypto::{Hash32, SecretKey};
use rusqlite::{Connection, OpenFlags, params};
use std::path::Path;

const SCHEMA: &str =
    "CREATE TABLE IF NOT EXISTS entry (seq INTEGER PRIMARY KEY, bytes BLOB NOT NULL) STRICT";

/// The single writer of a room's log. Every entry it appends goes through the same
/// `RoomState::apply` a peer runs, so the host can never write a chain peers would reject.
pub struct HostLog {
    db: Connection,
    key: SecretKey,
    state: RoomState,
}

fn seq_i64(seq: u64) -> Result<i64, RoomError> {
    i64::try_from(seq).map_err(|_| RoomError::Rejected("seq overflow".into()))
}

fn load(db: &Connection) -> Result<RoomState, RoomError> {
    RoomState::verify_chain(&all(db)?)
}

fn all(db: &Connection) -> Result<Vec<Vec<u8>>, RoomError> {
    let mut q = db.prepare("SELECT bytes FROM entry ORDER BY seq")?;
    let rows = q.query_map([], |r| r.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Reads a log copy without writing to it, e.g. one a peer replicated.
pub fn read_entries(path: &Path) -> Result<Vec<Vec<u8>>, RoomError> {
    all(&Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?)
}

/// Verifies a log copy offline and returns what it says.
pub fn verify_file(path: &Path) -> Result<RoomState, RoomError> {
    RoomState::verify_chain(&read_entries(path)?)
}

impl HostLog {
    /// Starts a new room log at `path`, which must not hold one yet.
    pub fn create(
        path: &Path,
        key: SecretKey,
        repo_id: &str,
        object_id: &str,
        members: &[(Hash32, TrustTier)],
    ) -> Result<Self, RoomError> {
        let db = Connection::open(path)?;
        db.execute(SCHEMA, [])?;
        let n: i64 = db.query_row("SELECT count(*) FROM entry", [], |r| r.get(0))?;
        if n != 0 {
            return Err(RoomError::Rejected("a room log already exists here".into()));
        }
        let host = key.public_key().nid();
        let create = Create::new(repo_id, object_id, members);
        let msg = Message {
            room: create.room_id(&host),
            author: host,
            kind: CREATE.into(),
            body: to_vec(&create),
            seen: 0,
        };
        let s = msg.sign(&key)?;
        let e = Entry {
            seq: 0,
            prev: [0; 32],
            msg: s.msg,
            key: s.key,
            sig: s.sig,
            host_sig: Vec::new(),
        }
        .countersign(&key)?;
        let state = RoomState::genesis(&e)?;
        db.execute(
            "INSERT INTO entry (seq, bytes) VALUES (0, ?1)",
            params![e.encode()],
        )?;
        Ok(HostLog { db, key, state })
    }

    /// Reopens a log, verifying the whole chain; `key` must be the room's host.
    pub fn open(path: &Path, key: SecretKey) -> Result<Self, RoomError> {
        let db = Connection::open(path)?;
        let state = load(&db)?;
        if state.host != key.public_key().nid() {
            return Err(RoomError::Rejected(
                "this key is not the room's host".into(),
            ));
        }
        Ok(HostLog { db, key, state })
    }

    pub fn state(&self) -> &RoomState {
        &self.state
    }

    /// Encoded entries from `from` on, for a peer to replicate.
    pub fn entries(&self, from: u64) -> Result<Vec<Vec<u8>>, RoomError> {
        let mut q = self
            .db
            .prepare("SELECT bytes FROM entry WHERE seq >= ?1 ORDER BY seq")?;
        let rows = q.query_map(params![seq_i64(from)?], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Countersigns and appends one author submission; returns the logged entry.
    pub fn submit(&mut self, s: &Submission) -> Result<Entry, RoomError> {
        s.verify()?;
        if s.msg.room != self.state.room {
            return Err(RoomError::Rejected("submission is for another room".into()));
        }
        let key = match self.state.knows_key(&s.msg.author) {
            true => Vec::new(),
            false => s.key.clone(),
        };
        let e = Entry {
            seq: self.state.len,
            prev: self.state.head,
            msg: s.msg.clone(),
            key,
            sig: s.sig.clone(),
            host_sig: Vec::new(),
        };
        if self.state.has_logged(&e.message_id()) {
            return Err(RoomError::Rejected("already logged".into()));
        }
        let e = e.countersign(&self.key)?;
        let tx = self.db.transaction()?;
        tx.execute(
            "INSERT INTO entry (seq, bytes) VALUES (?1, ?2)",
            params![seq_i64(e.seq)?, e.encode()],
        )?;
        // apply changes the state only on success; an error here rolls the insert back.
        self.state.apply(&e)?;
        if let Err(err) = tx.commit() {
            self.state = load(&self.db)?;
            return Err(err.into());
        }
        Ok(e)
    }
}
