//! The host's copy of a room log, in SQLite, and the export file peers verify.
//!
//! The bundled SQLite (3.53.2, pinned through openmls) has CVE-2026-119375: opening a database
//! with a `-wal` file a less trusted party wrote can leak process memory. So only the host ever
//! opens a room database, one it created itself, in rollback-journal mode, and it refuses to
//! open one that is in WAL mode or has a `-wal` file beside it (SQLite reads an existing `-wal`
//! whatever the header says). Peers never get database files: they replicate encoded entries
//! (`entries`) or an export file (`export`, `u32be len || entry` records), which `read_entries`
//! and `verify_file` parse without SQLite (docs/p7/room.md).

use crate::entry::to_vec;
use crate::{CREATE, Create, Entry, Message, RoomError, RoomState, Submission, TrustTier};
use charter_crypto::{Hash32, SecretKey};
use rusqlite::{Connection, ErrorCode, OpenFlags, params};
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

/// Largest record accepted when reading: an entry is at most a 64 KiB body plus two
/// signatures, a key and framing. A copy from an untrusted peer cannot make us allocate more.
const MAX_RECORD: usize = 128 * 1024;

/// The single writer of a room's log, holding SQLite's exclusive lock on the database. Every
/// entry it appends goes through the same `RoomState::apply` a peer runs, so the host can never
/// write a chain peers would reject.
pub struct HostLog {
    db: Connection,
    key: SecretKey,
    state: RoomState,
}

fn io(e: std::io::Error) -> RoomError {
    RoomError::Io(e.to_string())
}

fn sql(e: rusqlite::Error) -> RoomError {
    match e.sqlite_error_code() {
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => {
            RoomError::Rejected("the log is open in another host process".into())
        }
        _ => RoomError::Io(e.to_string()),
    }
}

/// Splits an export file into records. Returns the records and the length of the complete
/// prefix, which is shorter than `bytes` only when the last record was cut off.
fn records(bytes: &[u8]) -> Result<(Vec<Vec<u8>>, usize), RoomError> {
    let (mut out, mut at) = (Vec::new(), 0);
    while let Some(head) = bytes.get(at..at + 4) {
        let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        if len == 0 || len > MAX_RECORD {
            return Err(RoomError::Decode(format!(
                "record of {len} bytes at offset {at}"
            )));
        }
        let Some(rec) = bytes.get(at + 4..at + 4 + len) else {
            break;
        };
        out.push(rec.to_vec());
        at += 4 + len;
    }
    Ok((out, at))
}

/// Frames encoded entries as `u32be len || entry` records: the export file and wire format.
pub fn frame<B: AsRef<[u8]>>(recs: &[B]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in recs {
        // Entries are at most MAX_RECORD bytes (checked on append), so the length fits.
        out.extend_from_slice(&(r.as_ref().len() as u32).to_be_bytes());
        out.extend_from_slice(r.as_ref());
    }
    out
}

/// Splits framed records, refusing a cut-off last record. Never opens SQLite.
pub fn unframe(bytes: &[u8]) -> Result<Vec<Vec<u8>>, RoomError> {
    let (recs, complete) = records(bytes)?;
    if complete != bytes.len() {
        return Err(RoomError::Decode("last record is cut off".into()));
    }
    Ok(recs)
}

/// Reads an export file, e.g. one a peer was sent. Never opens SQLite.
pub fn read_entries(path: &Path) -> Result<Vec<Vec<u8>>, RoomError> {
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(io)?
        .read_to_end(&mut bytes)
        .map_err(io)?;
    unframe(&bytes)
}

/// Writes framed entries to `path` and fsyncs it.
pub fn write_export<B: AsRef<[u8]>>(path: &Path, recs: &[B]) -> Result<(), RoomError> {
    let mut f = File::create(path).map_err(io)?;
    f.write_all(&frame(recs)).map_err(io)?;
    f.sync_all().map_err(io)
}

/// Verifies an export file offline and returns what it says.
pub fn verify_file(path: &Path) -> Result<RoomState, RoomError> {
    RoomState::verify_chain(&read_entries(path)?)
}

fn wal_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push("-wal");
    PathBuf::from(p)
}

/// The CVE-2026-119375 guard, run before SQLite touches the file: no `-wal` beside it, and the
/// header says rollback journal (bytes 18 and 19 are 1; WAL mode writes 2).
fn refuse_wal(path: &Path) -> Result<(), RoomError> {
    if wal_path(path).exists() {
        return Err(RoomError::Rejected(
            "a -wal file sits beside the room database; refusing to open it".into(),
        ));
    }
    let mut head = [0u8; 100];
    File::open(path)
        .map_err(io)?
        .read_exact(&mut head)
        .map_err(|_| RoomError::Rejected("not a room database".into()))?;
    if &head[..16] != b"SQLite format 3\0" || head[18] != 1 || head[19] != 1 {
        return Err(RoomError::Rejected(
            "not a rollback-journal room database; refusing to open it".into(),
        ));
    }
    Ok(())
}

/// Opens the database for this process alone: rollback journal, full fsync, and an exclusive
/// lock held until the connection closes, taken now so a second host fails at once.
fn connect(path: &Path) -> Result<Connection, RoomError> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(sql)?;
    db.execute_batch(
        "PRAGMA locking_mode = EXCLUSIVE;
         PRAGMA journal_mode = DELETE;
         PRAGMA synchronous = FULL;
         BEGIN EXCLUSIVE; COMMIT;",
    )
    .map_err(sql)?;
    Ok(db)
}

impl HostLog {
    /// Starts a new room database at `path`, which must not exist yet.
    pub fn create(
        path: &Path,
        key: SecretKey,
        repo_id: &str,
        object_id: &str,
        members: &[(Hash32, TrustTier)],
    ) -> Result<Self, RoomError> {
        // Claim the path first, so SQLite starts from an empty file this process made.
        match OpenOptions::new().write(true).create_new(true).open(path) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                return Err(RoomError::Rejected("a room log already exists here".into()));
            }
            other => drop(other.map_err(io)?),
        }
        if wal_path(path).exists() {
            return Err(RoomError::Rejected(
                "a -wal file sits beside the room database; refusing to open it".into(),
            ));
        }
        let db = connect(path)?;
        db.execute_batch(
            "CREATE TABLE entry (seq INTEGER PRIMARY KEY, bytes BLOB NOT NULL) STRICT;",
        )
        .map_err(sql)?;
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
        let log = HostLog { db, key, state };
        log.append(&e)?;
        Ok(log)
    }

    /// Reopens a room database, verifying the whole chain; `key` must be the room's host.
    pub fn open(path: &Path, key: SecretKey) -> Result<Self, RoomError> {
        refuse_wal(path)?;
        let db = connect(path)?;
        let state = RoomState::verify_chain(&select(&db, 0)?)?;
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
        select(&self.db, from)
    }

    /// Writes the whole log as an export file (`u32be len || entry` records) for a peer.
    pub fn export(&self, path: &Path) -> Result<(), RoomError> {
        write_export(path, &self.entries(0)?)
    }

    fn append(&self, e: &Entry) -> Result<(), RoomError> {
        let bytes = e.encode();
        if bytes.len() > MAX_RECORD {
            return Err(RoomError::Rejected("entry too large".into()));
        }
        let seq = i64::try_from(e.seq).map_err(|_| RoomError::Rejected("seq overflow".into()))?;
        self.db
            .execute(
                "INSERT INTO entry (seq, bytes) VALUES (?1, ?2)",
                params![seq, bytes],
            )
            .map_err(sql)?;
        Ok(())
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
        // Apply to a copy and commit it only after the insert, so a failed write leaves both
        // the database (one atomic INSERT) and the state as they were.
        let mut next = self.state.clone();
        next.apply(&e)?;
        self.append(&e)?;
        self.state = next;
        Ok(e)
    }
}

fn select(db: &Connection, from: u64) -> Result<Vec<Vec<u8>>, RoomError> {
    let from = i64::try_from(from).unwrap_or(i64::MAX);
    let mut st = db
        .prepare_cached("SELECT bytes FROM entry WHERE seq >= ?1 ORDER BY seq")
        .map_err(sql)?;
    let rows = st
        .query_map([from], |r| r.get::<_, Vec<u8>>(0))
        .map_err(sql)?;
    rows.collect::<Result<_, _>>().map_err(sql)
}
