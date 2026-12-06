//! The host's copy of a room log: an append-only file of length-prefixed encoded entries
//! (`u32be len || entry`), in `seq` order. No SQLite: the log only ever appends and reads in
//! order, and a bundled SQLite would put a C library under every room (docs/p7/room.md).

use crate::entry::to_vec;
use crate::{CREATE, Create, Entry, Message, RoomError, RoomState, Submission, TrustTier};
use charter_crypto::{Hash32, SecretKey};
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Largest record accepted when reading: an entry is at most a 64 KiB body plus two
/// signatures, a key and framing. A copy from an untrusted peer cannot make us allocate more.
const MAX_RECORD: usize = 128 * 1024;

/// The single writer of a room's log, holding an exclusive lock on the file. Every entry it
/// appends goes through the same `RoomState::apply` a peer runs, so the host can never write a
/// chain peers would reject.
pub struct HostLog {
    file: File,
    /// Bytes of complete records; a failed append is truncated back to this.
    size: u64,
    key: SecretKey,
    state: RoomState,
}

fn io(e: std::io::Error) -> RoomError {
    RoomError::Io(e.to_string())
}

/// Splits a log file into records. Returns the records and the length of the complete prefix,
/// which is shorter than `bytes` only when the last record was cut off mid-write.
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

fn read_all(file: &mut File) -> Result<Vec<u8>, RoomError> {
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(io)?;
    Ok(bytes)
}

/// Reads a log copy without writing to it, e.g. one a peer replicated. A cut-off last
/// record is an error here; only the host repairs its own file.
pub fn read_entries(path: &Path) -> Result<Vec<Vec<u8>>, RoomError> {
    let bytes = read_all(&mut File::open(path).map_err(io)?)?;
    let (recs, complete) = records(&bytes)?;
    if complete != bytes.len() {
        return Err(RoomError::Decode("last record is cut off".into()));
    }
    Ok(recs)
}

/// Verifies a log copy offline and returns what it says.
pub fn verify_file(path: &Path) -> Result<RoomState, RoomError> {
    RoomState::verify_chain(&read_entries(path)?)
}

fn lock(file: &File) -> Result<(), RoomError> {
    file.try_lock()
        .map_err(|_| RoomError::Rejected("the log is open in another host process".into()))
}

impl HostLog {
    /// Starts a new room log at `path`, which must not exist yet.
    pub fn create(
        path: &Path,
        key: SecretKey,
        repo_id: &str,
        object_id: &str,
        members: &[(Hash32, TrustTier)],
    ) -> Result<Self, RoomError> {
        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
        {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                return Err(RoomError::Rejected("a room log already exists here".into()));
            }
            other => other.map_err(io)?,
        };
        lock(&file)?;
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
        let mut log = HostLog {
            file,
            size: 0,
            key,
            state,
        };
        log.append(&e)?;
        Ok(log)
    }

    /// Reopens a log, verifying the whole chain; `key` must be the room's host. A last record
    /// cut off by a crash mid-append is dropped, since only this host ever writes the file.
    pub fn open(path: &Path, key: SecretKey) -> Result<Self, RoomError> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(io)?;
        lock(&file)?;
        let bytes = read_all(&mut file)?;
        let (recs, complete) = records(&bytes)?;
        let state = RoomState::verify_chain(&recs)?;
        if state.host != key.public_key().nid() {
            return Err(RoomError::Rejected(
                "this key is not the room's host".into(),
            ));
        }
        if complete != bytes.len() {
            file.set_len(complete as u64).map_err(io)?;
            file.sync_all().map_err(io)?;
        }
        Ok(HostLog {
            file,
            size: complete as u64,
            key,
            state,
        })
    }

    pub fn state(&self) -> &RoomState {
        &self.state
    }

    /// Encoded entries from `from` on, for a peer to replicate.
    // shortcut: rereads the whole file per call; keep an offset index once rooms reach
    // thousands of entries.
    pub fn entries(&self, from: u64) -> Result<Vec<Vec<u8>>, RoomError> {
        let skip = usize::try_from(from).unwrap_or(usize::MAX);
        Ok(self.reread()?.into_iter().skip(skip).collect())
    }

    /// Reads the complete records through the locked handle (Windows locks are mandatory,
    /// so a second handle could not read). `append` seeks to the end itself, so moving the cursor is safe.
    fn reread(&self) -> Result<Vec<Vec<u8>>, RoomError> {
        let mut f = &self.file;
        f.seek(SeekFrom::Start(0)).map_err(io)?;
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes).map_err(io)?;
        let (recs, _) = records(&bytes)?;
        Ok(recs)
    }

    fn append(&mut self, e: &Entry) -> Result<(), RoomError> {
        let bytes = e.encode();
        let len = u32::try_from(bytes.len())
            .ok()
            .filter(|n| *n as usize <= MAX_RECORD)
            .ok_or_else(|| RoomError::Rejected("entry too large".into()))?;
        let mut rec = Vec::with_capacity(4 + bytes.len());
        rec.extend_from_slice(&len.to_be_bytes());
        rec.extend_from_slice(&bytes);
        // One write, then fsync: an entry is either durable or a cut-off tail `open` drops.
        // Not opened in append mode: on Windows that drops plain write access, which `set_len`
        // needs to repair a cut-off tail. The lock makes this the only writer, so seek, then write.
        self.file.seek(SeekFrom::End(0)).map_err(io)?;
        self.file.write_all(&rec).map_err(io)?;
        self.file.sync_data().map_err(io)?;
        self.size += rec.len() as u64;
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
        // apply changes the state only on success, so a rejected entry never reaches the file.
        self.state.apply(&e)?;
        if let Err(err) = self.append(&e) {
            // Undo a partial write and the state change, so the file stays a clean chain.
            self.file.set_len(self.size).map_err(io)?;
            self.state = RoomState::verify_chain(&self.reread()?)?;
            return Err(err);
        }
        Ok(e)
    }
}
