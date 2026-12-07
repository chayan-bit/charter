//! A peer's verified copy of a room, grown entry by entry from what the host sends.

use crate::{Entry, RoomError, RoomState};

/// Entries verified with the same `RoomState` code the host appends through.
// shortcut: keeps every entry in memory; rooms are short-lived control-plane chats. Page
// to disk once a room outgrows a few thousand entries.
#[derive(Default)]
pub struct Replica {
    state: Option<RoomState>,
    entries: Vec<Entry>,
}

impl Replica {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of verified entries; the `from` to ask the host for next.
    pub fn len(&self) -> u64 {
        self.entries.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn state(&self) -> Option<&RoomState> {
        self.state.as_ref()
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Verifies and appends encoded entries that continue this copy. Nothing is kept from a
    /// batch past its first bad entry, and the error says why.
    pub fn extend<B: AsRef<[u8]>>(&mut self, raw: &[B]) -> Result<usize, RoomError> {
        for r in raw {
            let e = Entry::decode(r.as_ref())?;
            match &mut self.state {
                None => self.state = Some(RoomState::genesis(&e)?),
                Some(s) => s.apply(&e)?,
            }
            self.entries.push(e);
        }
        Ok(raw.len())
    }
}
