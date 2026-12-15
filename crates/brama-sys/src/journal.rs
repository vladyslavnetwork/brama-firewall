// SPDX-License-Identifier: GPL-3.0-or-later
//! The kernel's messages in the system journal (`_TRANSPORT=kernel`), read
//! through libsystemd (docs/recon.md §9.2).
//!
//! A [`systemd::Journal`] is not `Send`. A period is read in a worker
//! thread with its own handle ([`read_since`]); new entries are then
//! followed in the main thread with another one ([`Follower`]) that starts
//! at the cursor where the reading stopped and is woken through its file
//! descriptor, so nothing is polled.

use std::os::fd::RawFd;

use brama_core::{DenyEvent, Usec};
use systemd::journal::{Journal, OpenOptions};

use crate::{Error, Result, logdenied};

/// A period of the journal.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Period {
    pub events: Vec<DenyEvent>,
    /// The last kernel entry read, LogDenied or not.
    pub cursor: Option<String>,
}

fn io(error: systemd::Error) -> Error {
    Error::Io(error.into())
}

/// The kernel's entries of the system journal of this machine.
///
/// Without the right to read the system journal (not in the groups `adm` or
/// `systemd-journal`) libsystemd opens no file and says nothing; that is
/// told by the size of the opened files (docs/recon.md §9.3).
fn open() -> Result<Journal> {
    let mut journal = OpenOptions::default()
        .system(true)
        .local_only(true)
        .open()
        .map_err(io)?;
    if journal.usage().map_err(io)? == 0 {
        return Err(Error::JournalDenied);
    }
    journal.match_add("_TRANSPORT", "kernel").map_err(io)?;
    Ok(journal)
}

/// Whether this user may read the kernel's messages.
pub fn readable() -> Result<bool> {
    match open() {
        Ok(_) => Ok(true),
        Err(Error::JournalDenied) => Ok(false),
        Err(error) => Err(error),
    }
}

/// LogDenied entries from `since` (microseconds since the epoch) until now.
pub fn read_since(since: Usec) -> Result<Period> {
    let mut journal = open()?;
    journal.seek_realtime_usec(since).map_err(io)?;
    let mut period = Period::default();
    while let Some(event) = next(&mut journal, &mut period.cursor)? {
        period.events.extend(event);
    }
    Ok(period)
}

/// The next kernel entry: `None` at the end, `Some(None)` for one that is
/// not LogDenied's.
fn next(journal: &mut Journal, cursor: &mut Option<String>) -> Result<Option<Option<DenyEvent>>> {
    if journal.next().map_err(io)? == 0 {
        return Ok(None);
    }
    *cursor = Some(journal.cursor().map_err(io)?);
    let time = journal.timestamp_usec().map_err(io)?;
    let message = journal.get_data("MESSAGE").map_err(io)?;
    let event = message
        .as_ref()
        .and_then(|field| field.value())
        .and_then(|value| std::str::from_utf8(value).ok())
        .and_then(|text| logdenied::parse(text, time));
    Ok(Some(event))
}

/// Follows new kernel entries.
pub struct Follower {
    journal: Journal,
    cursor: Option<String>,
}

impl std::fmt::Debug for Follower {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Follower")
            .field("cursor", &self.cursor)
            .finish_non_exhaustive()
    }
}

impl Follower {
    /// Starts after the entry `cursor`, or at `since` when there was none.
    pub fn after(cursor: Option<&str>, since: Usec) -> Result<Self> {
        let mut journal = open()?;
        match cursor {
            Some(cursor) => {
                journal.seek_cursor(cursor).map_err(io)?;
                // Steps onto the entry of the cursor, which was read already.
                journal.next().map_err(io)?;
            }
            None => journal.seek_realtime_usec(since).map_err(io)?,
        }
        Ok(Self {
            journal,
            cursor: cursor.map(str::to_owned),
        })
    }

    /// The descriptor to wait on for reading (`sd_journal_get_fd`).
    pub fn fd(&self) -> Result<RawFd> {
        self.journal.fd().map_err(io)
    }

    /// After the descriptor woke: the new LogDenied entries.
    pub fn read_new(&mut self) -> Result<Vec<DenyEvent>> {
        self.journal.process().map_err(io)?;
        let mut events = Vec::new();
        while let Some(event) = next(&mut self.journal, &mut self.cursor)? {
            events.extend(event);
        }
        Ok(events)
    }
}
