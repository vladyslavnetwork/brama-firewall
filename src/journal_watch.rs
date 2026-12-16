// SPDX-License-Identifier: GPL-3.0-or-later
//! Refused packets of the kernel journal, for the «Log» page and the
//! overview's counter.
//!
//! The journal is followed only while the window is shown. A period is read
//! on a worker thread; then a follower in the main thread is woken through
//! the journal's file descriptor (docs/recon.md §9.2), so nothing is polled.

use std::cell::{Cell, RefCell};
use std::net::Ipv4Addr;
use std::rc::{Rc, Weak};
use std::time::Duration;

use brama_core::{DenyLog, Period, Usec};
use brama_sys::journal::Follower;
use gtk::{gio, glib};

/// Raw events kept per group.
const RECENT_EVENTS: usize = 10;
/// The overview counts the last hour, so at least that much is kept.
const MINIMUM: Period = Period::Hour;
/// How often old packets are forgotten while following.
const TRIM: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalState {
    /// Not read yet.
    Loading,
    /// Not in the groups that may read the system journal.
    Denied,
    Failed(String),
    Ready,
}

pub struct JournalWatch {
    state: RefCell<JournalState>,
    log: RefCell<DenyLog>,
    /// What the «Log» page shows; at least [`MINIMUM`] is kept.
    period: Cell<Period>,
    broadcasts: RefCell<Vec<Ipv4Addr>>,
    follower: RefCell<Option<Follower>>,
    sources: RefCell<Vec<glib::SourceId>>,
    /// Bumped on every start and stop: a reading that comes back late for
    /// an older one is thrown away.
    generation: Cell<u64>,
    running: Cell<bool>,
    listeners: RefCell<Vec<Box<dyn Fn() -> bool>>>,
}

impl std::fmt::Debug for JournalWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JournalWatch")
            .field("state", &self.state.borrow())
            .field("period", &self.period.get())
            .field("running", &self.running.get())
            .finish_non_exhaustive()
    }
}

/// Microseconds since the epoch, as the journal counts.
pub fn now() -> Usec {
    u64::try_from(glib::real_time()).unwrap_or(0)
}

fn longer(a: Period, b: Period) -> Period {
    if a.usec() >= b.usec() { a } else { b }
}

impl JournalWatch {
    pub fn new() -> Rc<Self> {
        Rc::new(Self {
            state: RefCell::new(JournalState::Loading),
            log: RefCell::new(DenyLog::new(now(), RECENT_EVENTS)),
            period: Cell::new(Period::default()),
            broadcasts: RefCell::default(),
            follower: RefCell::default(),
            sources: RefCell::default(),
            generation: Cell::new(0),
            running: Cell::new(false),
            listeners: RefCell::default(),
        })
    }

    pub fn state(&self) -> JournalState {
        self.state.borrow().clone()
    }

    pub fn log(&self) -> std::cell::Ref<'_, DenyLog> {
        self.log.borrow()
    }

    pub fn broadcasts(&self) -> Vec<Ipv4Addr> {
        self.broadcasts.borrow().clone()
    }

    /// Calls `callback` whenever the state or the packets change, until it
    /// returns `false` (its page is gone: windows come and go while the
    /// process lives in the background).
    pub fn connect_changed(&self, callback: impl Fn() -> bool + 'static) {
        self.listeners.borrow_mut().push(Box::new(callback));
    }

    fn changed(&self) {
        // A listener may subscribe another one; none is borrowed meanwhile.
        let mut kept: Vec<_> = self.listeners.take().into_iter().filter(|l| l()).collect();
        let mut listeners = self.listeners.borrow_mut();
        kept.append(&mut listeners);
        *listeners = kept;
    }

    fn kept(&self) -> Period {
        longer(self.period.get(), MINIMUM)
    }

    /// Starts following; reads the kept period first.
    pub fn start(self: &Rc<Self>) {
        if self.running.replace(true) {
            return;
        }
        self.read();
    }

    /// Stops following; what was read stays until the next start.
    pub fn stop(&self) {
        if !self.running.replace(false) {
            return;
        }
        self.generation.set(self.generation.get() + 1);
        self.follower.replace(None);
        for source in self.sources.take() {
            source.remove();
        }
    }

    /// The period the «Log» page shows. A longer one is read anew.
    pub fn set_period(self: &Rc<Self>, period: Period) {
        let before = self.kept();
        self.period.set(period);
        if self.kept().usec() > before.usec() {
            if self.running.get() {
                self.stop();
                self.start();
            }
        } else {
            self.trim();
            self.changed();
        }
    }

    fn read(self: &Rc<Self>) {
        let generation = self.generation.get() + 1;
        self.generation.set(generation);
        let since = now().saturating_sub(self.kept().usec());
        let this = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || {
                let broadcasts: Vec<Ipv4Addr> = brama_sys::interfaces()
                    .map(|interfaces| interfaces.into_iter().flat_map(|i| i.broadcasts).collect())
                    .unwrap_or_default();
                (brama_sys::journal::read_since(since), broadcasts)
            })
            .await;
            let Some(this) = this.upgrade() else {
                return;
            };
            if this.generation.get() != generation || !this.running.get() {
                return;
            }
            match read {
                Ok((Ok(period), broadcasts)) => {
                    let mut log = DenyLog::new(since, RECENT_EVENTS);
                    for event in period.events {
                        log.add(event, &broadcasts);
                    }
                    this.log.replace(log);
                    this.broadcasts.replace(broadcasts);
                    this.follow(period.cursor.as_deref(), since);
                }
                Ok((Err(brama_sys::Error::JournalDenied), _)) => {
                    this.state.replace(JournalState::Denied);
                }
                Ok((Err(error), _)) => {
                    this.state.replace(JournalState::Failed(error.to_string()));
                }
                Err(_) => {
                    this.state
                        .replace(JournalState::Failed("journal reader failed".to_owned()));
                }
            }
            this.changed();
        });
    }

    fn follow(self: &Rc<Self>, cursor: Option<&str>, since: Usec) {
        let follower = Follower::after(cursor, since).and_then(|f| Ok((f.fd()?, f)));
        let (fd, follower) = match follower {
            Ok(follower) => follower,
            Err(error) => {
                self.state.replace(JournalState::Failed(error.to_string()));
                return;
            }
        };
        self.follower.replace(Some(follower));
        self.state.replace(JournalState::Ready);

        let this: Weak<Self> = Rc::downgrade(self);
        let wake = glib_unix::unix_fd_add_local(fd, glib::IOCondition::IN, move |_, _| match this
            .upgrade()
        {
            Some(this) => this.read_new(),
            None => glib::ControlFlow::Break,
        });
        let this: Weak<Self> = Rc::downgrade(self);
        let trim = glib::timeout_add_local(TRIM, move || match this.upgrade() {
            Some(this) => {
                this.trim();
                this.changed();
                glib::ControlFlow::Continue
            }
            None => glib::ControlFlow::Break,
        });
        self.sources.borrow_mut().extend([wake, trim]);
        // Entries written between the reading and now.
        self.read_new();
    }

    /// Sources stay registered until [`Self::stop`] removes them, so this
    /// never ends its own source.
    fn read_new(self: &Rc<Self>) -> glib::ControlFlow {
        let read = match self.follower.borrow_mut().as_mut() {
            Some(follower) => follower.read_new(),
            None => return glib::ControlFlow::Continue,
        };
        match read {
            Ok(events) if events.is_empty() => {}
            Ok(events) => {
                let broadcasts = self.broadcasts.borrow();
                let mut log = self.log.borrow_mut();
                for event in events {
                    log.add(event, &broadcasts);
                }
                drop(log);
                drop(broadcasts);
                self.trim();
                self.changed();
            }
            Err(error) => {
                self.state.replace(JournalState::Failed(error.to_string()));
                let this = Rc::downgrade(self);
                glib::idle_add_local_once(move || {
                    if let Some(this) = this.upgrade() {
                        this.stop();
                    }
                });
                self.changed();
            }
        }
        glib::ControlFlow::Continue
    }

    fn trim(&self) {
        let since = now().saturating_sub(self.kept().usec());
        self.log.borrow_mut().forget_before(since);
    }
}
