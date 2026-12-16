// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use brama_core::OwnChanges;
use brama_dbus::{FirewallD, NetworkBackend, NetworkManager, PolkitAuthority, ServiceCache};
use brama_sys::Snapshot;
use gtk::gio;

use crate::journal_watch::{JournalWatch, now};

thread_local! {
    /// One set of backends per process, shared by the windows and the
    /// background agent.
    static SHARED: RefCell<Option<Rc<Backends>>> = const { RefCell::new(None) };
}

/// The backends of the application. The D-Bus ones share one system bus
/// connection (firewalld checks the same sender polkit is asked about).
#[derive(Debug, Clone)]
pub struct Backends {
    pub firewall: FirewallD,
    pub network: NetworkManager,
    pub authority: PolkitAuthority,
    /// Ports of firewalld services, cleared when firewalld reloads.
    pub services: Rc<ServiceCache>,
    /// Reader of listening sockets, used on a worker thread.
    pub sockets: Arc<Mutex<brama_sys::Reader>>,
    /// Refused packets, followed while the window is shown.
    pub journal: Rc<JournalWatch>,
    /// Zone changes Brama made itself, so the background agent does not
    /// take them for someone else's.
    pub own_changes: Rc<RefCell<OwnChanges>>,
}

impl Backends {
    pub async fn connect() -> brama_dbus::Result<Self> {
        let bus = brama_dbus::system_bus().await?;
        Ok(Self {
            firewall: FirewallD::new(bus.clone()),
            network: NetworkManager::new(bus.clone()),
            authority: PolkitAuthority::new(bus),
            services: Rc::new(ServiceCache::default()),
            sockets: Arc::new(Mutex::new(brama_sys::Reader::new())),
            journal: JournalWatch::new(),
            own_changes: Rc::default(),
        })
    }

    /// The backends of this process, connected on first use.
    pub async fn shared() -> brama_dbus::Result<Rc<Self>> {
        if let Some(backends) = SHARED.with_borrow(Clone::clone) {
            return Ok(backends);
        }
        let backends = Rc::new(Self::connect().await?);
        // Another caller may have connected meanwhile: keep the first.
        Ok(SHARED.with_borrow_mut(|shared| shared.get_or_insert(backends).clone()))
    }

    /// Writes the zone of a network, remembered as Brama's own change. The
    /// only way Brama changes `connection.zone`.
    pub async fn set_network_zone(&self, uuid: &str, zone: &str) -> brama_dbus::Result<()> {
        self.own_changes.borrow_mut().record(uuid, zone, now());
        self.network.set_zone(uuid, zone).await
    }

    /// Reads the listening sockets and interfaces off the main thread.
    pub async fn read_sockets(&self) -> Result<Snapshot, String> {
        let reader = self.sockets.clone();
        gio::spawn_blocking(move || match reader.lock() {
            Ok(mut reader) => reader.read().map_err(|err| err.to_string()),
            Err(_) => Err("socket reader poisoned".to_owned()),
        })
        .await
        .map_err(|_| "socket reader failed".to_owned())?
    }
}
