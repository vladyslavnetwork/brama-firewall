// SPDX-License-Identifier: GPL-3.0-or-later

use std::rc::Rc;
use std::sync::{Arc, Mutex};

use brama_dbus::{FirewallD, NetworkManager, PolkitAuthority, ServiceCache};
use brama_sys::Snapshot;
use gtk::gio;

use crate::journal_watch::JournalWatch;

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
        })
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
