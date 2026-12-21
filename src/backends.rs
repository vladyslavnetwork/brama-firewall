// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use brama_core::{OwnChanges, TimedRule, ZoneItem, timed};
use brama_dbus::{
    BridgePorts, FirewallD, NetworkBackend, NetworkManager, PolkitAuthority, ServiceCache, Systemd,
};
use brama_sys::Snapshot;
use gtk::gio;

use crate::journal_watch::{JournalWatch, now};
use crate::names::Names;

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
    /// Unit states, for ufw next to firewalld.
    pub systemd: Systemd,
    /// Ports of firewalld services, cleared when firewalld reloads.
    pub services: Rc<ServiceCache>,
    /// Reader of listening sockets, used on a worker thread.
    pub sockets: Arc<Mutex<brama_sys::Reader>>,
    /// Refused packets, followed while the window is shown.
    pub journal: Rc<JournalWatch>,
    /// Zone changes Brama made itself, so the background agent does not
    /// take them for someone else's.
    pub own_changes: Rc<RefCell<OwnChanges>>,
    /// Rules Brama opened «for 1 hour» (`timed.json`).
    pub timed: Rc<RefCell<Vec<TimedRule>>>,
    /// Names of programs, as far as looked up.
    pub names: Rc<Names>,
}

impl Backends {
    pub async fn connect() -> brama_dbus::Result<Self> {
        let bus = brama_dbus::system_bus().await?;
        Ok(Self {
            firewall: FirewallD::new(bus.clone()),
            network: NetworkManager::new(bus.clone()),
            authority: PolkitAuthority::new(bus.clone(), polkit_keep_time()),
            systemd: Systemd::new(bus),
            services: Rc::new(ServiceCache::default()),
            sockets: Arc::new(Mutex::new(brama_sys::Reader::new())),
            journal: JournalWatch::new(),
            own_changes: Rc::default(),
            timed: Rc::new(RefCell::new(crate::timed_store::load())),
            names: Rc::default(),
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

    /// Notes a rule opened for `seconds` from now.
    pub fn record_timed(&self, zone: &str, item: &ZoneItem, seconds: u32) {
        let rule = TimedRule {
            zone: zone.to_owned(),
            item: item.clone(),
            until: unix_now() + i64::from(seconds),
        };
        let mut rules = self.timed.borrow_mut();
        timed::record(&mut rules, rule);
        save_timed(&rules);
    }

    /// When a rule Brama opened closes; `None` for any other rule.
    pub fn timed_until(&self, zone: &str, item: &ZoneItem) -> Option<i64> {
        timed::until(&self.timed.borrow(), zone, item, unix_now())
    }

    /// Drops the notes firewalld no longer agrees with; `present` as in
    /// `brama_core::timed::reconcile`.
    pub fn reconcile_timed(&self, present: impl Fn(&str, &ZoneItem) -> Option<bool>) {
        let mut rules = self.timed.borrow_mut();
        let kept = timed::reconcile(&rules, unix_now(), present);
        if kept != *rules {
            *rules = kept;
            save_timed(&rules);
        }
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

/// Which interfaces are ports of a bridge. Unreadable is taken for none: the
/// ports are then shown as the connections they are to NetworkManager.
pub fn bridge_ports() -> BridgePorts {
    brama_sys::bridge_ports().unwrap_or_else(|err| {
        eprintln!("brama-firewall: cannot read the interfaces: {err}");
        BridgePorts::new()
    })
}

/// What ufw's own switch says. Unreadable is taken for no ufw: Brama speaks
/// only of what is known.
pub fn ufw_conf() -> Option<String> {
    brama_sys::read_ufw_conf().unwrap_or_else(|err| {
        eprintln!("brama-firewall: {}: {err}", brama_core::ufw::UFW_CONF);
        None
    })
}

/// How long polkit keeps an authorization. Unreadable is taken for polkit's
/// own default.
fn polkit_keep_time() -> Duration {
    let conf = brama_sys::read_polkitd_conf().unwrap_or_else(|err| {
        eprintln!("brama-firewall: polkitd.conf: {err}");
        None
    });
    brama_core::keep::keep_time(conf.as_deref())
}

/// Seconds since 1970, as the notes of timed rules keep them.
pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or_default()
}

fn save_timed(rules: &[TimedRule]) {
    if let Err(err) = crate::timed_store::save(rules) {
        eprintln!("brama-firewall: cannot save the timed rules: {err}");
    }
}
