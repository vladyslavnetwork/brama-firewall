// SPDX-License-Identifier: GPL-3.0-or-later
//! In-memory backends for tests. Single-threaded, like the UI.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use brama_core::NetConnection;
use futures_channel::mpsc;
use futures_util::StreamExt;

use crate::authority::{AuthorityBackend, Check, FirewallAction};
use crate::firewall::{ActiveZone, FirewallBackend, FirewallEvent};
use crate::network::{NetworkBackend, NetworkEvent};
use crate::{Error, EventStream, Result};

/// Senders of the event streams handed out so far.
struct Subscribers<T>(RefCell<Vec<mpsc::UnboundedSender<T>>>);

impl<T> Default for Subscribers<T> {
    fn default() -> Self {
        Self(RefCell::default())
    }
}

impl<T: Clone + Send + 'static> Subscribers<T> {
    fn subscribe(&self) -> EventStream<T> {
        let (sender, receiver) = mpsc::unbounded();
        self.0.borrow_mut().push(sender);
        receiver.boxed()
    }

    fn emit(&self, event: T) {
        self.0
            .borrow_mut()
            .retain(|sender| sender.unbounded_send(event.clone()).is_ok());
    }
}

/// polkit as seen by this process.
#[derive(Default)]
pub struct MockAuthority {
    desktop_policy: Cell<bool>,
    unlocked: Cell<bool>,
    changes: Subscribers<()>,
}

impl MockAuthority {
    /// Ubuntu's default: only `info` without a password.
    pub fn server_policy() -> Self {
        Self::default()
    }

    /// `config.info` allowed without a password.
    pub fn desktop_policy() -> Self {
        let authority = Self::default();
        authority.desktop_policy.set(true);
        authority
    }

    /// A password was given for `all`.
    pub fn unlock(&self) {
        self.unlocked.set(true);
        self.changes.emit(());
    }

    /// The retained authorization expired.
    pub fn expire(&self) {
        self.unlocked.set(false);
        self.changes.emit(());
    }
}

impl AuthorityBackend for MockAuthority {
    async fn check(&self, action: FirewallAction) -> Result<Check> {
        let implicit = match action {
            FirewallAction::Info => true,
            FirewallAction::ConfigInfo => self.desktop_policy.get(),
            FirewallAction::Config | FirewallAction::All => false,
        };
        Ok(if implicit {
            Check {
                authorized: true,
                temporary: false,
            }
        } else {
            Check {
                authorized: self.unlocked.get(),
                temporary: self.unlocked.get(),
            }
        })
    }

    async fn changes(&self) -> Result<EventStream<()>> {
        Ok(self.changes.subscribe())
    }
}

#[derive(Default)]
pub struct MockFirewall {
    default_zone: RefCell<String>,
    interface_zones: RefCell<HashMap<String, String>>,
    services: RefCell<HashMap<String, Vec<String>>>,
    panic: Cell<bool>,
    zone_services_calls: Cell<usize>,
    events: Subscribers<FirewallEvent>,
}

impl MockFirewall {
    pub fn set_default_zone(&self, zone: &str) {
        *self.default_zone.borrow_mut() = zone.to_owned();
        self.events.emit(FirewallEvent::ZonesChanged);
    }

    pub fn set_interface_zone(&self, interface: &str, zone: &str) {
        self.interface_zones
            .borrow_mut()
            .insert(interface.to_owned(), zone.to_owned());
        self.events.emit(FirewallEvent::ZonesChanged);
    }

    pub fn set_services(&self, zone: &str, services: &[&str]) {
        self.services.borrow_mut().insert(
            zone.to_owned(),
            services.iter().map(|s| (*s).to_owned()).collect(),
        );
        self.events.emit(FirewallEvent::ZonesChanged);
    }

    pub fn set_panic(&self, panic: bool) {
        self.panic.set(panic);
        self.events.emit(FirewallEvent::PanicChanged);
    }

    /// How often `zone_services` (a `config.info` method) was called.
    pub fn zone_services_calls(&self) -> usize {
        self.zone_services_calls.get()
    }
}

impl FirewallBackend for MockFirewall {
    async fn default_zone(&self) -> Result<String> {
        Ok(self.default_zone.borrow().clone())
    }

    async fn active_zones(&self) -> Result<HashMap<String, ActiveZone>> {
        let mut zones: HashMap<String, ActiveZone> = HashMap::new();
        for (interface, zone) in self.interface_zones.borrow().iter() {
            zones
                .entry(zone.clone())
                .or_default()
                .interfaces
                .push(interface.clone());
        }
        Ok(zones)
    }

    async fn zone_of_interface(&self, interface: &str) -> Result<Option<String>> {
        Ok(self.interface_zones.borrow().get(interface).cloned())
    }

    async fn query_panic(&self) -> Result<bool> {
        Ok(self.panic.get())
    }

    async fn zone_services(&self, zone: &str) -> Result<Vec<String>> {
        self.zone_services_calls
            .set(self.zone_services_calls.get() + 1);
        Ok(self
            .services
            .borrow()
            .get(zone)
            .cloned()
            .unwrap_or_default())
    }

    async fn authorize_all(&self) -> Result<()> {
        Ok(())
    }

    async fn enable_panic(&self) -> Result<()> {
        self.set_panic(true);
        Ok(())
    }

    async fn disable_panic(&self) -> Result<()> {
        self.set_panic(false);
        Ok(())
    }

    async fn events(&self) -> Result<EventStream<FirewallEvent>> {
        Ok(self.events.subscribe())
    }
}

#[derive(Default)]
pub struct MockNetwork {
    primary: RefCell<Option<String>>,
    connections: RefCell<Vec<NetConnection>>,
    zone_writes: RefCell<Vec<(String, String)>>,
    events: Subscribers<NetworkEvent>,
}

impl MockNetwork {
    pub fn set_connections(&self, primary: Option<&str>, connections: Vec<NetConnection>) {
        *self.primary.borrow_mut() = primary.map(str::to_owned);
        *self.connections.borrow_mut() = connections;
        self.events.emit(NetworkEvent::Changed);
    }

    /// Every `set_zone` call, in order.
    pub fn zone_writes(&self) -> Vec<(String, String)> {
        self.zone_writes.borrow().clone()
    }
}

impl NetworkBackend for MockNetwork {
    async fn primary_connection(&self) -> Result<Option<NetConnection>> {
        let primary = self.primary.borrow();
        Ok(primary.as_ref().and_then(|uuid| {
            self.connections
                .borrow()
                .iter()
                .find(|c| &c.uuid == uuid)
                .cloned()
        }))
    }

    async fn active_connections(&self) -> Result<Vec<NetConnection>> {
        Ok(self.connections.borrow().clone())
    }

    async fn set_zone(&self, uuid: &str, zone: &str) -> Result<()> {
        {
            let mut connections = self.connections.borrow_mut();
            let connection = connections
                .iter_mut()
                .find(|c| c.uuid == uuid)
                .ok_or_else(|| Error::UnknownConnection(uuid.to_owned()))?;
            connection.configured_zone = Some(zone.to_owned()).filter(|z| !z.is_empty());
        }
        self.zone_writes
            .borrow_mut()
            .push((uuid.to_owned(), zone.to_owned()));
        self.events.emit(NetworkEvent::Changed);
        Ok(())
    }

    async fn events(&self) -> Result<EventStream<NetworkEvent>> {
        Ok(self.events.subscribe())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_executor::block_on;
    use futures_util::StreamExt;

    #[test]
    fn events_reach_subscribers() {
        let firewall = MockFirewall::default();
        let mut events = block_on(firewall.events()).expect("subscribes");
        block_on(firewall.enable_panic()).expect("enables");
        assert_eq!(block_on(events.next()), Some(FirewallEvent::PanicChanged));
        assert!(block_on(firewall.query_panic()).expect("queries"));

        let authority = MockAuthority::server_policy();
        let mut changes = block_on(authority.changes()).expect("subscribes");
        authority.unlock();
        assert_eq!(block_on(changes.next()), Some(()));
    }
}
