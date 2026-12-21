// SPDX-License-Identifier: GPL-3.0-or-later
//! In-memory backends for tests. Single-threaded, like the UI.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use brama_core::{
    Layer, Layered, NetConnection, NewService, SettingValue, Settings, ZoneChange, ZoneItem,
    ZoneRules, ZoneTarget,
};
use futures_channel::mpsc;
use futures_util::StreamExt;

use crate::authority::{AuthorityBackend, Check, FirewallAction};
use crate::firewall::{ActiveZone, FirewallBackend, FirewallEvent, ServiceInfo};
use crate::network::{NetworkBackend, NetworkEvent};
use crate::systemd::SystemdBackend;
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
    zones: RefCell<HashMap<String, Layered<ZoneRules>>>,
    services: RefCell<Vec<ServiceInfo>>,
    /// Created and not deleted, in the permanent configuration.
    own_services: RefCell<Vec<NewService>>,
    /// Those of them the runtime knows.
    loaded_own: RefCell<Vec<String>>,
    panic: Cell<bool>,
    config_info_calls: Cell<usize>,
    config_calls: Cell<usize>,
    changes: RefCell<Vec<(String, ZoneChange)>>,
    failing_layer: Cell<Option<Layer>>,
    cancel_password: Cell<bool>,
    log_denied: RefCell<String>,
    policies: RefCell<HashMap<String, Layered<Settings>>>,
    /// Interfaces of the permanent zones.
    permanent_interfaces: RefCell<HashMap<String, Vec<String>>>,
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

    /// Services of a zone, the same in both layers.
    pub fn set_services(&self, zone: &str, services: &[&str]) {
        let services: Vec<String> = services.iter().map(|s| (*s).to_owned()).collect();
        self.edit_zone(zone, |z| {
            z.runtime.services = services.clone();
            z.permanent.services = services;
        });
    }

    /// Both layers of a zone.
    pub fn set_zone(&self, zone: &str, rules: Layered<ZoneRules>) {
        self.edit_zone(zone, |z| *z = rules);
    }

    pub fn set_target(&self, zone: &str, target: ZoneTarget) {
        self.edit_zone(zone, |z| {
            z.runtime.target = target;
            z.permanent.target = target;
        });
    }

    pub fn zone_layers(&self, zone: &str) -> Layered<ZoneRules> {
        self.zones.borrow().get(zone).cloned().unwrap_or_default()
    }

    pub fn set_service_catalog(&self, services: Vec<ServiceInfo>) {
        *self.services.borrow_mut() = services;
    }

    pub fn set_panic(&self, panic: bool) {
        self.panic.set(panic);
        self.events.emit(FirewallEvent::PanicChanged);
    }

    /// Changes of this layer fail from now on.
    pub fn fail_layer(&self, layer: Option<Layer>) {
        self.failing_layer.set(layer);
    }

    /// The user dismisses the password dialog from now on.
    pub fn cancel_password(&self, cancel: bool) {
        self.cancel_password.set(cancel);
    }

    /// How often a `config.info` method was called.
    pub fn config_info_calls(&self) -> usize {
        self.config_info_calls.get()
    }

    /// How often a `config` reading method was called.
    pub fn config_calls(&self) -> usize {
        self.config_calls.get()
    }

    pub fn set_policy(&self, policy: &str, settings: Layered<Settings>) {
        self.policies
            .borrow_mut()
            .insert(policy.to_owned(), settings);
    }

    pub fn set_permanent_interfaces(&self, zone: &str, interfaces: &[&str]) {
        self.permanent_interfaces.borrow_mut().insert(
            zone.to_owned(),
            interfaces.iter().map(|i| i.to_string()).collect(),
        );
    }

    pub fn log_denied_value(&self) -> String {
        self.log_denied.borrow().clone()
    }

    /// Every change that reached firewalld, in order.
    pub fn changes(&self) -> Vec<(String, ZoneChange)> {
        self.changes.borrow().clone()
    }

    fn edit_zone(&self, zone: &str, edit: impl FnOnce(&mut Layered<ZoneRules>)) {
        edit(self.zones.borrow_mut().entry(zone.to_owned()).or_default());
        self.events.emit(FirewallEvent::ZonesChanged);
    }

    fn rules(&self, zone: &str) -> Result<Layered<ZoneRules>> {
        self.zones
            .borrow()
            .get(zone)
            .cloned()
            .ok_or_else(|| firewall_error("INVALID_ZONE", zone))
    }
}

fn firewall_error(code: &str, detail: &str) -> Error {
    Error::Firewall {
        code: code.to_owned(),
        message: format!("{code}: {detail}"),
    }
}

/// Adds or removes `item` in `list`, the way firewalld refuses no-ops.
fn toggle<T: PartialEq>(list: &mut Vec<T>, item: T, enable: bool, name: &str) -> Result<()> {
    let present = list.contains(&item);
    match (enable, present) {
        (true, true) => Err(firewall_error("ALREADY_ENABLED", name)),
        (false, false) => Err(firewall_error("NOT_ENABLED", name)),
        (true, false) => {
            list.push(item);
            Ok(())
        }
        (false, true) => {
            list.retain(|i| i != &item);
            Ok(())
        }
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

    async fn zones(&self) -> Result<Vec<String>> {
        let mut zones: Vec<String> = self.zones.borrow().keys().cloned().collect();
        zones.sort();
        Ok(zones)
    }

    async fn service_names(&self) -> Result<Vec<String>> {
        Ok(self
            .services
            .borrow()
            .iter()
            .map(|s| s.name.clone())
            .collect())
    }

    async fn zone_rules_runtime(&self, zone: &str) -> Result<ZoneRules> {
        self.config_info_calls.set(self.config_info_calls.get() + 1);
        Ok(self.rules(zone)?.runtime)
    }

    async fn service_info(&self, service: &str) -> Result<ServiceInfo> {
        self.config_info_calls.set(self.config_info_calls.get() + 1);
        self.services
            .borrow()
            .iter()
            .find(|s| s.name == service)
            .cloned()
            .ok_or_else(|| firewall_error("INVALID_SERVICE", service))
    }

    async fn zone_rules_permanent(&self, zone: &str) -> Result<ZoneRules> {
        self.config_calls.set(self.config_calls.get() + 1);
        Ok(self.rules(zone)?.permanent)
    }

    async fn log_denied(&self) -> Result<String> {
        self.config_info_calls.set(self.config_info_calls.get() + 1);
        let value = self.log_denied.borrow().clone();
        Ok(if value.is_empty() {
            "off".to_owned()
        } else {
            value
        })
    }

    async fn zone_settings(&self, zone: &str, layer: Layer) -> Result<Settings> {
        let rules = self.rules(zone)?;
        let (rules, interfaces) = match layer {
            Layer::Runtime => {
                self.config_info_calls.set(self.config_info_calls.get() + 1);
                let interfaces = self
                    .interface_zones
                    .borrow()
                    .iter()
                    .filter(|(_, z)| *z == zone)
                    .map(|(i, _)| i.clone())
                    .collect();
                (rules.runtime, interfaces)
            }
            Layer::Permanent => {
                self.config_calls.set(self.config_calls.get() + 1);
                let interfaces = self
                    .permanent_interfaces
                    .borrow()
                    .get(zone)
                    .cloned()
                    .unwrap_or_default();
                (rules.permanent, interfaces)
            }
        };
        Ok(Settings::from([
            ("services".to_owned(), SettingValue::Items(rules.services)),
            (
                "ports".to_owned(),
                SettingValue::Items(rules.ports.iter().map(|p| p.to_string()).collect()),
            ),
            ("interfaces".to_owned(), SettingValue::Items(interfaces)),
        ]))
    }

    async fn policies(&self) -> Result<Vec<String>> {
        let mut names: Vec<String> = self.policies.borrow().keys().cloned().collect();
        names.sort();
        Ok(names)
    }

    async fn policy_settings(&self, policy: &str, layer: Layer) -> Result<Settings> {
        let policies = self.policies.borrow();
        let settings = policies
            .get(policy)
            .ok_or_else(|| firewall_error("INVALID_POLICY", policy))?;
        Ok(match layer {
            Layer::Runtime => settings.runtime.clone(),
            Layer::Permanent => settings.permanent.clone(),
        })
    }

    /// Like firewalld: LogDenied changes, then a reload drops the runtime-only
    /// configuration and the interfaces NetworkManager does not restore.
    async fn set_log_denied(&self, value: &str) -> Result<()> {
        if self.cancel_password.get() {
            return Err(Error::Cancelled);
        }
        *self.log_denied.borrow_mut() = value.to_owned();
        self.events.emit(FirewallEvent::LogDeniedChanged);
        self.reload().await
    }

    async fn add_service(&self, service: &NewService) -> Result<()> {
        if self.cancel_password.get() {
            return Err(Error::Cancelled);
        }
        let name = service.name.as_str();
        let taken = self.services.borrow().iter().any(|s| s.name == name)
            || self
                .own_services
                .borrow()
                .iter()
                .any(|s| s.name == service.name);
        if taken {
            return Err(firewall_error("NAME_CONFLICT", name));
        }
        self.own_services.borrow_mut().push(service.clone());
        Ok(())
    }

    async fn remove_service(&self, name: &str) -> Result<()> {
        if self.cancel_password.get() {
            return Err(Error::Cancelled);
        }
        let mut own = self.own_services.borrow_mut();
        let before = own.len();
        own.retain(|s| s.name.as_str() != name);
        if own.len() == before {
            return Err(firewall_error("INVALID_SERVICE", name));
        }
        Ok(())
    }

    async fn own_service_names(&self) -> Result<Vec<String>> {
        self.config_calls.set(self.config_calls.get() + 1);
        let own = self.own_services.borrow();
        Ok(own.iter().map(|s| s.name.as_str().to_owned()).collect())
    }

    /// Like firewalld: the runtime becomes the permanent configuration, and
    /// zones can use the services created since.
    async fn reload(&self) -> Result<()> {
        for rules in self.zones.borrow_mut().values_mut() {
            rules.runtime = rules.permanent.clone();
        }
        for settings in self.policies.borrow_mut().values_mut() {
            settings.runtime = settings.permanent.clone();
        }
        {
            let own = self.own_services.borrow();
            let mut loaded = self.loaded_own.borrow_mut();
            let mut services = self.services.borrow_mut();
            services.retain(|s| !loaded.contains(&s.name));
            *loaded = own.iter().map(|s| s.name.as_str().to_owned()).collect();
            services.extend(own.iter().map(|s| ServiceInfo {
                name: s.name.as_str().to_owned(),
                short: Some(s.short.clone()),
                description: Some(s.description.clone()),
                ports: s.ports.clone(),
                protocols: Vec::new(),
            }));
        }
        self.events.emit(FirewallEvent::Reloaded);
        Ok(())
    }

    async fn authorize_all(&self) -> Result<()> {
        if self.cancel_password.get() {
            return Err(Error::Cancelled);
        }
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

    async fn apply_change(&self, zone: &str, change: &ZoneChange) -> Result<()> {
        if self.cancel_password.get() {
            return Err(Error::Cancelled);
        }
        if self.failing_layer.get() == Some(change.layer) {
            return Err(firewall_error("COMMAND_FAILED", "simulated"));
        }
        {
            let mut zones = self.zones.borrow_mut();
            let layers = zones
                .get_mut(zone)
                .ok_or_else(|| firewall_error("INVALID_ZONE", zone))?;
            let rules = match change.layer {
                Layer::Runtime => &mut layers.runtime,
                Layer::Permanent => &mut layers.permanent,
            };
            match &change.item {
                ZoneItem::Service(service) => {
                    toggle(&mut rules.services, service.clone(), change.enable, service)?
                }
                ZoneItem::Port(port) => {
                    toggle(&mut rules.ports, *port, change.enable, &port.to_string())?
                }
                ZoneItem::Rule(rule) => {
                    let rule = rule.to_string();
                    toggle(&mut rules.rich_rules, rule.clone(), change.enable, &rule)?
                }
            }
        }
        self.changes
            .borrow_mut()
            .push((zone.to_owned(), change.clone()));
        self.events.emit(FirewallEvent::ZonesChanged);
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

/// systemd with the given active units.
#[derive(Default)]
pub struct MockSystemd {
    active: RefCell<Vec<String>>,
    descriptions: RefCell<HashMap<String, String>>,
}

impl MockSystemd {
    pub fn with_active(units: &[&str]) -> Self {
        let systemd = Self::default();
        systemd
            .active
            .replace(units.iter().map(|u| (*u).to_owned()).collect());
        systemd
    }

    pub fn describe(&self, unit: &str, description: &str) {
        self.descriptions
            .borrow_mut()
            .insert(unit.to_owned(), description.to_owned());
    }
}

impl SystemdBackend for MockSystemd {
    async fn unit_active(&self, unit: &str) -> Result<bool> {
        Ok(self.active.borrow().iter().any(|u| u == unit))
    }

    async fn unit_description(&self, unit: &str) -> Result<Option<String>> {
        Ok(self.descriptions.borrow().get(unit).cloned())
    }
}
