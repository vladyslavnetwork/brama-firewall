// SPDX-License-Identifier: GPL-3.0-or-later
//! What the «Listeners» screen needs from firewalld: the zone of each
//! interface and, when the access level allows, the runtime rules of the
//! active zones and the ports of their services.

use std::collections::HashMap;
use std::sync::Mutex;

use brama_core::{AccessLevel, FirewallState, ServicePorts, ZoneRules};

use crate::{AuthorityBackend, Error, FirewallBackend, Result};

/// Ports of services, kept for the session: service definitions change
/// only with a reload of firewalld, so the cache is cleared on `Reloaded`.
#[derive(Debug, Default)]
pub struct ServiceCache {
    services: Mutex<HashMap<String, ServicePorts>>,
    own: Mutex<Option<Vec<String>>>,
}

impl ServiceCache {
    pub fn clear(&self) {
        if let Ok(mut services) = self.services.lock() {
            services.clear();
        }
        if let Ok(mut own) = self.own.lock() {
            *own = None;
        }
    }

    pub(crate) fn own(&self) -> Option<Vec<String>> {
        self.own.lock().ok()?.clone()
    }

    pub(crate) fn set_own(&self, names: Vec<String>) {
        if let Ok(mut own) = self.own.lock() {
            *own = Some(names);
        }
    }

    fn get(&self, name: &str) -> Option<ServicePorts> {
        self.services.lock().ok()?.get(name).cloned()
    }

    fn insert(&self, name: String, ports: ServicePorts) {
        if let Ok(mut services) = self.services.lock() {
            services.insert(name, ports);
        }
    }
}

/// Reads the firewall state within the current access level: below
/// RuntimeReadable only `info` methods, so rules stay `None` and no
/// password dialog can appear.
pub async fn load_firewall_state<F, A>(
    firewall: &F,
    authority: &A,
    cache: &ServiceCache,
) -> Result<(AccessLevel, FirewallState)>
where
    F: FirewallBackend,
    A: AuthorityBackend,
{
    let access = authority.access_level().await?;
    let default_zone = Some(firewall.default_zone().await?).filter(|z| !z.is_empty());
    let active = firewall.active_zones().await?;
    let panic = firewall.query_panic().await?;

    let mut interface_zones = HashMap::new();
    for (zone, members) in &active {
        for interface in &members.interfaces {
            interface_zones.insert(interface.clone(), zone.clone());
        }
    }

    let mut zones = None;
    let mut services = HashMap::new();
    if access.can_read_runtime() {
        let mut names: Vec<String> = active.keys().cloned().collect();
        names.extend(default_zone.clone());
        names.sort();
        names.dedup();
        let mut rules = HashMap::new();
        for name in names {
            let zone = firewall.zone_rules_runtime(&name).await?;
            rules.insert(name, zone);
        }

        let mut wanted: Vec<String> = rules.values().flat_map(ZoneRules::named_services).collect();
        wanted.sort();
        wanted.dedup();
        for name in wanted {
            if let Some(ports) = cache.get(&name) {
                services.insert(name, ports);
                continue;
            }
            match firewall.service_info(&name).await {
                Ok(info) => {
                    let ports = ServicePorts {
                        ports: info.ports,
                        protocols: info.protocols,
                    };
                    cache.insert(name.clone(), ports.clone());
                    services.insert(name, ports);
                }
                // A service the zone names but firewalld does not know: its
                // ports stay unknown and the verdict says so.
                Err(Error::Firewall { code, .. }) if code == "INVALID_SERVICE" => {}
                Err(err) => return Err(err),
            }
        }
        zones = Some(rules);
    }

    Ok((
        access,
        FirewallState {
            default_zone,
            interface_zones,
            zones,
            services,
            panic,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::ServiceInfo;
    use crate::mock::{MockAuthority, MockFirewall};
    use brama_core::{Port, Protocol};
    use futures_executor::block_on;

    fn firewall() -> MockFirewall {
        let firewall = MockFirewall::default();
        firewall.set_default_zone("public");
        firewall.set_interface_zone("enp5s0", "home");
        firewall.set_services("home", &["ssh"]);
        firewall.set_services("public", &["ssh", "dhcpv6-client"]);
        firewall.set_service_catalog(vec![ServiceInfo {
            name: "ssh".into(),
            short: None,
            description: None,
            ports: vec![Port::parse("22", Protocol::Tcp).expect("port")],
            protocols: Vec::new(),
        }]);
        firewall
    }

    #[test]
    fn locked_reads_only_info() {
        let fw = firewall();
        let cache = ServiceCache::default();
        let (access, state) = block_on(load_firewall_state(
            &fw,
            &MockAuthority::server_policy(),
            &cache,
        ))
        .expect("loads");
        assert_eq!(access, AccessLevel::Locked);
        assert_eq!(state.zones, None);
        assert_eq!(
            state.interface_zones.get("enp5s0").map(String::as_str),
            Some("home")
        );
        assert_eq!(state.default_zone.as_deref(), Some("public"));
        assert_eq!(fw.config_info_calls(), 0);
        assert_eq!(fw.config_calls(), 0);
    }

    #[test]
    fn readable_rules_of_active_and_default_zones() {
        let fw = firewall();
        let cache = ServiceCache::default();
        let authority = MockAuthority::desktop_policy();
        let (access, state) =
            block_on(load_firewall_state(&fw, &authority, &cache)).expect("loads");
        assert_eq!(access, AccessLevel::RuntimeReadable);
        let zones = state.zones.expect("rules readable");
        let mut names: Vec<_> = zones.keys().cloned().collect();
        names.sort();
        assert_eq!(names, ["home", "public"]);
        // dhcpv6-client is not in the catalog: unknown, not an error.
        assert_eq!(state.services.keys().collect::<Vec<_>>(), ["ssh"]);
        assert_eq!(fw.config_calls(), 0);

        // Cached for the next read: one service_info call fewer.
        let calls = fw.config_info_calls();
        block_on(load_firewall_state(&fw, &authority, &cache)).expect("loads");
        // Two zones and the unknown dhcpv6-client again; ssh from the cache.
        assert_eq!(fw.config_info_calls() - calls, 3);
        cache.clear();
        let calls = fw.config_info_calls();
        block_on(load_firewall_state(&fw, &authority, &cache)).expect("loads");
        assert_eq!(fw.config_info_calls() - calls, 4);
    }
}
