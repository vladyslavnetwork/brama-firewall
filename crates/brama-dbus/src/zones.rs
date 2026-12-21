// SPDX-License-Identifier: GPL-3.0-or-later
//! Reads everything the «Zones» screen shows for one zone, within the
//! current access level.

use std::collections::HashMap;

use brama_core::{AccessLevel, COMMON_SERVICES, NetConnection, ZoneView};

use crate::firewall::ServiceInfo;
use crate::overview::{BridgePorts, apply_firewall_zones};
use crate::{AuthorityBackend, Error, FirewallBackend, NetworkBackend, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneData {
    pub access: AccessLevel,
    pub default_zone: Option<String>,
    /// All zones firewalld knows.
    pub zones: Vec<String>,
    /// Active connections, with the zone firewalld applies to each.
    pub connections: Vec<NetConnection>,
    /// `None` at the Locked level; its `permanent` is `None` below Unlocked.
    pub view: Option<ZoneView>,
    /// Descriptions and ports of the services shown, when readable.
    pub services: HashMap<String, ServiceInfo>,
}

/// Full re-read for the zone `zone`. Like the overview, it checks the access
/// level first and never calls a method above it, so reading never shows a
/// password dialog.
pub async fn load_zone<F, N, A>(
    firewall: &F,
    network: &N,
    authority: &A,
    bridges: &BridgePorts,
    zone: &str,
) -> Result<ZoneData>
where
    F: FirewallBackend,
    N: NetworkBackend,
    A: AuthorityBackend,
{
    let access = authority.access_level().await?;
    let default_zone = Some(firewall.default_zone().await?).filter(|z| !z.is_empty());
    let zones = firewall.zones().await?;
    let mut connections = network.active_connections().await?;
    apply_firewall_zones(firewall, bridges, &mut connections).await?;

    let mut view = None;
    let mut services = HashMap::new();
    if access.can_read_runtime() {
        let runtime = firewall.zone_rules_runtime(zone).await?;
        let permanent = if access.can_read_permanent() {
            Some(firewall.zone_rules_permanent(zone).await?)
        } else {
            None
        };
        let zone_view = ZoneView { runtime, permanent };

        let mut names: Vec<String> = zone_view.services().into_iter().map(|(s, _)| s).collect();
        for rules in std::iter::once(&zone_view.runtime).chain(&zone_view.permanent) {
            for name in rules.named_services() {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        for common in COMMON_SERVICES {
            if !names.iter().any(|n| n == common) {
                names.push(common.to_owned());
            }
        }
        let infos =
            futures_util::future::join_all(names.iter().map(|n| firewall.service_info(n))).await;
        for (name, info) in names.into_iter().zip(infos) {
            match info {
                Ok(info) => {
                    services.insert(name, info);
                }
                // Not installed on this system (a common service) or removed meanwhile.
                Err(Error::Firewall { code, .. }) if code == "INVALID_SERVICE" => {}
                Err(err) => return Err(err),
            }
        }
        view = Some(zone_view);
    }

    Ok(ZoneData {
        access,
        default_zone,
        zones,
        connections,
        view,
        services,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockAuthority, MockFirewall, MockNetwork};
    use brama_core::{LayerState, Layered, Presence, ZoneRules};
    use futures_executor::block_on;

    fn firewall() -> MockFirewall {
        let firewall = MockFirewall::default();
        firewall.set_default_zone("public");
        firewall.set_zone(
            "public",
            Layered {
                runtime: ZoneRules {
                    services: vec!["ssh".into(), "http".into()],
                    ..ZoneRules::default()
                },
                permanent: ZoneRules {
                    services: vec!["ssh".into()],
                    ..ZoneRules::default()
                },
            },
        );
        firewall.set_services("home", &["ssh"]);
        firewall.set_service_catalog(vec![ServiceInfo {
            name: "ssh".into(),
            short: Some("SSH".into()),
            description: None,
            ports: Vec::new(),
            protocols: Vec::new(),
        }]);
        firewall
    }

    fn load(firewall: &MockFirewall, authority: &MockAuthority) -> ZoneData {
        block_on(load_zone(
            firewall,
            &MockNetwork::default(),
            authority,
            &BridgePorts::new(),
            "public",
        ))
        .expect("loads")
    }

    #[test]
    fn locked_reads_only_info() {
        let fw = firewall();
        let data = load(&fw, &MockAuthority::server_policy());
        assert_eq!(data.access, AccessLevel::Locked);
        assert!(data.view.is_none());
        assert!(data.services.is_empty());
        assert_eq!(data.zones, vec!["home", "public"]);
        assert_eq!(data.default_zone.as_deref(), Some("public"));
        assert_eq!(fw.config_info_calls(), 0);
        assert_eq!(fw.config_calls(), 0);
    }

    #[test]
    fn desktop_policy_reads_runtime_only() {
        let fw = firewall();
        let data = load(&fw, &MockAuthority::desktop_policy());
        let view = data.view.expect("runtime readable");
        assert_eq!(view.permanent, None);
        assert_eq!(view.service("http"), Some(Presence::Unknown));
        assert_eq!(fw.config_calls(), 0, "no config call below Unlocked");
        assert!(data.services.contains_key("ssh"));
        assert!(
            !data.services.contains_key("kdeconnect"),
            "unknown services are skipped"
        );
    }

    #[test]
    fn unlocked_compares_layers() {
        let fw = firewall();
        let authority = MockAuthority::server_policy();
        authority.unlock();
        let data = load(&fw, &authority);
        let view = data.view.expect("readable");
        assert_eq!(
            view.service("http"),
            Some(Presence::Known(LayerState::RuntimeOnly))
        );
        assert_eq!(view.service("ssh"), Some(Presence::Known(LayerState::Both)));
        assert_eq!(fw.config_calls(), 1);
    }
}
