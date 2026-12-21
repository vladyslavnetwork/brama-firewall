// SPDX-License-Identifier: GPL-3.0-or-later
//! Reads everything the «Overview» shows, within the current access level.

use std::collections::HashMap;

use brama_core::{ConnectionKind, NetConnection, Overview};

use crate::{AuthorityBackend, FirewallBackend, NetworkBackend, Result, SystemdBackend};

/// The bridge of every interface that is a port of one, both by name, as
/// `brama_sys::bridge_ports` reads them.
pub type BridgePorts = HashMap<String, String>;

/// Fills in what NetworkManager does not know: the bridge of a port, and the
/// zone firewalld applies. Every screen gets the zones from here.
pub(crate) async fn apply_firewall_zones<F: FirewallBackend>(
    firewall: &F,
    bridges: &BridgePorts,
    connections: impl IntoIterator<Item = &mut NetConnection>,
) -> Result<()> {
    for connection in connections {
        let Some(interface) = &connection.interface else {
            continue;
        };
        connection.bridge = bridges.get(interface).cloned();
        // The zone of a port is ignored: its packets come in on the bridge.
        let filtered = connection.bridge.as_ref().unwrap_or(interface);
        connection.effective_zone = firewall.zone_of_interface(filtered).await?;
    }
    Ok(())
}

/// Full re-read of the overview state.
///
/// Calls above `info` (here: the services of the primary zone) are made only
/// when the non-interactive polkit check done at the start of this read
/// allows them, so reading never shows a password dialog.
///
/// `ufw_conf` is the content of [`brama_core::ufw::UFW_CONF`], `None` when
/// there is no such file.
pub async fn load_overview<F, N, A, S>(
    firewall: &F,
    network: &N,
    authority: &A,
    systemd: &S,
    bridges: &BridgePorts,
    ufw_conf: Option<&str>,
) -> Result<Overview>
where
    F: FirewallBackend,
    N: NetworkBackend,
    A: AuthorityBackend,
    S: SystemdBackend,
{
    let access = authority.access_level().await?;
    let panic = firewall.query_panic().await?;
    let default_zone = Some(firewall.default_zone().await?).filter(|z| !z.is_empty());

    let mut primary = network.primary_connection().await?;
    let primary_uuid = primary.as_ref().map(|c| c.uuid.clone());
    let mut others: Vec<_> = network
        .active_connections()
        .await?
        .into_iter()
        .filter(|c| Some(&c.uuid) != primary_uuid.as_ref())
        // Loopback never meets another host; a zone choice means nothing there.
        .filter(|c| c.kind != ConnectionKind::Loopback)
        .collect();

    apply_firewall_zones(firewall, bridges, primary.iter_mut().chain(&mut others)).await?;

    let primary_zone = primary.as_ref().and_then(|c| c.effective_zone.clone());
    let allowed = match primary_zone {
        Some(zone) if access.can_read_runtime() => {
            Some(firewall.zone_rules_runtime(&zone).await?.allowed())
        }
        _ => None,
    };

    let ufw_active = brama_core::ufw::ufw_active(
        systemd.unit_active(brama_core::ufw::UFW_UNIT).await?,
        ufw_conf,
    );

    Ok(Overview {
        access,
        panic,
        default_zone,
        primary,
        others,
        allowed,
        ufw_active,
    })
}

/// The active connections as the background process compares them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveNetworks {
    /// Every active connection, with the zone firewalld applies.
    pub connections: Vec<NetConnection>,
    pub default_zone: Option<String>,
}

/// Reads the active connections and the zones firewalld applies to them.
/// Only `info` methods of firewalld and NetworkManager properties: it never
/// needs a password, so the background process may call it.
pub async fn load_connections<F, N>(
    firewall: &F,
    network: &N,
    bridges: &BridgePorts,
) -> Result<ActiveNetworks>
where
    F: FirewallBackend,
    N: NetworkBackend,
{
    let default_zone = Some(firewall.default_zone().await?).filter(|z| !z.is_empty());
    let mut connections = network.active_connections().await?;
    apply_firewall_zones(firewall, bridges, &mut connections).await?;
    Ok(ActiveNetworks {
        connections,
        default_zone,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockAuthority, MockFirewall, MockNetwork, MockSystemd};
    use brama_core::{AccessLevel, Allowed, NetConnection, ZoneOrigin, ZoneTarget, zone_users};
    use futures_executor::block_on;

    fn eth(uuid: &str, interface: &str, zone: Option<&str>) -> NetConnection {
        NetConnection {
            uuid: uuid.into(),
            name: uuid.into(),
            kind: ConnectionKind::Ethernet,
            interface: Some(interface.into()),
            bridge: None,
            configured_zone: zone.map(Into::into),
            effective_zone: None,
            external: false,
            shared: false,
            activated: true,
        }
    }

    fn setup() -> (MockFirewall, MockNetwork) {
        let firewall = MockFirewall::default();
        firewall.set_default_zone("public");
        firewall.set_interface_zone("eth0", "home");
        firewall.set_interface_zone("wg0", "work");
        firewall.set_services("home", &["ssh", "mdns", "samba-client"]);
        let network = MockNetwork::default();
        network.set_connections(
            Some("a"),
            vec![
                eth("a", "eth0", Some("home")),
                eth("b", "wg0", Some("work")),
                NetConnection {
                    kind: ConnectionKind::Loopback,
                    ..eth("lo", "lo", None)
                },
            ],
        );
        (firewall, network)
    }

    #[test]
    fn background_reads_info_only() {
        let (firewall, network) = setup();
        let state =
            block_on(load_connections(&firewall, &network, &BridgePorts::new())).expect("loads");
        assert_eq!(state.default_zone.as_deref(), Some("public"));
        let zones: Vec<_> = state
            .connections
            .iter()
            .map(|c| (c.uuid.as_str(), c.effective_zone.as_deref()))
            .collect();
        assert_eq!(
            zones,
            vec![("a", Some("home")), ("b", Some("work")), ("lo", None)]
        );
        assert_eq!(firewall.config_info_calls(), 0, "no config.info call");
    }

    /// LXD's bridge is bound to `trusted` in firewalld and a virtual machine
    /// is plugged into it; NetworkManager only shows both. «Overview» and
    /// «Zones» read the same zone for each connection.
    #[test]
    fn bridge_bound_in_firewalld() {
        let (firewall, network) = setup();
        firewall.set_interface_zone("br0", "trusted");
        // Has no effect on a port.
        firewall.set_interface_zone("tap0", "work");
        let external = |interface: &str| NetConnection {
            kind: ConnectionKind::Bridge,
            external: true,
            ..eth(interface, interface, None)
        };
        network.set_connections(
            Some("a"),
            vec![
                eth("a", "eth0", Some("home")),
                external("br0"),
                external("tap0"),
            ],
        );
        let bridges = BridgePorts::from([("tap0".to_owned(), "br0".to_owned())]);
        let authority = MockAuthority::server_policy();
        let o = block_on(load_overview(
            &firewall,
            &network,
            &authority,
            &MockSystemd::default(),
            &bridges,
            None,
        ))
        .expect("loads");
        let zones = block_on(crate::load_zone(
            &firewall, &network, &authority, &bridges, "trusted",
        ))
        .expect("loads");

        let expected = [
            ("a", "home", ZoneOrigin::NetworkManager),
            ("br0", "trusted", ZoneOrigin::Firewalld),
            ("tap0", "trusted", ZoneOrigin::BridgePort("br0".into())),
        ];
        for (uuid, zone, origin) in expected {
            let wanted = Some((zone.to_owned(), origin));
            let overview = o.connection(uuid).expect("in the overview");
            assert_eq!(overview.zone(Some("public")), wanted, "{uuid}");
            let listed = zones.connections.iter().find(|c| c.uuid == uuid);
            assert_eq!(listed, Some(overview), "{uuid}: both screens agree");
        }
        let users: Vec<_> = zone_users(&zones.connections, "trusted", Some("public"))
            .into_iter()
            .map(|u| u.name)
            .collect();
        assert_eq!(users, ["br0", "tap0"]);
        assert!(zone_users(&zones.connections, "public", Some("public")).is_empty());
        // Neither is a network of the user's: no warning.
        assert!(o.warnings().is_empty());
    }

    #[test]
    fn locked_reads_no_zone_contents() {
        let (firewall, network) = setup();
        let authority = MockAuthority::server_policy();
        let o = block_on(load_overview(
            &firewall,
            &network,
            &authority,
            &MockSystemd::default(),
            &BridgePorts::new(),
            None,
        ))
        .expect("loads");
        assert_eq!(o.access, AccessLevel::Locked);
        assert_eq!(o.allowed, None);
        assert_eq!(
            firewall.config_info_calls(),
            0,
            "no config.info call when locked"
        );
        assert_eq!(o.primary.as_ref().map(|c| c.uuid.as_str()), Some("a"));
        assert_eq!(o.primary_zone(), Some("home"));
        assert_eq!(o.others.len(), 1, "loopback is not listed");
        assert_eq!(o.others[0].effective_zone.as_deref(), Some("work"));
        assert_eq!(o.default_zone.as_deref(), Some("public"));
    }

    #[test]
    fn desktop_policy_reads_runtime() {
        let (firewall, network) = setup();
        let authority = MockAuthority::desktop_policy();
        let o = block_on(load_overview(
            &firewall,
            &network,
            &authority,
            &MockSystemd::default(),
            &BridgePorts::new(),
            None,
        ))
        .expect("loads");
        assert_eq!(o.access, AccessLevel::RuntimeReadable);
        assert_eq!(o.allowed, Some(Allowed::Services(3)));
        assert!(block_on(authority.desktop_policy()).expect("checks"));
    }

    #[test]
    fn unlocked_then_expired() {
        let (firewall, network) = setup();
        let authority = MockAuthority::server_policy();
        authority.unlock();
        assert!(!block_on(authority.desktop_policy()).expect("checks"));
        let o = block_on(load_overview(
            &firewall,
            &network,
            &authority,
            &MockSystemd::default(),
            &BridgePorts::new(),
            None,
        ))
        .expect("loads");
        assert_eq!(o.access, AccessLevel::Unlocked);
        assert_eq!(o.allowed, Some(Allowed::Services(3)));

        authority.expire();
        let calls = firewall.config_info_calls();
        let o = block_on(load_overview(
            &firewall,
            &network,
            &authority,
            &MockSystemd::default(),
            &BridgePorts::new(),
            None,
        ))
        .expect("loads");
        assert_eq!(o.access, AccessLevel::Locked);
        assert_eq!(o.allowed, None);
        assert_eq!(firewall.config_info_calls(), calls);
    }

    #[test]
    fn accept_zone_allows_everything() {
        let (firewall, network) = setup();
        firewall.set_target("home", ZoneTarget::Accept);
        let o = block_on(load_overview(
            &firewall,
            &network,
            &MockAuthority::desktop_policy(),
            &MockSystemd::default(),
            &BridgePorts::new(),
            None,
        ))
        .expect("loads");
        assert_eq!(o.allowed, Some(Allowed::Everything));

        firewall.set_target("home", ZoneTarget::Drop);
        let o = block_on(load_overview(
            &firewall,
            &network,
            &MockAuthority::desktop_policy(),
            &MockSystemd::default(),
            &BridgePorts::new(),
            None,
        ))
        .expect("loads");
        assert_eq!(o.allowed, Some(Allowed::Services(3)));
    }

    #[test]
    fn panic_and_no_network() {
        let firewall = MockFirewall::default();
        firewall.set_panic(true);
        let network = MockNetwork::default();
        let o = block_on(load_overview(
            &firewall,
            &network,
            &MockAuthority::desktop_policy(),
            &MockSystemd::default(),
            &BridgePorts::new(),
            None,
        ))
        .expect("loads");
        assert!(o.panic);
        assert_eq!(o.primary, None);
        assert_eq!(o.allowed, None);
        assert_eq!(o.default_zone, None);
    }

    #[test]
    fn set_zone_goes_to_network_manager() {
        let (_, network) = setup();
        block_on(network.set_zone("a", "public")).expect("sets");
        assert_eq!(network.zone_writes(), vec![("a".into(), "public".into())]);
        assert!(block_on(network.set_zone("nope", "home")).is_err());
    }

    #[test]
    fn ufw_next_to_firewalld() {
        let (firewall, network) = setup();
        let authority = MockAuthority::server_policy();
        let read = |systemd: &MockSystemd, conf: Option<&str>| {
            block_on(load_overview(
                &firewall,
                &network,
                &authority,
                systemd,
                &BridgePorts::new(),
                conf,
            ))
            .expect("loads")
            .ufw_active
        };
        let running = MockSystemd::with_active(&["ufw.service"]);
        assert!(read(&running, Some("ENABLED=yes\n")));
        // Ubuntu's default: the oneshot unit is active, ufw itself is off.
        assert!(!read(&running, Some("ENABLED=no\n")));
        assert!(!read(&MockSystemd::default(), Some("ENABLED=yes\n")));
        assert!(!read(&running, None));
    }
}
