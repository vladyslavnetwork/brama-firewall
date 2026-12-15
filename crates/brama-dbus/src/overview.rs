// SPDX-License-Identifier: GPL-3.0-or-later
//! Reads everything the «Overview» shows, within the current access level.

use brama_core::{ConnectionKind, Overview};

use crate::{AuthorityBackend, FirewallBackend, NetworkBackend, Result};

/// Full re-read of the overview state.
///
/// Calls above `info` (here: the services of the primary zone) are made only
/// when the non-interactive polkit check done at the start of this read
/// allows them, so reading never shows a password dialog.
pub async fn load_overview<F, N, A>(firewall: &F, network: &N, authority: &A) -> Result<Overview>
where
    F: FirewallBackend,
    N: NetworkBackend,
    A: AuthorityBackend,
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

    for connection in primary.iter_mut().chain(others.iter_mut()) {
        if let Some(interface) = &connection.interface {
            connection.effective_zone = firewall.zone_of_interface(interface).await?;
        }
    }

    let primary_zone = primary.as_ref().and_then(|c| c.effective_zone.clone());
    let allowed_services = match primary_zone {
        Some(zone) if access.can_read_runtime() => Some(firewall.zone_services(&zone).await?.len()),
        _ => None,
    };

    Ok(Overview {
        access,
        panic,
        default_zone,
        primary,
        others,
        allowed_services,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockAuthority, MockFirewall, MockNetwork};
    use brama_core::{AccessLevel, NetConnection};
    use futures_executor::block_on;

    fn eth(uuid: &str, interface: &str, zone: Option<&str>) -> NetConnection {
        NetConnection {
            uuid: uuid.into(),
            name: uuid.into(),
            kind: ConnectionKind::Ethernet,
            interface: Some(interface.into()),
            configured_zone: zone.map(Into::into),
            effective_zone: None,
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
    fn locked_reads_no_zone_contents() {
        let (firewall, network) = setup();
        let authority = MockAuthority::server_policy();
        let o = block_on(load_overview(&firewall, &network, &authority)).expect("loads");
        assert_eq!(o.access, AccessLevel::Locked);
        assert_eq!(o.allowed_services, None);
        assert_eq!(
            firewall.zone_services_calls(),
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
        let o = block_on(load_overview(&firewall, &network, &authority)).expect("loads");
        assert_eq!(o.access, AccessLevel::RuntimeReadable);
        assert_eq!(o.allowed_services, Some(3));
        assert!(block_on(authority.desktop_policy()).expect("checks"));
    }

    #[test]
    fn unlocked_then_expired() {
        let (firewall, network) = setup();
        let authority = MockAuthority::server_policy();
        authority.unlock();
        assert!(!block_on(authority.desktop_policy()).expect("checks"));
        let o = block_on(load_overview(&firewall, &network, &authority)).expect("loads");
        assert_eq!(o.access, AccessLevel::Unlocked);
        assert_eq!(o.allowed_services, Some(3));

        authority.expire();
        let calls = firewall.zone_services_calls();
        let o = block_on(load_overview(&firewall, &network, &authority)).expect("loads");
        assert_eq!(o.access, AccessLevel::Locked);
        assert_eq!(o.allowed_services, None);
        assert_eq!(firewall.zone_services_calls(), calls);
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
        ))
        .expect("loads");
        assert!(o.panic);
        assert_eq!(o.primary, None);
        assert_eq!(o.allowed_services, None);
        assert_eq!(o.default_zone, None);
    }

    #[test]
    fn set_zone_goes_to_network_manager() {
        let (_, network) = setup();
        block_on(network.set_zone("a", "public")).expect("sets");
        assert_eq!(network.zone_writes(), vec![("a".into(), "public".into())]);
        assert!(block_on(network.set_zone("nope", "home")).is_err());
    }
}
