// SPDX-License-Identifier: GPL-3.0-or-later
//! LogDenied: what changing it costs. firewalld reloads on every change, so
//! the runtime-only configuration is lost (docs/recon.md §9.1); the user
//! sees the list before anything changes.

use std::collections::HashMap;

use brama_core::{
    Layer, RuleOwner, RuntimeOnly, SettingValue, Settings, lost_interfaces, runtime_only,
};

use crate::firewall::FirewallBackend;
use crate::network::NetworkBackend;
use crate::{Error, Result};

/// The values firewalld accepts, in the order offered.
pub const LOG_DENIED_VALUES: [&str; 5] = ["off", "unicast", "broadcast", "multicast", "all"];

/// Everything a reload would remove: runtime-only items of zones and
/// policies, and interfaces that would leave their zone. Reads the
/// permanent configuration: only at the Unlocked level.
pub async fn runtime_only_rules<F, N>(firewall: &F, network: &N) -> Result<Vec<RuntimeOnly>>
where
    F: FirewallBackend,
    N: NetworkBackend,
{
    let default_zone = firewall.default_zone().await?;
    // The zone NetworkManager gives each of its interfaces back.
    let nm_zones: HashMap<String, String> = network
        .active_connections()
        .await?
        .into_iter()
        .filter_map(|connection| {
            let interface = connection.interface?;
            let zone = connection
                .configured_zone
                .unwrap_or_else(|| default_zone.clone());
            Some((interface, zone))
        })
        .collect();

    let mut lost = Vec::new();
    for zone in firewall.zones().await? {
        let runtime = firewall.zone_settings(&zone, Layer::Runtime).await?;
        let permanent = permanent_or_empty(firewall.zone_settings(&zone, Layer::Permanent).await)?;
        let owner = RuleOwner::Zone(zone.clone());
        lost.extend(runtime_only(&owner, &runtime, &permanent));
        lost.extend(lost_interfaces(
            &zone,
            &items(&runtime, "interfaces"),
            &items(&permanent, "interfaces"),
            &nm_zones,
        ));
    }
    for policy in firewall.policies().await? {
        let runtime = firewall.policy_settings(&policy, Layer::Runtime).await?;
        let permanent =
            permanent_or_empty(firewall.policy_settings(&policy, Layer::Permanent).await)?;
        lost.extend(runtime_only(
            &RuleOwner::Policy(policy),
            &runtime,
            &permanent,
        ));
    }
    lost.sort();
    Ok(lost)
}

/// A zone or policy that exists only at runtime has no permanent settings.
fn permanent_or_empty(settings: Result<Settings>) -> Result<Settings> {
    match settings {
        Err(Error::Firewall { code, .. }) if code == "INVALID_ZONE" || code == "INVALID_POLICY" => {
            Ok(Settings::new())
        }
        other => other,
    }
}

fn items(settings: &Settings, key: &str) -> Vec<String> {
    match settings.get(key) {
        Some(SettingValue::Items(items)) => items.clone(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockFirewall, MockNetwork};
    use brama_core::{ConnectionKind, Layered, NetConnection, Port, Protocol, ZoneRules};
    use futures_executor::block_on;

    fn connection(interface: &str, zone: Option<&str>) -> NetConnection {
        NetConnection {
            uuid: interface.into(),
            name: interface.into(),
            kind: ConnectionKind::Ethernet,
            interface: Some(interface.into()),
            bridge: None,
            configured_zone: zone.map(str::to_owned),
            effective_zone: None,
            external: false,
            shared: false,
            activated: true,
        }
    }

    fn setup() -> (MockFirewall, MockNetwork) {
        let firewall = MockFirewall::default();
        firewall.set_default_zone("public");
        let public = ZoneRules {
            services: vec!["ssh".into()],
            ..ZoneRules::default()
        };
        let mut runtime = public.clone();
        runtime.ports.push(Port {
            start: 7777,
            end: 7777,
            protocol: Protocol::Tcp,
        });
        firewall.set_zone(
            "public",
            Layered {
                runtime,
                permanent: public,
            },
        );
        firewall.set_zone("home", Layered::default());
        firewall.set_zone("trusted", Layered::default());
        firewall.set_interface_zone("enp5s0", "public");
        firewall.set_interface_zone("wlan0", "public");
        firewall.set_interface_zone("dummy7", "trusted");
        firewall.set_interface_zone("lxdbr0", "trusted");
        firewall.set_permanent_interfaces("trusted", &["lxdbr0"]);
        firewall.set_policy(
            "allow-host-ipv6",
            Layered {
                runtime: Settings::from([(
                    "rich_rules".to_owned(),
                    SettingValue::Items(vec!["rule a".into(), "rule b".into()]),
                )]),
                permanent: Settings::from([(
                    "rich_rules".to_owned(),
                    SettingValue::Items(vec!["rule a".into()]),
                )]),
            },
        );
        let network = MockNetwork::default();
        network.set_connections(
            None,
            vec![
                connection("enp5s0", None),
                connection("wlan0", Some("home")),
            ],
        );
        (firewall, network)
    }

    #[test]
    fn lists_what_a_reload_removes() {
        let (firewall, network) = setup();
        let lost = block_on(runtime_only_rules(&firewall, &network)).expect("read");
        let seen: Vec<(RuleOwner, &str, &str)> = lost
            .iter()
            .map(|l| (l.owner.clone(), l.key.as_str(), l.item.as_str()))
            .collect();
        let zone = |z: &str| RuleOwner::Zone(z.into());
        assert_eq!(
            seen,
            [
                (zone("public"), "interfaces", "wlan0"),
                (zone("public"), "ports", "7777/tcp"),
                (zone("trusted"), "interfaces", "dummy7"),
                (
                    RuleOwner::Policy("allow-host-ipv6".into()),
                    "rich_rules",
                    "rule b"
                ),
            ]
        );
        // wlan0 goes back to the zone of its connection.
        assert_eq!(lost[0].permanent.as_deref(), Some("home"));
    }

    #[test]
    fn nothing_after_the_change() {
        let (firewall, network) = setup();
        block_on(firewall.set_log_denied("unicast")).expect("set");
        assert_eq!(firewall.log_denied_value(), "unicast");
        let lost = block_on(runtime_only_rules(&firewall, &network)).expect("read");
        // The mock keeps runtime interface bindings; only they are left.
        assert!(lost.iter().all(|l| l.key == "interfaces"), "{lost:?}");
    }
}
