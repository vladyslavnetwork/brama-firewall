// SPDX-License-Identifier: GPL-3.0-or-later
//! Model of the «Zones» screen beyond the rules themselves.

use crate::network::{ConnectionKind, NetConnection, ZoneOrigin};
use crate::zone_choice::ZoneChoice;

/// Services offered with a switch in every editable zone, even when off.
pub const COMMON_SERVICES: [&str; 10] = [
    "ssh",
    "mdns",
    "samba-client",
    "dhcpv6-client",
    "kdeconnect",
    "http",
    "https",
    "cockpit",
    "ipp",
    "ipp-client",
];

/// Zone picked at the top of the screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneSelection {
    Choice(ZoneChoice),
    /// A zone of the «Others» list: read-only for now.
    Other(String),
}

impl ZoneSelection {
    pub fn from_zone(zone: &str) -> Self {
        match ZoneChoice::from_zone(zone) {
            Some(choice) => Self::Choice(choice),
            None => Self::Other(zone.to_owned()),
        }
    }

    pub fn zone(&self) -> &str {
        match self {
            Self::Choice(choice) => choice.zone(),
            Self::Other(zone) => zone,
        }
    }

    pub fn editable(&self) -> bool {
        matches!(self, Self::Choice(_))
    }
}

/// Zones of the «Others» list: all but Home, Work and Public, sorted.
pub fn other_zones(all: &[String]) -> Vec<String> {
    let mut others: Vec<_> = all
        .iter()
        .filter(|zone| ZoneChoice::from_zone(zone).is_none())
        .cloned()
        .collect();
    others.sort();
    others.dedup();
    others
}

/// A connection that uses a zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneUser {
    pub name: String,
    /// A network of the user's, not one that other programs set up.
    pub users: bool,
    pub origin: ZoneOrigin,
}

/// Active connections filtered by `zone`: the zone firewalld applies, not
/// the one NetworkManager is set to.
pub fn zone_users(
    connections: &[NetConnection],
    zone: &str,
    default_zone: Option<&str>,
) -> Vec<ZoneUser> {
    connections
        .iter()
        .filter(|c| c.kind != ConnectionKind::Loopback)
        .filter_map(|c| {
            let (used, origin) = c.zone(default_zone)?;
            (used == zone).then(|| ZoneUser {
                name: c.name.clone(),
                users: c.is_users(),
                origin,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::connection;

    #[test]
    fn selection() {
        assert_eq!(
            ZoneSelection::from_zone("home"),
            ZoneSelection::Choice(ZoneChoice::Home)
        );
        let trusted = ZoneSelection::from_zone("trusted");
        assert_eq!(trusted, ZoneSelection::Other("trusted".into()));
        assert_eq!(trusted.zone(), "trusted");
        assert!(!trusted.editable());
        assert!(ZoneSelection::Choice(ZoneChoice::Public).editable());
    }

    #[test]
    fn others_exclude_the_three_choices() {
        let all: Vec<String> = ["work", "trusted", "block", "home", "public", "dmz", "block"]
            .iter()
            .map(|z| (*z).to_owned())
            .collect();
        assert_eq!(other_zones(&all), vec!["block", "dmz", "trusted"]);
    }

    #[test]
    fn users_of_a_zone() {
        let mut lo = connection("lo", Some("lo"), None, None);
        lo.kind = ConnectionKind::Loopback;
        let connections = vec![
            connection("a", Some("eth0"), Some("home"), Some("home")),
            connection("b", Some("wlan0"), None, Some("public")),
            connection("c", Some("wg0"), Some("public"), Some("public")),
            lo,
        ];
        assert_eq!(
            zone_users(&connections, "public", Some("public")),
            vec![
                ZoneUser {
                    name: "Connection b".into(),
                    users: true,
                    origin: ZoneOrigin::DefaultZone
                },
                ZoneUser {
                    name: "Connection c".into(),
                    users: true,
                    origin: ZoneOrigin::NetworkManager
                },
            ]
        );
        assert_eq!(
            zone_users(&connections, "home", Some("public")),
            vec![ZoneUser {
                name: "Connection a".into(),
                users: true,
                origin: ZoneOrigin::NetworkManager
            }]
        );
        assert!(zone_users(&connections, "work", Some("public")).is_empty());
    }

    /// The laptop of docs/tasks/10.md: LXD and Docker bind their bridges in
    /// firewalld, NetworkManager knows no zone for them.
    #[test]
    fn bridges_are_listed_where_firewalld_put_them() {
        let external = |interface: &str, zone: Option<&str>| NetConnection {
            name: interface.to_owned(),
            kind: ConnectionKind::Bridge,
            external: true,
            ..connection(interface, Some(interface), None, zone)
        };
        let connections = vec![
            connection("wifi", Some("wlan0"), None, Some("public")),
            external("lxdbr0", Some("trusted")),
            external("br-8b88ca43c409", Some("docker")),
            external("virbr9", None),
            NetConnection {
                kind: ConnectionKind::Other("tun".into()),
                bridge: Some("lxdbr0".into()),
                ..external("tap0", Some("trusted"))
            },
        ];
        let users = |zone| {
            zone_users(&connections, zone, Some("public"))
                .into_iter()
                .map(|u| {
                    // Only the network the user joined is the user's.
                    assert_eq!(u.users, u.name == "Connection wifi");
                    (u.name, u.origin)
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            users("public"),
            [
                ("Connection wifi".to_owned(), ZoneOrigin::DefaultZone),
                ("virbr9".to_owned(), ZoneOrigin::Unbound),
            ]
        );
        assert_eq!(
            users("trusted"),
            [
                ("lxdbr0".to_owned(), ZoneOrigin::Firewalld),
                ("tap0".to_owned(), ZoneOrigin::BridgePort("lxdbr0".into())),
            ]
        );
        assert_eq!(
            users("docker"),
            [("br-8b88ca43c409".to_owned(), ZoneOrigin::Firewalld)]
        );
    }
}
