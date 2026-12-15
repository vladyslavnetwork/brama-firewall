// SPDX-License-Identifier: GPL-3.0-or-later
//! Model of the «Zones» screen beyond the rules themselves.

use crate::network::{ConnectionKind, NetConnection};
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
    /// The connection has no zone of its own; the default zone applies.
    pub via_default: bool,
}

/// Active connections whose chosen zone is `zone`, plus, when `zone` is the
/// default zone, those without a zone of their own.
pub fn zone_users(
    connections: &[NetConnection],
    zone: &str,
    default_zone: Option<&str>,
) -> Vec<ZoneUser> {
    connections
        .iter()
        .filter(|c| c.kind != ConnectionKind::Loopback)
        .filter_map(|c| match c.configured_zone.as_deref() {
            Some(configured) if configured == zone => Some(ZoneUser {
                name: c.name.clone(),
                via_default: false,
            }),
            None if default_zone == Some(zone) => Some(ZoneUser {
                name: c.name.clone(),
                via_default: true,
            }),
            _ => None,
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
                    via_default: true
                },
                ZoneUser {
                    name: "Connection c".into(),
                    via_default: false
                },
            ]
        );
        assert_eq!(
            zone_users(&connections, "home", Some("public")),
            vec![ZoneUser {
                name: "Connection a".into(),
                via_default: false
            }]
        );
        assert!(zone_users(&connections, "work", Some("public")).is_empty());
    }
}
