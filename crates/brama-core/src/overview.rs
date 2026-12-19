// SPDX-License-Identifier: GPL-3.0-or-later
//! Model of the «Overview» screen.

use crate::access::AccessLevel;
use crate::network::NetConnection;
use crate::zone_rules::Allowed;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Overview {
    pub access: AccessLevel,
    pub panic: bool,
    pub default_zone: Option<String>,
    /// NetworkManager's `PrimaryConnection`.
    pub primary: Option<NetConnection>,
    /// The other active connections.
    pub others: Vec<NetConnection>,
    /// What the zone of the primary connection lets in; `None` when the
    /// access level does not allow reading it (or there is no zone).
    pub allowed: Option<Allowed>,
    /// ufw filters packets too ([`crate::ufw`]).
    pub ufw_active: bool,
}

/// Something the user should know about, in order of importance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// Panic mode drops all traffic.
    Panic,
    /// A connection accepts everything coming in.
    Trusted { uuid: String, name: String },
    /// firewalld applies another zone than the one chosen for the connection.
    ZoneMismatch { uuid: String },
}

/// The single banner at the top of the overview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Banner {
    Panic,
    /// ufw is active next to firewalld: what Brama shows may be wrong.
    Ufw,
    Trusted {
        name: String,
    },
    /// Rule details are hidden by the system policy; offers «Unlock».
    Locked,
}

impl Overview {
    pub fn connections(&self) -> impl Iterator<Item = &NetConnection> {
        self.primary.iter().chain(self.others.iter())
    }

    pub fn connection(&self, uuid: &str) -> Option<&NetConnection> {
        self.connections().find(|c| c.uuid == uuid)
    }

    pub fn warnings(&self) -> Vec<Warning> {
        let default_zone = self.default_zone.as_deref();
        let mut warnings = Vec::new();
        if self.panic {
            warnings.push(Warning::Panic);
        }
        warnings.extend(
            self.connections()
                .filter(|c| c.is_trusted())
                .map(|c| Warning::Trusted {
                    uuid: c.uuid.clone(),
                    name: c.name.clone(),
                }),
        );
        // NetworkManager does not choose the zone of connections it only
        // shows, so there is nothing to compare for them.
        warnings.extend(
            self.connections()
                .filter(|c| c.is_users() && c.zone_mismatch(default_zone))
                .map(|c| Warning::ZoneMismatch {
                    uuid: c.uuid.clone(),
                }),
        );
        warnings
    }

    /// Priority: panic, then ufw, then a trusted connection, then the
    /// locked state.
    pub fn banner(&self) -> Option<Banner> {
        if self.panic {
            return Some(Banner::Panic);
        }
        if self.ufw_active {
            return Some(Banner::Ufw);
        }
        if let Some(trusted) = self.connections().find(|c| c.is_trusted()) {
            return Some(Banner::Trusted {
                name: trusted.name.clone(),
            });
        }
        if self.access.hides_rule_details() {
            return Some(Banner::Locked);
        }
        None
    }

    /// Zone whose services are counted: the one firewalld applies to the
    /// primary connection.
    pub fn primary_zone(&self) -> Option<&str> {
        self.primary.as_ref()?.effective_zone.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{ConnectionKind, connection};

    fn overview(
        access: AccessLevel,
        panic: bool,
        primary: Option<NetConnection>,
        others: Vec<NetConnection>,
    ) -> Overview {
        Overview {
            access,
            panic,
            default_zone: Some("public".into()),
            primary,
            others,
            allowed: None,
            ufw_active: false,
        }
    }

    #[test]
    fn quiet_when_all_is_well() {
        let o = overview(
            AccessLevel::Unlocked,
            false,
            Some(connection("a", Some("eth0"), Some("home"), Some("home"))),
            vec![],
        );
        assert_eq!(o.warnings(), vec![]);
        assert_eq!(o.banner(), None);
        assert_eq!(o.primary_zone(), Some("home"));
    }

    #[test]
    fn banner_priority() {
        let trusted = connection("t", Some("wlan0"), Some("trusted"), Some("trusted"));
        let normal = connection("a", Some("eth0"), None, Some("public"));

        let o = overview(
            AccessLevel::Locked,
            true,
            Some(normal.clone()),
            vec![trusted.clone()],
        );
        assert_eq!(o.banner(), Some(Banner::Panic));

        // ufw next to firewalld: after panic, before the rest.
        let mut o = overview(
            AccessLevel::Locked,
            true,
            Some(normal.clone()),
            vec![trusted.clone()],
        );
        o.ufw_active = true;
        assert_eq!(o.banner(), Some(Banner::Panic));
        o.panic = false;
        assert_eq!(o.banner(), Some(Banner::Ufw));

        let o = overview(
            AccessLevel::Locked,
            false,
            Some(normal.clone()),
            vec![trusted.clone()],
        );
        assert_eq!(
            o.banner(),
            Some(Banner::Trusted {
                name: trusted.name.clone()
            })
        );

        let o = overview(AccessLevel::Locked, false, Some(normal.clone()), vec![]);
        assert_eq!(o.banner(), Some(Banner::Locked));

        // «Unlock» is offered only when locked.
        let o = overview(
            AccessLevel::RuntimeReadable,
            false,
            Some(normal.clone()),
            vec![],
        );
        assert_eq!(o.banner(), None);
        let o = overview(AccessLevel::Unlocked, false, Some(normal), vec![]);
        assert_eq!(o.banner(), None);
    }

    /// A bridge set up by a container manager, in `trusted` by its design.
    fn external_bridge() -> NetConnection {
        NetConnection {
            kind: ConnectionKind::Bridge,
            external: true,
            ..connection("x", Some("br-1a2b"), None, Some("trusted"))
        }
    }

    #[test]
    fn warnings_in_order() {
        let trusted = connection("t", Some("wlan0"), Some("trusted"), Some("trusted"));
        let mismatched = connection("m", Some("eth1"), Some("home"), Some("public"));
        let o = overview(
            AccessLevel::Locked,
            true,
            Some(mismatched.clone()),
            vec![external_bridge(), trusted.clone()],
        );
        assert_eq!(
            o.warnings(),
            vec![
                Warning::Panic,
                Warning::Trusted {
                    uuid: "t".into(),
                    name: trusted.name
                },
                Warning::ZoneMismatch { uuid: "m".into() },
            ]
        );
    }

    #[test]
    fn external_connections_are_not_a_warning() {
        // Not in the zone NetworkManager would choose (none), and trusted:
        // neither is a reason to warn for a connection set up by others.
        let o = overview(AccessLevel::Unlocked, false, None, vec![external_bridge()]);
        assert_eq!(o.warnings(), vec![]);
        assert_eq!(o.banner(), None);
        // The user's own connection in trusted still is.
        let mine = connection("t", Some("eth0"), Some("trusted"), Some("trusted"));
        let o = overview(
            AccessLevel::Unlocked,
            false,
            Some(mine),
            vec![external_bridge()],
        );
        assert_eq!(
            o.banner(),
            Some(Banner::Trusted {
                name: "Connection t".into()
            })
        );
    }

    #[test]
    fn lookup_and_primary_zone() {
        let a = connection("a", Some("eth0"), None, Some("public"));
        let b = connection("b", Some("wg0"), Some("work"), Some("work"));
        let o = overview(AccessLevel::Locked, false, Some(a.clone()), vec![b.clone()]);
        assert_eq!(o.connection("a"), Some(&a));
        assert_eq!(o.connection("b"), Some(&b));
        assert_eq!(o.connection("c"), None);
        assert_eq!(o.primary_zone(), Some("public"));
        assert_eq!(
            overview(AccessLevel::Locked, false, None, vec![]).primary_zone(),
            None
        );
    }
}
