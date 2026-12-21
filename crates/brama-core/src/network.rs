// SPDX-License-Identifier: GPL-3.0-or-later
//! Network connections as NetworkManager sees them, with the zone firewalld
//! actually applies.

/// Kind of a NetworkManager connection (`connection.type`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionKind {
    Ethernet,
    Wifi,
    Vpn,
    WireGuard,
    /// Mobile broadband (GSM or CDMA).
    Mobile,
    Bridge,
    Loopback,
    Other(String),
}

impl ConnectionKind {
    pub fn from_nm_type(nm_type: &str) -> Self {
        match nm_type {
            "802-3-ethernet" => Self::Ethernet,
            "802-11-wireless" => Self::Wifi,
            "vpn" => Self::Vpn,
            "wireguard" => Self::WireGuard,
            "gsm" | "cdma" => Self::Mobile,
            "bridge" => Self::Bridge,
            "loopback" => Self::Loopback,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// Where the zone of a connection comes from (docs/recon.md §13.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneOrigin {
    /// NetworkManager: the zone chosen for the connection, or `nm-shared`.
    NetworkManager,
    /// No zone is chosen in NetworkManager, so it uses the default zone.
    DefaultZone,
    /// firewalld binds the interface itself (LXD, Docker, `firewall-cmd`);
    /// choosing a zone in NetworkManager is not what decides.
    Firewalld,
    /// The interface is bound to no zone. firewalld filters it with the
    /// rules of the default zone all the same.
    Unbound,
    /// A port of this bridge, filtered by the zone of the bridge.
    BridgePort(String),
}

/// An active connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetConnection {
    /// The only stable identity: D-Bus object paths change after a reboot.
    pub uuid: String,
    pub name: String,
    pub kind: ConnectionKind,
    pub interface: Option<String>,
    /// The bridge the interface is a port of. Its packets come in on the
    /// bridge, so the zone of the bridge filters them, whatever zone the
    /// port itself is in (docs/recon.md §13.2).
    pub bridge: Option<String>,
    /// `connection.zone`; `None` when empty («not asked yet»).
    pub configured_zone: Option<String>,
    /// Zone firewalld applies to the interface (to the bridge, for a port
    /// of one); `None` when the interface is bound to none.
    pub effective_zone: Option<String>,
    /// NetworkManager only shows this connection: it was set up by someone
    /// else, like the bridges of LXD or Docker, or loopback
    /// (`NM_ACTIVATION_STATE_FLAG_EXTERNAL`, `NM_SETTINGS_CONNECTION_FLAG_EXTERNAL`;
    /// docs/recon.md §10.2).
    pub external: bool,
    /// Shares this computer's connection out (`ipv4.method` or
    /// `ipv6.method` = `shared`); NetworkManager puts it in `nm-shared`.
    pub shared: bool,
    /// Fully activated, not still connecting.
    pub activated: bool,
}

impl NetConnection {
    /// Zone firewalld should apply: the configured one, or the default zone
    /// when none is configured.
    pub fn expected_zone<'a>(&'a self, default_zone: Option<&'a str>) -> Option<&'a str> {
        self.configured_zone.as_deref().or(default_zone)
    }

    /// The configured zone (or the default one) is not what firewalld applies.
    /// Connections without an interface have nothing to compare, and the
    /// zone of a bridge port does not matter.
    pub fn zone_mismatch(&self, default_zone: Option<&str>) -> bool {
        if self.interface.is_none() || self.bridge.is_some() {
            return false;
        }
        self.expected_zone(default_zone) != self.effective_zone.as_deref()
    }

    /// A network the user set up or joined, as opposed to one that
    /// NetworkManager only shows, one shared out, a port of a bridge (the
    /// bridge is the network), or loopback.
    pub fn is_users(&self) -> bool {
        !self.external
            && !self.shared
            && self.bridge.is_none()
            && self.kind != ConnectionKind::Loopback
    }

    /// The zone whose rules filter the connection, and why that one. `None`
    /// when nothing is known to filter it: no interface and no chosen zone,
    /// or an unbound interface and no default zone.
    pub fn zone(&self, default_zone: Option<&str>) -> Option<(String, ZoneOrigin)> {
        let unbound = || default_zone.map(str::to_owned);
        if let Some(bridge) = &self.bridge {
            let zone = self.effective_zone.clone().or_else(unbound)?;
            return Some((zone, ZoneOrigin::BridgePort(bridge.clone())));
        }
        if self.interface.is_none() {
            // Nothing for firewalld to bind; the choice is all there is.
            let zone = self.configured_zone.clone()?;
            return Some((zone, ZoneOrigin::NetworkManager));
        }
        let Some(zone) = self.effective_zone.clone() else {
            return Some((unbound()?, ZoneOrigin::Unbound));
        };
        let origin = if self.configured_zone.as_ref() == Some(&zone)
            || (self.shared && self.configured_zone.is_none() && zone == NM_SHARED_ZONE)
        {
            ZoneOrigin::NetworkManager
        } else if !self.external
            && self.configured_zone.is_none()
            && default_zone == Some(zone.as_str())
        {
            ZoneOrigin::DefaultZone
        } else {
            ZoneOrigin::Firewalld
        };
        Some((zone, origin))
    }

    /// firewalld accepts everything coming in on this connection.
    pub fn in_trusted_zone(&self) -> bool {
        self.effective_zone.as_deref() == Some(TRUSTED_ZONE)
    }

    /// A network of the user's that accepts everything coming in: a reason
    /// to warn. Connections set up by others (the bridges of LXD or Docker)
    /// are in `trusted` by their own design and only shown.
    pub fn is_trusted(&self) -> bool {
        self.in_trusted_zone() && self.is_users()
    }
}

pub const TRUSTED_ZONE: &str = "trusted";
/// Where NetworkManager puts the connections it shares out.
const NM_SHARED_ZONE: &str = "nm-shared";

#[cfg(test)]
pub(crate) fn connection(
    uuid: &str,
    interface: Option<&str>,
    configured: Option<&str>,
    effective: Option<&str>,
) -> NetConnection {
    NetConnection {
        uuid: uuid.to_owned(),
        name: format!("Connection {uuid}"),
        kind: ConnectionKind::Ethernet,
        interface: interface.map(str::to_owned),
        bridge: None,
        configured_zone: configured.map(str::to_owned),
        effective_zone: effective.map(str::to_owned),
        external: false,
        shared: false,
        activated: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        assert_eq!(
            ConnectionKind::from_nm_type("802-3-ethernet"),
            ConnectionKind::Ethernet
        );
        assert_eq!(
            ConnectionKind::from_nm_type("802-11-wireless"),
            ConnectionKind::Wifi
        );
        assert_eq!(ConnectionKind::from_nm_type("vpn"), ConnectionKind::Vpn);
        assert_eq!(
            ConnectionKind::from_nm_type("wireguard"),
            ConnectionKind::WireGuard
        );
        assert_eq!(ConnectionKind::from_nm_type("gsm"), ConnectionKind::Mobile);
        assert_eq!(ConnectionKind::from_nm_type("cdma"), ConnectionKind::Mobile);
        assert_eq!(
            ConnectionKind::from_nm_type("bridge"),
            ConnectionKind::Bridge
        );
        assert_eq!(
            ConnectionKind::from_nm_type("loopback"),
            ConnectionKind::Loopback
        );
        assert_eq!(
            ConnectionKind::from_nm_type("tun"),
            ConnectionKind::Other("tun".into())
        );
    }

    #[test]
    fn mismatch() {
        let default = Some("public");
        // Not configured: the default zone is expected.
        assert!(!connection("a", Some("eth0"), None, Some("public")).zone_mismatch(default));
        assert!(connection("a", Some("eth0"), None, Some("home")).zone_mismatch(default));
        // Configured.
        assert!(!connection("a", Some("eth0"), Some("home"), Some("home")).zone_mismatch(default));
        assert!(connection("a", Some("eth0"), Some("home"), Some("public")).zone_mismatch(default));
        assert!(connection("a", Some("eth0"), Some("home"), None).zone_mismatch(default));
        // No interface (e.g. some VPNs): nothing to compare.
        assert!(!connection("a", None, Some("home"), None).zone_mismatch(default));
        // Default zone unknown and nothing configured: the interface must have no zone.
        assert!(!connection("a", Some("eth0"), None, None).zone_mismatch(None));
        assert!(connection("a", Some("eth0"), None, Some("public")).zone_mismatch(None));
    }

    #[test]
    fn origin_of_the_zone() {
        let default = Some("public");
        let zone = |c: &NetConnection| c.zone(default);
        let is = |zone: &str, origin| Some((zone.to_owned(), origin));
        let external = |interface, effective| NetConnection {
            kind: ConnectionKind::Bridge,
            external: true,
            ..connection("x", Some(interface), None, effective)
        };

        // Chosen in NetworkManager, or not chosen.
        assert_eq!(
            zone(&connection("a", Some("eth0"), Some("home"), Some("home"))),
            is("home", ZoneOrigin::NetworkManager)
        );
        assert_eq!(
            zone(&connection("a", Some("eth0"), None, Some("public"))),
            is("public", ZoneOrigin::DefaultZone)
        );
        // Bound in firewalld: the zone NetworkManager has is empty.
        assert_eq!(
            zone(&external("lxdbr0", Some("trusted"))),
            is("trusted", ZoneOrigin::Firewalld)
        );
        assert_eq!(
            zone(&external("br-8b88ca43c409", Some("docker"))),
            is("docker", ZoneOrigin::Firewalld)
        );
        // Even when that zone happens to be the default one.
        assert_eq!(
            zone(&external("br0", Some("public"))),
            is("public", ZoneOrigin::Firewalld)
        );
        // firewalld moved it away from what NetworkManager says.
        assert_eq!(
            zone(&connection("a", Some("eth0"), None, Some("work"))),
            is("work", ZoneOrigin::Firewalld)
        );
        assert_eq!(
            zone(&connection("a", Some("eth0"), Some("home"), Some("work"))),
            is("work", ZoneOrigin::Firewalld)
        );
        // In no zone: filtered by the default zone, but not a member of it.
        assert_eq!(
            zone(&external("br0", None)),
            is("public", ZoneOrigin::Unbound)
        );
        assert_eq!(external("br0", None).zone(None), None);
        // No interface: only a chosen zone says something.
        assert_eq!(
            zone(&connection("vpn", None, Some("work"), None)),
            is("work", ZoneOrigin::NetworkManager)
        );
        assert_eq!(zone(&connection("vpn", None, None, None)), None);
        let shared = NetConnection {
            shared: true,
            ..connection("s", Some("wlan1"), None, Some("nm-shared"))
        };
        assert_eq!(zone(&shared), is("nm-shared", ZoneOrigin::NetworkManager));
    }

    #[test]
    fn bridge_port_follows_its_bridge() {
        let port = |effective| NetConnection {
            bridge: Some("br0".into()),
            ..connection("p", Some("tap0"), None, effective)
        };
        let origin = ZoneOrigin::BridgePort("br0".into());
        assert_eq!(
            port(Some("trusted")).zone(Some("public")),
            Some(("trusted".into(), origin.clone()))
        );
        assert_eq!(
            port(None).zone(Some("public")),
            Some(("public".into(), origin))
        );
        // The bridge is the network: nothing to choose or warn about here.
        assert!(!port(Some("trusted")).is_users());
        assert!(!port(Some("trusted")).is_trusted());
        assert!(!port(None).zone_mismatch(Some("public")));
    }

    #[test]
    fn trusted() {
        assert!(connection("a", Some("eth0"), Some("trusted"), Some("trusted")).is_trusted());
        // Effective zone decides, not the configured one.
        assert!(connection("a", Some("eth0"), None, Some("trusted")).is_trusted());
        assert!(!connection("a", Some("eth0"), Some("trusted"), Some("public")).is_trusted());
        let bridge = NetConnection {
            kind: ConnectionKind::Bridge,
            external: true,
            ..connection("b", Some("br0"), None, Some("trusted"))
        };
        assert!(bridge.in_trusted_zone());
        assert!(!bridge.is_trusted());
        // The same bridge set up by the user is a reason to warn.
        assert!(
            NetConnection {
                external: false,
                ..bridge
            }
            .is_trusted()
        );
        assert!(!connection("a", Some("eth0"), Some("home"), Some("home")).is_trusted());
    }
}
