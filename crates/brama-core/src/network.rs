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

/// An active connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetConnection {
    /// The only stable identity: D-Bus object paths change after a reboot.
    pub uuid: String,
    pub name: String,
    pub kind: ConnectionKind,
    pub interface: Option<String>,
    /// `connection.zone`; `None` when empty («not asked yet»).
    pub configured_zone: Option<String>,
    /// Zone firewalld applies to the interface; `None` when it has none.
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
    /// Connections without an interface have nothing to compare.
    pub fn zone_mismatch(&self, default_zone: Option<&str>) -> bool {
        if self.interface.is_none() {
            return false;
        }
        self.expected_zone(default_zone) != self.effective_zone.as_deref()
    }

    /// A network the user set up or joined, as opposed to one that
    /// NetworkManager only shows, one shared out, or loopback.
    pub fn is_users(&self) -> bool {
        !self.external && !self.shared && self.kind != ConnectionKind::Loopback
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
