// SPDX-License-Identifier: GPL-3.0-or-later
//! Human names for technical values.

use brama_core::{ConnectionKind, ZoneChoice};
use gettextrs::gettext;

pub fn zone_choice(choice: ZoneChoice) -> String {
    match choice {
        ZoneChoice::Home => gettext("Home"),
        ZoneChoice::Work => gettext("Work"),
        ZoneChoice::Public => gettext("Public"),
    }
}

/// The three zones of the switcher by their human name, any other zone by
/// its firewalld name.
pub fn zone(zone: &str) -> String {
    match ZoneChoice::from_zone(zone) {
        Some(choice) => zone_choice(choice),
        None => zone.to_owned(),
    }
}

pub fn connection_kind(kind: &ConnectionKind) -> String {
    match kind {
        ConnectionKind::Ethernet => gettext("Wired"),
        ConnectionKind::Wifi => gettext("Wi-Fi"),
        ConnectionKind::Vpn => gettext("VPN"),
        ConnectionKind::WireGuard => "WireGuard".to_owned(),
        ConnectionKind::Bridge => gettext("Bridge"),
        ConnectionKind::Loopback => gettext("Loopback"),
        ConnectionKind::Other(nm_type) => nm_type.clone(),
    }
}
