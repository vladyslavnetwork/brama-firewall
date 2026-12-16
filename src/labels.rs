// SPDX-License-Identifier: GPL-3.0-or-later
//! Human names for technical values.

use brama_core::{ConnectionKind, ZoneChoice, ZoneTarget};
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
        ConnectionKind::Mobile => gettext("Mobile broadband"),
        ConnectionKind::Bridge => gettext("Bridge"),
        ConnectionKind::Loopback => gettext("Loopback"),
        ConnectionKind::Other(nm_type) => nm_type.clone(),
    }
}

/// Human description of a service: our own for common ones, otherwise
/// firewalld's short description, otherwise its name.
pub fn service(name: &str, short: Option<&str>) -> String {
    match name {
        "ssh" => gettext("Remote login (SSH)"),
        "mdns" => gettext("Finding devices on the local network (mDNS)"),
        "samba-client" => gettext("Access to Windows shared folders and printers"),
        "dhcpv6-client" => gettext("Automatic IPv6 address (DHCPv6)"),
        "kdeconnect" => gettext("Phone connection (KDE Connect, GSConnect)"),
        "http" => gettext("Web server (HTTP)"),
        "https" => gettext("Secure web server (HTTPS)"),
        "cockpit" => gettext("Cockpit web console"),
        "ipp" => gettext("Printer sharing (IPP)"),
        "ipp-client" => gettext("Network printing (IPP client)"),
        _ => short.filter(|s| !s.is_empty()).unwrap_or(name).to_owned(),
    }
}

pub fn target(target: ZoneTarget) -> String {
    match target {
        ZoneTarget::Default => gettext("Everything else incoming is refused"),
        ZoneTarget::Accept => gettext("All incoming traffic is allowed"),
        ZoneTarget::Drop => gettext("Everything else incoming is dropped silently"),
        ZoneTarget::Reject => gettext("Everything else incoming is refused"),
    }
}
