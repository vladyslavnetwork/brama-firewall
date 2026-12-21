// SPDX-License-Identifier: GPL-3.0-or-later
//! Human names for technical values.

use brama_core::{ConnectionKind, ZoneChoice, ZoneOrigin, ZoneTarget};
use gettextrs::gettext;
use gtk::glib;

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

/// The kind of a connection someone else set up, which NetworkManager only
/// shows.
pub fn external_kind(kind: &ConnectionKind) -> String {
    match kind {
        ConnectionKind::Bridge => gettext("External bridge"),
        _ => gettext("External connection"),
    }
}

/// Why a connection is in its zone, when that needs a word; `None` when the
/// zone was simply chosen in NetworkManager.
pub fn zone_origin(origin: &ZoneOrigin) -> Option<String> {
    match origin {
        ZoneOrigin::NetworkManager => None,
        ZoneOrigin::DefaultZone => Some(gettext("no zone chosen, so the default zone applies")),
        ZoneOrigin::Firewalld => Some(gettext("assigned in firewalld")),
        ZoneOrigin::Unbound => Some(gettext(
            "in no zone, so the rules of the default zone apply",
        )),
        ZoneOrigin::BridgePort(bridge) => {
            Some(gettext("port of the bridge {bridge}").replace("{bridge}", bridge))
        }
    }
}

/// The trusted zone, with what it means.
pub fn trusted_zone_note() -> String {
    gettext("Trusted (all incoming allowed)")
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

/// «temporarily, until 15:30»; with the date when it is not today.
pub fn temporary_until(until: i64) -> String {
    let format = |time: &glib::DateTime, pattern: &str| {
        time.format(pattern)
            .map(|s| s.to_string())
            .unwrap_or_default()
    };
    let (Ok(time), Ok(now)) = (
        glib::DateTime::from_unix_local(until),
        glib::DateTime::now_local(),
    ) else {
        return gettext("only until restart");
    };
    let at = if format(&time, "%F") == format(&now, "%F") {
        format(&time, "%H:%M")
    } else {
        format(&time, "%d.%m %H:%M")
    };
    gettext("temporarily, until {time}").replace("{time}", &at)
}
