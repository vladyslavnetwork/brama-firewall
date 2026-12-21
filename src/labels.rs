// SPDX-License-Identifier: GPL-3.0-or-later
//! Human names for technical values.

use brama_core::{Access, ConnectionKind, Exposure, OwnRule, ZoneChoice, ZoneOrigin, ZoneTarget};
use gettextrs::gettext;
use gtk::glib;

pub fn zone_choice(choice: ZoneChoice) -> String {
    match choice {
        ZoneChoice::Home => gettext("Home"),
        ZoneChoice::Work => gettext("Work"),
        ZoneChoice::Public => gettext("Public"),
    }
}

/// What a type of network means, in one line. Only what holds for the zones
/// as Ubuntu ships them (docs/recon.md §14.3): `home` answers devices that
/// look for this computer, `work` and `public` do not.
pub fn zone_explanation(choice: ZoneChoice) -> String {
    match choice {
        ZoneChoice::Home => gettext(
            "Your network at home. Other devices can find this computer and use the services you allow.",
        ),
        ZoneChoice::Work => gettext(
            "A network at work. A little less is open than at home: other devices do not find this computer by themselves.",
        ),
        ZoneChoice::Public => gettext(
            "A café, a station, a hotel. Only the services you allow are open; everything else is closed.",
        ),
    }
}

/// How far a program can be reached.
pub fn exposure(exposure: Exposure) -> String {
    match exposure {
        Exposure::Exposed => gettext("Visible from the network"),
        Exposure::Possibly => gettext("Possibly visible from the network"),
        Exposure::Unknown => gettext("Not known until you unlock"),
        Exposure::Blocked => gettext("Waits for connections, but the firewall lets none in"),
        Exposure::LocalOnly => gettext("Only on this computer"),
    }
}

/// A rule made in Brama, in words: «Remote login (SSH): only from
/// 192.168.1.0/24».
pub fn own_rule(rule: &OwnRule) -> String {
    match rule {
        OwnRule::AllowFrom { source, access } => {
            let what = match access {
                Access::Service(name) => service(name.as_str(), None),
                Access::Port(port) => gettext("Port {port}").replace("{port}", &port.to_string()),
            };
            gettext("{service}: only from {source}")
                .replace("{service}", &what)
                .replace("{source}", &source.to_string())
        }
        OwnRule::Block { source } => {
            gettext("{source} is blocked").replace("{source}", &source.to_string())
        }
    }
}

/// The three zones of the switcher by their human name, any other zone by
/// its firewalld name.
pub fn zone(zone: &str) -> String {
    match ZoneChoice::from_zone(zone) {
        Some(choice) => zone_choice(choice),
        None if zone == brama_core::TRUSTED_ZONE => gettext("Trusted"),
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
        ConnectionKind::Bridge => gettext("Virtual network"),
        _ => gettext("Set up by another program"),
    }
}

/// Why a connection is in its zone, when that needs a word; `None` when the
/// zone was simply chosen in NetworkManager.
pub fn zone_origin(origin: &ZoneOrigin) -> Option<String> {
    match origin {
        ZoneOrigin::NetworkManager => None,
        ZoneOrigin::DefaultZone => Some(gettext("type not chosen yet")),
        ZoneOrigin::Firewalld => Some(gettext("set in firewalld, not by you")),
        ZoneOrigin::Unbound => Some(gettext("no type of its own")),
        ZoneOrigin::BridgePort(bridge) => {
            Some(gettext("part of {bridge}").replace("{bridge}", bridge))
        }
    }
}

/// The trusted zone, with what it means.
pub fn trusted_zone_note() -> String {
    gettext("everything is let in")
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
        ZoneTarget::Default => gettext("Everything else is refused"),
        ZoneTarget::Accept => gettext("Everything is let in"),
        ZoneTarget::Drop => gettext("Everything else is ignored without an answer"),
        ZoneTarget::Reject => gettext("Everything else is refused"),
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
