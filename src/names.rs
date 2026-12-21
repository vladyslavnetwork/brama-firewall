// SPDX-License-Identifier: GPL-3.0-or-later
//! Names of programs people know, for the sockets they open.
//!
//! An application is called as in its desktop file, a system service by
//! Brama's own words when it is a common one, otherwise by what its systemd
//! unit says it is.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use brama_core::{Listener, unit_stem};
use brama_dbus::SystemdBackend;
use gettextrs::gettext;
use gtk::gio;
use gtk::prelude::*;

#[derive(Debug, Default)]
pub struct Names {
    /// Installed applications by desktop file ID.
    apps: RefCell<Option<HashMap<String, String>>>,
    /// `Description` of units; `None` when a unit has none.
    units: RefCell<HashMap<String, Option<String>>>,
}

impl Names {
    /// Applications may have been installed since.
    pub fn forget_apps(&self) {
        self.apps.replace(None);
    }

    fn app(&self, app_id: &str) -> Option<String> {
        let mut apps = self.apps.borrow_mut();
        let apps = apps.get_or_insert_with(|| {
            gio::AppInfo::all()
                .into_iter()
                .filter_map(|app| Some((app.id()?.to_string(), app.display_name().to_string())))
                .collect()
        });
        apps.get(&format!("{app_id}.desktop")).cloned()
    }

    /// Reads what the units of the sockets say they are, once for each.
    pub async fn load<S: SystemdBackend>(&self, systemd: &S, listeners: &[Listener]) {
        let wanted: HashSet<String> = {
            let known = self.units.borrow();
            listeners
                .iter()
                .filter_map(|l| l.owner.unit.clone())
                .filter(|unit| !known.contains_key(unit) && known_unit(unit).is_none())
                .collect()
        };
        for unit in wanted {
            // Without an answer the unit's name is shown.
            let description = systemd.unit_description(&unit).await.unwrap_or_else(|err| {
                eprintln!("brama-firewall: {unit}: {err}");
                None
            });
            self.units.borrow_mut().insert(unit, description);
        }
    }

    pub fn program(&self, listener: &Listener) -> String {
        if let Some(name) = listener.owner.app_id.as_deref().and_then(|id| self.app(id)) {
            return name;
        }
        if let Some(process) = &listener.process {
            return process.name.clone();
        }
        let Some(unit) = &listener.owner.unit else {
            let name = if listener.uid == brama_sys::current_uid() {
                gettext("Unknown program (port {port})")
            } else {
                gettext("Unknown program of the system (port {port})")
            };
            return name.replace("{port}", &listener.socket.port.to_string());
        };
        known_unit(unit)
            .or_else(|| self.units.borrow().get(unit).cloned().flatten())
            .unwrap_or_else(|| unit_stem(unit).to_owned())
    }
}

/// Services most people have, in words. Everything else is called as its
/// unit describes itself, in English.
fn known_unit(unit: &str) -> Option<String> {
    Some(match unit_stem(unit) {
        "ssh" | "sshd" => gettext("Remote login (SSH)"),
        "avahi-daemon" => gettext("Finding devices on the network (Avahi)"),
        "cups" | "snap.cups.cupsd" => gettext("Printing (CUPS)"),
        "cups-browsed" => gettext("Finding printers on the network"),
        "systemd-resolved" => gettext("Looking up website addresses (DNS)"),
        "systemd-networkd" | "NetworkManager" => gettext("Network connections"),
        "systemd-timesyncd" | "chrony" => gettext("Setting the clock over the network"),
        "docker" => gettext("Containers (Docker)"),
        "containerd" => gettext("Containers (containerd)"),
        "snap.lxd.daemon" | "lxd" | "incus" => gettext("Containers and virtual machines (LXD)"),
        "libvirtd" | "virtqemud" | "virtnetworkd" => gettext("Virtual machines (libvirt)"),
        "smbd" | "samba" => gettext("Shared folders (Samba)"),
        "nmbd" | "wsdd" | "wsdd2" => gettext("Showing this computer to Windows devices"),
        "apache2" | "nginx" => gettext("Web server"),
        "postgresql" | "mysql" | "mariadb" => gettext("Database"),
        "cockpit" => gettext("Cockpit web console"),
        _ => return None,
    })
}
