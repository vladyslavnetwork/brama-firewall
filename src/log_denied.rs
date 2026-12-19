// SPDX-License-Identifier: GPL-3.0-or-later
//! Changing LogDenied, shared by the «Log» page and the preferences.
//!
//! The user picks a value; then Brama unlocks, lists the runtime-only rules
//! the reload of firewalld would remove, asks when anything would be lost,
//! and changes it.

use std::cell::Cell;
use std::rc::Rc;

use adw::prelude::*;
use brama_core::{AccessLevel, RuleOwner, RuntimeOnly};
use brama_dbus::FirewallBackend;
use gettextrs::gettext;
use gtk::glib;

use crate::backends::Backends;
use crate::labels;

thread_local! {
    /// One change at a time, whichever window started it.
    static BUSY: Cell<bool> = const { Cell::new(false) };
}

/// Where a change is shown: the widget its dialogs belong to, how to tell
/// a result, and what to do once firewalld may have changed.
#[derive(Clone)]
pub struct Host {
    pub parent: gtk::Widget,
    pub toast: Rc<dyn Fn(&str)>,
    pub reload: Rc<dyn Fn()>,
}

/// «Change…»: the user picks a value; nothing is asked or changed yet.
pub fn choose(host: Host, backends: Rc<Backends>, current: Option<String>, access: AccessLevel) {
    let dialog = adw::AlertDialog::new(
        Some(&gettext("Log Refused Packets?")),
        Some(&gettext(
            "Refused packets are written to the system journal, and the “Log” page shows them.",
        )),
    );
    let choices = gtk::Box::new(gtk::Orientation::Vertical, 12);
    let mut first: Option<gtk::CheckButton> = None;
    let mut buttons = Vec::new();
    for (value, title, explanation) in [
        (
            "unicast",
            gettext("Packets to this computer (recommended)"),
            gettext("Connection attempts addressed to this computer."),
        ),
        (
            "all",
            gettext("All packets"),
            gettext(
                "Also broadcasts to everyone on the network. On public networks they fill the journal with device discovery and similar noise.",
            ),
        ),
        (
            "off",
            gettext("Off"),
            gettext("Nothing is written; the “Log” page stays empty."),
        ),
    ] {
        let label = gtk::Label::builder()
            .label(format!(
                "{}\n<small>{}</small>",
                glib::markup_escape_text(&title),
                glib::markup_escape_text(&explanation)
            ))
            .use_markup(true)
            .wrap(true)
            .xalign(0.0)
            .build();
        let button = gtk::CheckButton::builder().child(&label).build();
        match &first {
            Some(group) => button.set_group(Some(group)),
            None => first = Some(button.clone()),
        }
        let selected = current.as_deref().unwrap_or("unicast") == value
            || (value == "all" && matches!(current.as_deref(), Some("broadcast" | "multicast")));
        button.set_active(selected);
        choices.append(&button);
        buttons.push((value, button));
    }
    dialog.set_extra_child(Some(&choices));
    dialog.add_response("cancel", &gettext("Cancel"));
    dialog.add_response("apply", &gettext("Apply"));
    dialog.set_response_appearance("apply", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("apply"));
    dialog.set_close_response("cancel");
    let parent = host.parent.clone();
    dialog.connect_response(Some("apply"), move |_, _| {
        let chosen = buttons
            .iter()
            .find(|(_, button)| button.is_active())
            .map(|(value, _)| (*value).to_owned());
        if let Some(value) = chosen
            && current.as_deref() != Some(value.as_str())
        {
            change(host.clone(), backends.clone(), value, access);
        }
    });
    dialog.present(Some(&parent));
}

/// Unlocks, lists what the reload would remove, asks when anything would
/// be lost, then changes LogDenied.
fn change(host: Host, backends: Rc<Backends>, value: String, access: AccessLevel) {
    if BUSY.replace(true) {
        return;
    }
    glib::spawn_future_local(async move {
        let unlocked =
            access == AccessLevel::Unlocked || backends.firewall.authorize_all().await.is_ok();
        if !unlocked {
            BUSY.set(false);
            (host.toast)(&gettext("Not unlocked"));
            (host.reload)();
            return;
        }
        let lost = brama_dbus::runtime_only_rules(&backends.firewall, &backends.network).await;
        BUSY.set(false);
        match lost {
            Ok(lost) if lost.is_empty() => set(host.clone(), backends, value),
            Ok(lost) => confirm_loss(host.clone(), backends, value, &lost),
            // Without the list nothing is changed.
            Err(err) => (host.toast)(
                &gettext("Could not read the rules that would be lost: {error}")
                    .replace("{error}", &err.to_string()),
            ),
        }
        (host.reload)();
    });
}

fn confirm_loss(host: Host, backends: Rc<Backends>, value: String, lost: &[RuntimeOnly]) {
    let mut body = gettext(
        "Changing the logging restarts the firewall rules. These rules are not saved and will be lost:",
    );
    body.push('\n');
    for item in lost {
        body.push_str("\n• ");
        body.push_str(&runtime_only_text(item));
    }
    let dialog = adw::AlertDialog::new(Some(&gettext("Unsaved Rules Will Be Lost")), Some(&body));
    dialog.add_response("cancel", &gettext("Cancel"));
    dialog.add_response("change", &gettext("Change and Lose Them"));
    dialog.set_response_appearance("change", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    let parent = host.parent.clone();
    dialog.connect_response(Some("change"), move |_, _| {
        set(host.clone(), backends.clone(), value.clone());
    });
    dialog.present(Some(&parent));
}

fn set(host: Host, backends: Rc<Backends>, value: String) {
    if BUSY.replace(true) {
        return;
    }
    glib::spawn_future_local(async move {
        let result = backends.firewall.set_log_denied(&value).await;
        BUSY.set(false);
        match result {
            Ok(()) => {
                (host.toast)(&gettext("Logging: {state}").replace("{state}", &state_text(&value)))
            }
            Err(brama_dbus::Error::Cancelled | brama_dbus::Error::NotAuthorized(_)) => {
                (host.toast)(&gettext("Not unlocked"));
            }
            Err(err) => (host.toast)(
                &gettext("The change failed: {error}").replace("{error}", &err.to_string()),
            ),
        }
        (host.reload)();
    });
}

/// The LogDenied value in words.
pub fn state_text(value: &str) -> String {
    match value {
        "off" => gettext("Off — refused packets are not written down"),
        "unicast" => gettext("Packets to this computer"),
        "broadcast" => gettext("Broadcasts only"),
        "multicast" => gettext("Multicasts only"),
        "all" => gettext("All packets, including broadcasts"),
        other => other.to_owned(),
    }
}

/// The row's subtitle when the state cannot be read.
pub fn unknown_text() -> String {
    gettext("Logging state unknown — the system policy hides it until you unlock")
}

fn runtime_only_text(item: &RuntimeOnly) -> String {
    let owner = match &item.owner {
        RuleOwner::Zone(zone) => gettext("Zone {zone}").replace("{zone}", &labels::zone(zone)),
        RuleOwner::Policy(policy) => gettext("Policy {policy}").replace("{policy}", policy),
    };
    let what = match (item.key.as_str(), &item.permanent) {
        ("interfaces", Some(zone)) => gettext("interface {item} goes back to the zone {zone}")
            .replace("{zone}", &labels::zone(zone)),
        ("interfaces", None) => gettext("interface {item} leaves the zone"),
        ("services", _) => gettext("service {item}"),
        ("ports", _) => gettext("port {item}"),
        ("protocols", _) => gettext("protocol {item}"),
        ("source_ports", _) => gettext("source port {item}"),
        ("sources", _) => gettext("source {item}"),
        ("rules_str" | "rich_rules", _) => gettext("rule {item}"),
        ("forward_ports", _) => gettext("port forwarding {item}"),
        ("icmp_blocks", _) => gettext("blocked ICMP type {item}"),
        (key, Some(permanent)) => format!("{key}: {{item}} ({})", permanent),
        (key, None) => format!("{key}: {{item}}"),
    };
    format!("{owner}: {}", what.replace("{item}", &item.item))
}
