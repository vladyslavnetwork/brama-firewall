// SPDX-License-Identifier: GPL-3.0-or-later
//! Recording of refused packets (LogDenied), shared by «Connection
//! Attempts» and the preferences.
//!
//! The user picks a value; then Brama unlocks, lists the rules that are not
//! saved and that loading the rules again would remove, asks when anything
//! would be lost, and changes it.

use std::rc::Rc;

use adw::prelude::*;
use brama_dbus::FirewallBackend;
use gettextrs::gettext;
use gtk::glib;

use crate::actions::{self, Host};
use crate::backends::Backends;
use crate::failure::Failure;

/// The user picks a value; nothing is asked or changed yet. `current` is
/// what is recorded now, `None` while it is not known.
pub fn choose(host: Host, backends: Rc<Backends>, current: Option<String>) {
    let dialog = adw::AlertDialog::new(
        Some(&gettext("What to Record?")),
        Some(&gettext(
            "The firewall can write down every connection it refuses. The records stay in the system journal of this computer, and “Connection Attempts” shows them.",
        )),
    );
    // Recording is off and the user wants it on: the useful choice first.
    let preselected = match current.as_deref() {
        None | Some("off") => "unicast",
        Some("broadcast" | "multicast") => "all",
        Some(value) => value,
    }
    .to_owned();
    let choices = gtk::Box::new(gtk::Orientation::Vertical, 12);
    let mut first: Option<gtk::CheckButton> = None;
    let mut buttons = Vec::new();
    for (value, title, explanation) in [
        (
            "unicast",
            gettext("Attempts to connect to this computer (recommended)"),
            gettext("Only what was meant for this computer."),
        ),
        (
            "all",
            gettext("Everything"),
            gettext(
                "Also messages to everyone on the network. On public networks there are very many of them.",
            ),
        ),
        (
            "off",
            gettext("Nothing"),
            gettext("“Connection Attempts” stays empty."),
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
        button.set_active(preselected == value);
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
            change(&host, &backends, value);
        }
    });
    dialog.present(Some(&parent));
}

/// The one button of the empty page: unlocks, and when nothing is recorded
/// asks what to record.
pub fn turn_on(host: Host, backends: Rc<Backends>) {
    glib::spawn_future_local(async move {
        if !actions::unlocked(&backends).await {
            host.tell_failure(&Failure::not_unlocked());
            (host.reload)();
            return;
        }
        match backends.firewall.log_denied().await {
            Ok(value) if value == "off" => choose(host.clone(), backends, Some(value)),
            // It was on, only hidden: the page shows the records now.
            Ok(_) => {}
            Err(err) => host.tell_failure(&Failure::new(
                &gettext("Could not read what is recorded: {error}"),
                &err,
            )),
        }
        (host.reload)();
    });
}

fn change(host: &Host, backends: &Rc<Backends>, value: String) {
    let set = {
        let host = host.clone();
        let backends = backends.clone();
        Rc::new(move || {
            let backends = backends.clone();
            let new = value.clone();
            actions::run_change(
                host.clone(),
                async move { backends.firewall.set_log_denied(&new).await },
                gettext("The change failed: {error}"),
                Some(state_text(&value)),
            );
        })
    };
    actions::before_reload(
        host.clone(),
        backends.clone(),
        gettext("To change what is recorded, the firewall loads its rules again."),
        set,
    );
}

/// The LogDenied value in words.
pub fn state_text(value: &str) -> String {
    match value {
        "off" => gettext("Nothing is recorded"),
        "unicast" => gettext("Attempts to connect to this computer are recorded"),
        "broadcast" => gettext("Only messages to everyone on the network are recorded"),
        "multicast" => gettext("Only messages to groups of devices are recorded"),
        "all" => gettext("Everything the firewall refuses is recorded"),
        other => other.to_owned(),
    }
}

/// The row's subtitle when the state cannot be read.
pub fn unknown_text() -> String {
    gettext("Unlock to see what is recorded")
}
