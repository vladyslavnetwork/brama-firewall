// SPDX-License-Identifier: GPL-3.0-or-later
//! Changes of the rules made by the user, shared by all the pages.
//!
//! A change is a user action, so it may show the password dialog: below
//! Unlocked it first asks to unlock (`authorizeAll`), then changes the
//! runtime and the permanent configuration. A part that fails is reported
//! and shown as it is after the re-read, never rolled back by guess.

use std::cell::Cell;
use std::rc::Rc;

use adw::prelude::*;
use brama_core::{AccessLevel, Layer, RuleOwner, RuntimeOnly, ZoneAction};
use brama_dbus::{AuthorityBackend, ChangeFailure, FirewallBackend};
use gettextrs::gettext;
use gtk::glib;

use crate::backends::Backends;
use crate::failure::Failure;
use crate::labels;
use crate::window::BramaWindow;

/// How long «for 1 hour» opens something, in the runtime configuration only.
pub const TEMPORARY_SECONDS: u32 = 3600;

thread_local! {
    /// One change at a time, whichever page or dialog started it.
    static BUSY: Cell<bool> = const { Cell::new(false) };
}

/// Marks a change as running until dropped; `None` while another one is.
struct Busy;

impl Busy {
    fn take() -> Option<Self> {
        (!BUSY.replace(true)).then_some(Self)
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.set(false);
    }
}

/// Where a change is shown: the widget its dialogs belong to, how to tell
/// a result, and what to do once firewalld may have changed.
#[derive(Clone)]
pub struct Host {
    pub parent: gtk::Widget,
    pub toast: Rc<dyn Fn(adw::Toast)>,
    pub reload: Rc<dyn Fn()>,
}

impl Host {
    /// Toasts go to the window `widget` is in.
    pub fn new<W: IsA<gtk::Widget>>(widget: &W, reload: impl Fn(&W) + 'static) -> Self {
        let toast_widget = widget.downgrade();
        let reload_widget = widget.downgrade();
        Self {
            parent: widget.clone().upcast(),
            toast: Rc::new(move |toast| {
                if let Some(widget) = toast_widget.upgrade() {
                    show_toast(&widget, toast);
                }
            }),
            reload: Rc::new(move || {
                if let Some(widget) = reload_widget.upgrade() {
                    reload(&widget);
                }
            }),
        }
    }

    pub fn tell(&self, message: &str) {
        (self.toast)(plain_toast(message));
    }

    pub fn tell_failure(&self, failure: &Failure) {
        (self.toast)(failure.toast(&self.parent));
    }
}

fn plain_toast(message: &str) -> adw::Toast {
    adw::Toast::builder()
        .title(message)
        .use_markup(false)
        .build()
}

fn show_toast(widget: &impl IsA<gtk::Widget>, toast: adw::Toast) {
    match widget.root().and_downcast::<BramaWindow>() {
        Some(window) => window.add_toast(toast),
        None => eprintln!(
            "brama-firewall: {}",
            toast.title().unwrap_or_default().as_str()
        ),
    }
}

/// Tells something in the window `widget` is in.
pub fn tell(widget: &impl IsA<gtk::Widget>, message: &str) {
    show_toast(widget, plain_toast(message));
}

/// Tells what did not work in the window `widget` is in.
pub fn tell_failure(widget: &impl IsA<gtk::Widget>, message: &str, error: &brama_dbus::Error) {
    show_toast(widget, Failure::new(message, error).toast(widget));
}

/// Whether Brama may change the rules now; asks for the password if not.
pub async fn unlocked(backends: &Backends) -> bool {
    matches!(
        backends.authority.access_level().await,
        Ok(AccessLevel::Unlocked)
    ) || backends.firewall.authorize_all().await.is_ok()
}

/// «Unlock»: asks for the password once, and re-reads either way.
pub fn unlock(host: Host, backends: Rc<Backends>) {
    glib::spawn_future_local(async move {
        if backends.firewall.authorize_all().await.is_err() {
            host.tell_failure(&Failure::not_unlocked());
        }
        (host.reload)();
    });
}

/// Carries out the actions, each in its zone, after unlocking once. `done`
/// is told when all of them worked.
pub fn run(
    host: Host,
    backends: Rc<Backends>,
    actions: Vec<(String, ZoneAction)>,
    done: Option<String>,
) {
    let Some(busy) = Busy::take() else {
        // Shows the state as it is, in place of the switch just moved.
        (host.reload)();
        return;
    };
    glib::spawn_future_local(async move {
        let failure = perform(&backends, &actions).await;
        drop(busy);
        match (failure, done) {
            (Some(failure), _) => host.tell_failure(&failure),
            (None, Some(done)) => host.tell(&done),
            (None, None) => {}
        }
        (host.reload)();
    });
}

/// The first thing that did not work, if any.
async fn perform(backends: &Backends, actions: &[(String, ZoneAction)]) -> Option<Failure> {
    if !unlocked(backends).await {
        return Some(Failure::not_unlocked());
    }
    for (zone, action) in actions {
        let failures = brama_dbus::apply_action(&backends.firewall, zone, action).await;
        if let (ZoneAction::OpenFor(item, seconds), true) = (action, failures.is_empty()) {
            backends.record_timed(zone, item, *seconds);
        }
        // What follows may rely on it, like closing for everyone after
        // opening for one address.
        if let Some(failure) = change_failure(&failures) {
            return Some(failure);
        }
    }
    None
}

fn change_failure(failures: &[ChangeFailure]) -> Option<Failure> {
    let first = failures.first()?;
    let message = if failures.len() > 1 {
        gettext("The change failed: {error}")
    } else {
        match first.layer {
            Layer::Runtime => {
                gettext("The change applies after the next start, but not now: {error}")
            }
            Layer::Permanent => {
                gettext("The change applies now, but not after the next start: {error}")
            }
        }
    };
    Some(Failure::new(&message, &first.error))
}

/// Before a change that makes firewalld load its saved rules again: unlocks,
/// lists the rules that are not saved and would be lost, and asks when there
/// are any. `why` says what makes the rules load again. Without the list
/// nothing is changed (docs/recon.md §9.1).
pub fn before_reload(host: Host, backends: Rc<Backends>, why: String, go: Rc<dyn Fn()>) {
    let Some(busy) = Busy::take() else {
        return;
    };
    glib::spawn_future_local(async move {
        if !unlocked(&backends).await {
            host.tell_failure(&Failure::not_unlocked());
            (host.reload)();
            return;
        }
        let lost = brama_dbus::runtime_only_rules(&backends.firewall, &backends.network).await;
        drop(busy);
        match lost {
            Ok(lost) if lost.is_empty() => go(),
            Ok(lost) => confirm_loss(&host, &why, go, &lost),
            Err(err) => host.tell_failure(&Failure::new(
                &gettext("Could not read the rules that would be lost: {error}"),
                &err,
            )),
        }
        (host.reload)();
    });
}

fn confirm_loss(host: &Host, why: &str, go: Rc<dyn Fn()>, lost: &[RuntimeOnly]) {
    let mut body = why.to_owned();
    body.push(' ');
    body.push_str(&gettext("These rules are not saved and will be lost:"));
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
    dialog.connect_response(Some("change"), move |_, _| go());
    dialog.present(Some(&host.parent));
}

/// Runs one change that is not a zone action, such as creating a service,
/// one at a time with the others.
pub fn run_change<F>(host: Host, change: F, failed: String, done: Option<String>)
where
    F: Future<Output = brama_dbus::Result<()>> + 'static,
{
    let Some(busy) = Busy::take() else {
        return;
    };
    glib::spawn_future_local(async move {
        let result = change.await;
        drop(busy);
        match (result, done) {
            (Err(err), _) => host.tell_failure(&Failure::new(&failed, &err)),
            (Ok(()), Some(done)) => host.tell(&done),
            (Ok(()), None) => {}
        }
        (host.reload)();
    });
}

fn runtime_only_text(item: &RuntimeOnly) -> String {
    let owner = match &item.owner {
        RuleOwner::Zone(zone) => labels::zone(zone),
        RuleOwner::Policy(policy) => gettext("Policy {policy}").replace("{policy}", policy),
    };
    let what = match (item.key.as_str(), &item.permanent) {
        ("interfaces", Some(zone)) => gettext("the connection {item} goes back to “{zone}”")
            .replace("{zone}", &labels::zone(zone)),
        ("interfaces", None) => gettext("the connection {item} gets no type"),
        ("services", _) => gettext("service {item}"),
        ("ports", _) => gettext("port {item}"),
        ("protocols", _) => gettext("protocol {item}"),
        ("source_ports", _) => gettext("source port {item}"),
        ("sources", _) => gettext("source {item}"),
        ("rules_str" | "rich_rules", _) => {
            return match brama_core::OwnRule::parse(&item.item) {
                Some(rule) => format!("{owner}: {}", labels::own_rule(&rule)),
                None => format!(
                    "{owner}: {}",
                    gettext("rule {item}").replace("{item}", &item.item)
                ),
            };
        }
        ("forward_ports", _) => gettext("port forwarding {item}"),
        ("icmp_blocks", _) => gettext("blocked ICMP type {item}"),
        (key, Some(permanent)) => format!("{key}: {{item}} ({permanent})"),
        (key, None) => format!("{key}: {{item}}"),
    };
    format!("{owner}: {}", what.replace("{item}", &item.item))
}
