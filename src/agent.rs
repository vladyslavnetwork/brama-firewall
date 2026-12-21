// SPDX-License-Identifier: GPL-3.0-or-later
//! The background agent: follows NetworkManager and firewalld by their
//! signals only (no polling, no journal, no sockets), asks about new
//! networks and tells about zone changes made not through Brama.
//!
//! It never shows a password dialog: it reads NetworkManager properties and
//! `info` methods of firewalld only (docs/recon.md §10.4). Zones change only
//! when the user presses a button of a notification.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use brama_core::{Alert, AlertSource, NetConnection, NetworkWatch, WatchEvent, ZoneChoice};
use brama_dbus::{FirewallBackend, NetworkBackend};
use futures_util::{Stream, StreamExt};
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::backends::{Backends, bridge_ports};
use crate::journal_watch::now;
use crate::labels;
use crate::window::BramaWindow;

/// Between NetworkManager's signal and firewalld's the two disagree for a
/// moment (docs/recon.md §10.4): the state is read once the signals settle.
const SETTLE: Duration = Duration::from_millis(500);

pub fn question_id(uuid: &str) -> String {
    format!("question-{uuid}")
}

pub fn alert_id(uuid: &str) -> String {
    format!("zone-{uuid}")
}

pub const ERROR_ID: &str = "error";

pub struct Agent {
    app: glib::WeakRef<adw::Application>,
    backends: Rc<Backends>,
    watch: RefCell<NetworkWatch>,
    /// Started at login: the networks already connected are asked about.
    ask_existing: Cell<bool>,
    timer: RefCell<Option<glib::SourceId>>,
    reading: Cell<bool>,
    read_again: Cell<bool>,
    /// The latest reading, for the actions of notifications.
    connections: RefCell<HashMap<String, NetConnection>>,
    default_zone: RefCell<Option<String>>,
}

impl Agent {
    pub fn start(app: &adw::Application, backends: Rc<Backends>, ask_existing: bool) -> Rc<Self> {
        let agent = Rc::new(Self {
            app: app.downgrade(),
            backends,
            watch: RefCell::default(),
            ask_existing: Cell::new(ask_existing),
            timer: RefCell::default(),
            reading: Cell::new(false),
            read_again: Cell::new(false),
            connections: RefCell::default(),
            default_zone: RefCell::default(),
        });
        let backends = agent.backends.clone();
        let weak = Rc::downgrade(&agent);
        glib::spawn_future_local(async move {
            follow(backends.firewall.events().await, "firewalld", weak).await;
        });
        let backends = agent.backends.clone();
        let weak = Rc::downgrade(&agent);
        glib::spawn_future_local(async move {
            follow(backends.network.events().await, "NetworkManager", weak).await;
        });
        agent.read();
        agent
    }

    pub fn backends(&self) -> Rc<Backends> {
        self.backends.clone()
    }

    /// The active connection `uuid` as last read.
    pub fn connection(&self, uuid: &str) -> Option<NetConnection> {
        self.connections.borrow().get(uuid).cloned()
    }

    pub fn default_zone(&self) -> Option<String> {
        self.default_zone.borrow().clone()
    }

    fn schedule_read(self: &Rc<Self>) {
        if let Some(timer) = self.timer.take() {
            timer.remove();
        }
        let weak = Rc::downgrade(self);
        let timer = glib::timeout_add_local_once(SETTLE, move || {
            if let Some(agent) = weak.upgrade() {
                // Fired: the source is gone, so it must not be removed.
                agent.timer.replace(None);
                agent.read();
            }
        });
        self.timer.replace(Some(timer));
    }

    fn read(self: &Rc<Self>) {
        if self.reading.replace(true) {
            self.read_again.set(true);
            return;
        }
        let agent = self.clone();
        glib::spawn_future_local(async move {
            let b = &agent.backends;
            match brama_dbus::load_connections(&b.firewall, &b.network, &bridge_ports()).await {
                Ok(state) => {
                    let events = agent.watch.borrow_mut().update(
                        state.connections.clone(),
                        state.default_zone.as_deref(),
                        &mut b.own_changes.borrow_mut(),
                        now(),
                        agent.ask_existing.get(),
                    );
                    agent.ask_existing.set(false);
                    agent.connections.replace(
                        state
                            .connections
                            .into_iter()
                            .map(|c| (c.uuid.clone(), c))
                            .collect(),
                    );
                    agent.default_zone.replace(state.default_zone);
                    for event in events {
                        agent.handle(event);
                    }
                }
                Err(err) => eprintln!("brama-firewall: cannot read the networks: {err}"),
            }
            agent.reading.set(false);
            if agent.read_again.take() {
                agent.read();
            }
        });
    }

    fn handle(&self, event: WatchEvent) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        match event {
            WatchEvent::Ask(connection) => match visible_window(&app) {
                // The window is open: ask right there.
                Some(window) => window.ask_network(&connection, self.backends.clone()),
                None => app.send_notification(
                    Some(&question_id(&connection.uuid)),
                    &question(&connection, self.default_zone().as_deref()),
                ),
            },
            WatchEvent::Answered(uuid) => {
                app.withdraw_notification(&question_id(&uuid));
                for window in windows(&app) {
                    window.answered(&uuid);
                }
            }
            WatchEvent::Alert(alert) => {
                app.send_notification(Some(&alert_id(&alert.uuid)), &zone_alert(&alert));
            }
        }
    }
}

async fn follow<S: Stream + Unpin>(
    events: brama_dbus::Result<S>,
    what: &str,
    agent: std::rc::Weak<Agent>,
) {
    match events {
        Ok(mut events) => {
            while events.next().await.is_some() {
                let Some(agent) = agent.upgrade() else {
                    break;
                };
                agent.schedule_read();
            }
        }
        Err(err) => eprintln!("brama-firewall: {what} signals: {err}"),
    }
}

pub fn windows(app: &adw::Application) -> Vec<BramaWindow> {
    app.windows()
        .into_iter()
        .filter_map(|w| w.downcast::<BramaWindow>().ok())
        .collect()
}

fn visible_window(app: &adw::Application) -> Option<BramaWindow> {
    windows(app).into_iter().find(|w| w.is_visible())
}

/// «You connected to “…”. What is this network?» with the three choices.
fn question(connection: &NetConnection, default_zone: Option<&str>) -> gio::Notification {
    let notification = gio::Notification::new(
        &gettext("You connected to “{network}”").replace("{network}", &connection.name),
    );
    notification.set_body(Some(&match default_zone {
        Some(zone) => {
            gettext("What is this network? Until you choose, the default zone “{zone}” applies.")
                .replace("{zone}", &labels::zone(zone))
        }
        None => gettext("What is this network? Until you choose, the default zone applies."),
    }));
    // GNOME Shell shows three buttons at most (docs/recon.md §10.3).
    for choice in ZoneChoice::ALL {
        notification.add_button_with_target_value(
            &labels::zone_choice(choice),
            "app.classify-network",
            Some(&(connection.uuid.as_str(), choice.zone()).to_variant()),
        );
    }
    notification.set_default_action_and_target_value(
        "app.ask-network",
        Some(&connection.uuid.to_variant()),
    );
    notification
}

fn zone_name(zone: Option<&str>) -> String {
    match zone {
        Some(zone) => labels::zone(zone),
        None => gettext("Not chosen"),
    }
}

/// «The zone of “…” was changed to “…” not through Brama».
fn zone_alert(alert: &Alert) -> gio::Notification {
    let title = match alert.source {
        AlertSource::NetworkManager => match &alert.zone {
            Some(zone) => gettext("Zone of “{network}” changed to “{zone}” not through Brama")
                .replace("{zone}", &labels::zone(zone)),
            None => gettext("Zone of “{network}” cleared not through Brama"),
        },
        AlertSource::Firewall => {
            gettext("Zone of “{network}” changed to “{zone}” outside NetworkManager")
                .replace("{zone}", &zone_name(alert.zone.as_deref()))
        }
    }
    .replace("{network}", &alert.name);
    let notification = gio::Notification::new(&title);

    let mut body = Vec::new();
    if alert.urgent {
        body.push(gettext(
            "Everything coming in from this network is now allowed: any device on it can reach every service of this computer.",
        ));
    }
    match alert.source {
        AlertSource::NetworkManager => body.push(
            gettext("Changed in NetworkManager; before, it was “{zone}”.")
                .replace("{zone}", &zone_name(alert.previous.as_deref())),
        ),
        AlertSource::Firewall => body.push(
            gettext(
                "The interface {interface} was moved directly in firewalld; NetworkManager means it to be in “{zone}”.",
            )
            .replace("{interface}", alert.interface.as_deref().unwrap_or_default())
            .replace("{zone}", &zone_name(alert.previous.as_deref())),
        ),
    }
    notification.set_body(Some(&body.join(" ")));
    if alert.urgent {
        notification.set_priority(gio::NotificationPriority::Urgent);
    }

    match alert.source {
        AlertSource::NetworkManager => {
            if alert.revertible() {
                let previous = alert.previous.as_deref().unwrap_or_default();
                let label = match &alert.previous {
                    Some(zone) => gettext("Return “{zone}”").replace("{zone}", &labels::zone(zone)),
                    None => gettext("Clear the Zone Again"),
                };
                notification.add_button_with_target_value(
                    &label,
                    "app.revert-zone",
                    Some(&(alert.uuid.as_str(), previous).to_variant()),
                );
            }
            notification.add_button(&gettext("Open"), "app.show-overview");
            notification.set_default_action("app.show-overview");
        }
        AlertSource::Firewall => {
            // No changeZoneOfInterface (docs/architecture.md): explain how
            // to return the zone instead.
            let target = (
                alert.name.as_str(),
                alert.interface.as_deref().unwrap_or_default(),
                alert.zone.as_deref().unwrap_or_default(),
                alert.previous.as_deref().unwrap_or_default(),
            )
                .to_variant();
            notification.add_button_with_target_value(
                &gettext("Open"),
                "app.explain-zone",
                Some(&target),
            );
            notification.set_default_action_and_target_value("app.explain-zone", Some(&target));
        }
    }
    notification
}
