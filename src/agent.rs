// SPDX-License-Identifier: GPL-3.0-or-later
//! The background agent: follows NetworkManager and firewalld by their
//! signals only (no polling, no journal, no sockets), asks about new
//! networks, tells about zone changes made not through Brama and keeps the
//! indicator up to date.
//!
//! It never shows a password dialog: it reads NetworkManager properties and
//! `info` methods of firewalld only (docs/recon.md §10.4). Zones change only
//! when the user presses a button of a notification.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use brama_core::{Alert, AlertSource, Guard, NetConnection, NetworkWatch, WatchEvent, ZoneChoice};
use brama_dbus::{FirewallBackend, NetworkBackend, SystemdBackend};
use futures_util::{Stream, StreamExt};
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::backends::{Backends, bridge_ports};
use crate::indicator::{Indicator, Status};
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
    indicator: Rc<Indicator>,
    /// Networks whose zone something else changed, with that zone, until
    /// the user opens Brama or the zone changes again.
    changed: RefCell<HashMap<String, Option<String>>>,
    ufw_monitor: RefCell<Option<gio::FileMonitor>>,
}

impl Agent {
    pub fn start(
        app: &adw::Application,
        backends: Rc<Backends>,
        indicator: Rc<Indicator>,
        ask_existing: bool,
    ) -> Rc<Self> {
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
            indicator,
            changed: RefCell::default(),
            ufw_monitor: RefCell::default(),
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
        // ufw sends no signals: its switch is a file.
        let weak = Rc::downgrade(&agent);
        agent.ufw_monitor.replace(crate::watch::follow_ufw(move || {
            if let Some(agent) = weak.upgrade() {
                agent.schedule_read();
            }
        }));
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

    /// The user looks at the window: changes of zones are seen.
    pub fn seen(self: &Rc<Self>) {
        if !self.changed.take().is_empty() {
            self.read();
        }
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
                    let told = events
                        .iter()
                        .any(|event| matches!(event, WatchEvent::Alert(_)));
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
                    agent.update_indicator(told).await;
                }
                Err(err) => eprintln!("brama-firewall: cannot read the networks: {err}"),
            }
            agent.reading.set(false);
            if agent.read_again.take() {
                agent.read();
            }
        });
    }

    /// Tells the indicator the state as a whole.
    async fn update_indicator(&self, told: bool) {
        let b = &self.backends;
        let read = async {
            let panic = b.firewall.query_panic().await?;
            let ufw = brama_core::ufw::ufw_active(
                b.systemd.unit_active(brama_core::ufw::UFW_UNIT).await?,
                crate::backends::ufw_conf().as_deref(),
            );
            let primary = b.network.primary_connection().await?;
            Ok::<_, brama_dbus::Error>((panic, ufw, primary))
        };
        let (panic, ufw, primary) = match read.await {
            Ok(read) => read,
            Err(err) => {
                eprintln!("brama-firewall: cannot read the state: {err}");
                return;
            }
        };
        let connections: Vec<NetConnection> = self.connections.borrow().values().cloned().collect();
        let changed = {
            let mut changed = self.changed.borrow_mut();
            // Disconnected, or changed once more: no longer the news.
            changed.retain(|uuid, zone| {
                connections
                    .iter()
                    .any(|c| &c.uuid == uuid && current_zone(c) == *zone)
            });
            connections
                .iter()
                .find(|c| changed.contains_key(&c.uuid))
                .map(|c| c.name.clone())
        };
        let status = Status {
            guard: Guard::new(panic, ufw, &connections, changed.as_deref()),
            // With the zone firewalld applies, which the primary connection
            // as NetworkManager tells it does not have.
            network: primary.map(|p| {
                connections
                    .iter()
                    .find(|c| c.uuid == p.uuid)
                    .cloned()
                    .unwrap_or(p)
            }),
            default_zone: self.default_zone(),
        };
        self.indicator.set_status(status, told);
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
                if visible_window(&app).is_none() {
                    let connections = self.connections.borrow();
                    if let Some(connection) = connections.get(&alert.uuid) {
                        self.changed
                            .borrow_mut()
                            .insert(alert.uuid.clone(), current_zone(connection));
                    }
                }
                app.send_notification(Some(&alert_id(&alert.uuid)), &zone_alert(&alert));
            }
        }
    }
}

/// The zone that filters the connection now, by whoever set it.
fn current_zone(connection: &NetConnection) -> Option<String> {
    connection
        .effective_zone
        .clone()
        .or_else(|| connection.configured_zone.clone())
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
            gettext("What kind of network is it? Until you choose, it is treated as “{zone}”.")
                .replace("{zone}", &labels::zone(zone))
        }
        None => gettext("What kind of network is it?"),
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
            Some(zone) => gettext("Another program changed the type of “{network}” to “{zone}”")
                .replace("{zone}", &labels::zone(zone)),
            None => gettext("Another program cleared the type of “{network}”"),
        },
        AlertSource::Firewall => {
            gettext("Another program changed the type of “{network}” to “{zone}”")
                .replace("{zone}", &zone_name(alert.zone.as_deref()))
        }
    }
    .replace("{network}", &alert.name);
    let notification = gio::Notification::new(&title);

    let mut body = Vec::new();
    if alert.urgent {
        body.push(gettext(
            "Everything is let in from this network now: any device on it can connect to every program that waits for connections.",
        ));
    }
    match alert.source {
        AlertSource::NetworkManager => body.push(
            gettext("Before, it was “{zone}”.")
                .replace("{zone}", &zone_name(alert.previous.as_deref())),
        ),
        AlertSource::Firewall => body.push(
            gettext(
                "You chose “{zone}”, but the change was made directly in the firewall ({interface}).",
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
                    None => gettext("Clear the Type Again"),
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
