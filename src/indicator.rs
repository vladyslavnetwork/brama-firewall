// SPDX-License-Identifier: GPL-3.0-or-later
//! The state of the firewall outside the window: an icon with a menu in the
//! top bar where there is one that shows them (Ubuntu's AppIndicator
//! extension, KDE), notifications everywhere else. Which of the two is
//! decided anew whenever the panel comes or goes (docs/recon.md §14.1).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use adw::prelude::*;
use brama_core::{Concern, Guard, NetConnection, SwitcherState, ZoneChoice};
use brama_dbus::{Tray, TrayEvent, TrayItem, TrayState};
use futures_util::StreamExt;
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::config;
use crate::labels;
use crate::settings::INDICATOR_KEY;

const STATE_ID: &str = "state";

const OPEN: &str = "open";
const BLOCK: &str = "block";
const UNBLOCK: &str = "unblock";
const PREFERENCES: &str = "preferences";
/// Before the zone of a network type.
const ZONE: &str = "zone:";

/// What the background agent knows, as far as the indicator shows it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Status {
    pub guard: Guard,
    /// NetworkManager's primary connection.
    pub network: Option<NetConnection>,
    pub default_zone: Option<String>,
}

pub struct Indicator {
    app: glib::WeakRef<adw::Application>,
    settings: Option<gio::Settings>,
    /// `None` until the state is read for the first time.
    status: RefCell<Option<Status>>,
    /// Something shows StatusNotifierItems.
    panel: Cell<bool>,
    tray: RefCell<Option<Rc<Tray>>>,
    /// Bumped with every icon put up or taken down: a slower earlier one is
    /// dropped.
    generation: Cell<u64>,
}

impl Indicator {
    pub fn start(app: &adw::Application, settings: Option<gio::Settings>) -> Rc<Self> {
        let indicator = Rc::new(Self {
            app: app.downgrade(),
            settings,
            status: RefCell::default(),
            panel: Cell::new(false),
            tray: RefCell::default(),
            generation: Cell::new(0),
        });
        if let Some(settings) = &indicator.settings {
            let weak = Rc::downgrade(&indicator);
            settings.connect_changed(Some(INDICATOR_KEY), move |_, _| {
                if let Some(indicator) = weak.upgrade() {
                    indicator.apply();
                }
            });
        }
        let weak = Rc::downgrade(&indicator);
        glib::spawn_future_local(async move {
            let mut changes = match brama_dbus::panel_changes().await {
                Ok(changes) => changes,
                Err(err) => {
                    eprintln!("brama-firewall: cannot look for the panel: {err}");
                    return;
                }
            };
            while let Some(shown) = changes.next().await {
                let Some(indicator) = weak.upgrade() else {
                    return;
                };
                indicator.panel.set(shown);
                indicator.apply();
            }
        });
        indicator
    }

    fn wanted(&self) -> bool {
        self.panel.get()
            && self
                .settings
                .as_ref()
                .is_none_or(|settings| settings.boolean(INDICATOR_KEY))
    }

    /// Takes in what the agent read. `told`: a notification about this
    /// change is shown already.
    pub fn set_status(self: &Rc<Self>, status: Status, told: bool) {
        let before = self.status.replace(Some(status.clone()));
        if before.as_ref() == Some(&status) {
            return;
        }
        let worse = before.map(|s| s.guard).unwrap_or_default() != status.guard;
        if worse && !self.wanted() {
            self.notify(&status.guard, told);
        }
        self.apply();
    }

    /// Puts the icon up, brings it up to date, or takes it down.
    fn apply(self: &Rc<Self>) {
        let state = self.status.borrow().as_ref().map(tray_state);
        let Some(state) = state.filter(|_| self.wanted()) else {
            self.generation.set(self.generation.get().wrapping_add(1));
            self.tray.replace(None);
            return;
        };
        // The panel tells it from now on.
        if let Some(app) = self.app.upgrade() {
            app.withdraw_notification(STATE_ID);
        }
        let shown = self.tray.borrow().clone();
        if let Some(tray) = shown {
            glib::spawn_future_local(async move {
                if let Err(err) = tray.update(state).await {
                    eprintln!("brama-firewall: indicator: {err}");
                }
            });
            return;
        }
        let generation = self.generation.get().wrapping_add(1);
        self.generation.set(generation);
        let weak = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            let result = Tray::show(config::APP_ID, state.clone()).await;
            let Some(indicator) = weak.upgrade() else {
                return;
            };
            if indicator.generation.get() != generation {
                return;
            }
            let (tray, events) = match result {
                Ok(shown) => shown,
                Err(err) => {
                    eprintln!("brama-firewall: indicator: {err}");
                    return;
                }
            };
            indicator.tray.replace(Some(Rc::new(tray)));
            let app = indicator.app.clone();
            glib::spawn_future_local(follow(app, events));
            // The state may have changed while the icon was put up.
            let latest = indicator.status.borrow().as_ref().map(tray_state);
            if latest.is_some_and(|latest| latest != state) {
                indicator.apply();
            }
        });
    }

    /// Without the icon a change for the worse is told once.
    fn notify(&self, guard: &Guard, told: bool) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let body = match guard {
            Guard::Fine => {
                app.withdraw_notification(STATE_ID);
                return;
            }
            // The alert about the zone says it, with buttons.
            Guard::Warning(Concern::ZoneChanged(_)) => return,
            Guard::Warning(Concern::Trusted(_)) if told => return,
            Guard::Warning(Concern::Ufw) => {
                gettext("Two firewalls work at once: what Brama shows may be wrong.")
            }
            Guard::Warning(Concern::Trusted(_)) => gettext(
                "Any device on this network can connect to every program that waits for connections.",
            ),
            Guard::Blocked => {
                gettext("Nothing gets in or out of this computer until you unblock it.")
            }
        };
        let notification = gio::Notification::new(&guard_text(guard));
        notification.set_body(Some(&body));
        notification.set_priority(gio::NotificationPriority::High);
        notification.set_default_action("app.show-overview");
        app.send_notification(Some(STATE_ID), &notification);
    }
}

async fn follow(
    app: glib::WeakRef<adw::Application>,
    mut events: brama_dbus::EventStream<TrayEvent>,
) {
    // Ends when the icon is taken down.
    while let Some(event) = events.next().await {
        let Some(app) = app.upgrade() else {
            return;
        };
        let action = match &event {
            TrayEvent::Activated => ("show-window", None),
            TrayEvent::Chosen(id) => match id.as_str() {
                OPEN => ("show-window", None),
                BLOCK => ("ask-panic", Some(true.to_variant())),
                UNBLOCK => ("ask-panic", Some(false.to_variant())),
                PREFERENCES => ("preferences", None),
                id => match id.strip_prefix(ZONE).and_then(|rest| rest.split_once(':')) {
                    Some((zone, uuid)) => (
                        "classify-network",
                        Some((uuid.to_owned(), zone.to_owned()).to_variant()),
                    ),
                    None => continue,
                },
            },
        };
        gio::prelude::ActionGroupExt::activate_action(&app, action.0, action.1.as_ref());
    }
}

/// The state in a few words.
pub fn guard_text(guard: &Guard) -> String {
    match guard {
        Guard::Fine => gettext("The firewall protects this computer"),
        Guard::Warning(Concern::Ufw) => gettext("Attention: a second firewall is on (ufw)"),
        Guard::Warning(Concern::Trusted(network)) => {
            gettext("Attention: everything is let in from “{network}”")
                .replace("{network}", network)
        }
        Guard::Warning(Concern::ZoneChanged(network)) => {
            gettext("Attention: another program changed the type of “{network}”")
                .replace("{network}", network)
        }
        Guard::Blocked => gettext("Everything is blocked"),
    }
}

/// The icon of a state; each has a shape and a colour of its own.
pub fn guard_icon(guard: &Guard) -> String {
    let state = match guard {
        Guard::Fine => "ok",
        Guard::Warning(_) => "warning",
        Guard::Blocked => "blocked",
    };
    format!("{}-{state}-symbolic", config::APP_ID)
}

/// «Hello — Work».
fn network_text(status: &Status) -> Option<String> {
    let network = status.network.as_ref()?;
    Some(match network.zone(status.default_zone.as_deref()) {
        Some((zone, _)) => format!("{} — {}", network.name, labels::zone(&zone)),
        None => network.name.clone(),
    })
}

fn tray_state(status: &Status) -> TrayState {
    let state = guard_text(&status.guard);
    let network = network_text(status);
    let mut menu = vec![TrayItem::Label(state.clone())];
    menu.push(TrayItem::Action {
        id: OPEN.to_owned(),
        label: gettext("Open Brama"),
    });
    menu.push(TrayItem::Separator);
    menu.push(TrayItem::Label(match &network {
        Some(network) => network.clone(),
        None => gettext("Not connected to a network"),
    }));
    // The same choice as on the overview, for a network of the user's.
    if let Some(connection) = status.network.as_ref().filter(|c| c.is_users()) {
        let chosen = SwitcherState::from_configured_zone(connection.configured_zone.as_deref());
        for choice in ZoneChoice::ALL {
            menu.push(TrayItem::Choice {
                id: format!("{ZONE}{}:{}", choice.zone(), connection.uuid),
                label: labels::zone_choice(choice),
                chosen: chosen.selected() == Some(choice),
            });
        }
    }
    menu.push(TrayItem::Separator);
    menu.push(if status.guard == Guard::Blocked {
        TrayItem::Action {
            id: UNBLOCK.to_owned(),
            label: gettext("Unblock Everything…"),
        }
    } else {
        TrayItem::Action {
            id: BLOCK.to_owned(),
            label: gettext("Block Everything…"),
        }
    });
    menu.push(TrayItem::Action {
        id: PREFERENCES.to_owned(),
        label: gettext("Preferences"),
    });
    TrayState {
        title: gettext("Brama Firewall"),
        icon: guard_icon(&status.guard),
        description: match network {
            Some(network) => format!("{state} · {network}"),
            None => state,
        },
        attention: status.guard != Guard::Fine,
        menu,
    }
}
