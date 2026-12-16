// SPDX-License-Identifier: GPL-3.0-or-later
//! The process: one GApplication with or without a window.
//!
//! - `brama-firewall --background` (autostart) starts without a window.
//! - Opening from the launcher shows the window in the running process.
//! - With the GSettings key `background` on, closing the window keeps the
//!   process (hold); with it off, the process ends with its last window.
//! - Autostart follows the key through the Background portal
//!   (docs/recon.md §10.1).
//! - The actions of notifications are D-Bus activatable, so they work even
//!   when no process is running (docs/recon.md §10.3).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use adw::prelude::*;
use brama_core::ZoneChoice;
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::agent::{self, Agent};
use crate::backends::Backends;
use crate::config;
use crate::window::BramaWindow;

const BACKGROUND_KEY: &str = "background";

#[derive(Default)]
struct Brama {
    /// `--background`: no window at start; networks already connected are
    /// asked about.
    background_start: Cell<bool>,
    settings: RefCell<Option<gio::Settings>>,
    hold: RefCell<Option<gio::ApplicationHoldGuard>>,
    agent: RefCell<Option<Rc<Agent>>>,
}

pub fn run() -> glib::ExitCode {
    let app = adw::Application::builder()
        .application_id(config::APP_ID)
        .resource_base_path(config::RESOURCE_BASE_PATH)
        .build();
    // Help text: printed before the locale is set up, so in English.
    app.add_main_option(
        "background",
        glib::Char::from(0),
        glib::OptionFlags::NONE,
        glib::OptionArg::None,
        "Start without a window, to watch for new networks",
        None,
    );

    let brama = Rc::new(Brama::default());

    let b = brama.clone();
    app.connect_handle_local_options(move |app, options| {
        if !options.contains("background") {
            return std::ops::ControlFlow::Continue(());
        }
        b.background_start.set(true);
        if let Err(err) = app.register(gio::Cancellable::NONE) {
            eprintln!("brama-firewall: {err}");
            return std::ops::ControlFlow::Break(glib::ExitCode::FAILURE);
        }
        // Already running: nothing to start, and no window to show.
        if app.is_remote() {
            std::ops::ControlFlow::Break(glib::ExitCode::SUCCESS)
        } else {
            std::ops::ControlFlow::Continue(())
        }
    });

    let b = brama.clone();
    app.connect_startup(move |app| {
        glib::set_application_name(&gettext("Brama Firewall"));
        b.startup(app);
    });

    let b = brama.clone();
    app.connect_activate(move |app| {
        if b.background_start.replace(false) {
            // Without a window. With the key off the process ends once the
            // autostart is turned off (no hold).
            return;
        }
        show_window(app);
    });

    app.run()
}

impl Brama {
    fn startup(self: &Rc<Self>, app: &adw::Application) {
        self.add_actions(app);

        // A missing schema would abort the process in gio::Settings::new.
        let schema = gio::SettingsSchemaSource::default()
            .and_then(|source| source.lookup(config::APP_ID, true));
        if schema.is_some() {
            let settings = gio::Settings::new(config::APP_ID);
            let b = Rc::downgrade(self);
            let a = app.downgrade();
            settings.connect_changed(Some(BACKGROUND_KEY), move |_, _| {
                if let (Some(b), Some(app)) = (b.upgrade(), a.upgrade()) {
                    b.apply_background(&app);
                }
            });
            self.settings.replace(Some(settings));
        } else {
            eprintln!(
                "brama-firewall: settings schema {} not installed",
                config::APP_ID
            );
        }
        self.apply_background(app);

        let b = Rc::downgrade(self);
        let a = app.downgrade();
        let ask_existing = self.background_start.get();
        glib::spawn_future_local(async move {
            match Backends::shared().await {
                Ok(backends) => {
                    if let (Some(b), Some(app)) = (b.upgrade(), a.upgrade()) {
                        b.agent
                            .replace(Some(Agent::start(&app, backends, ask_existing)));
                    }
                }
                Err(err) => eprintln!("brama-firewall: cannot connect to the system bus: {err}"),
            }
        });
    }

    fn background(&self) -> bool {
        self.settings
            .borrow()
            .as_ref()
            .is_some_and(|s| s.boolean(BACKGROUND_KEY))
    }

    /// Holds the process and turns autostart on, or lets both go.
    fn apply_background(&self, app: &adw::Application) {
        let background = self.background();
        if background {
            if self.hold.borrow().is_none() {
                self.hold.replace(Some(app.hold()));
            }
        } else {
            self.hold.replace(None);
        }

        // Kept alive until the portal answers, even with the key off.
        let guard = app.hold();
        glib::spawn_future_local(async move {
            let commandline = [config::BIN_PATH, "--background"];
            let reason = gettext("Watch for new networks and zone changes made not through Brama");
            if let Err(err) =
                brama_dbus::request_background(config::APP_ID, background, &commandline, &reason)
                    .await
            {
                eprintln!("brama-firewall: cannot set up autostart: {err}");
            }
            drop(guard);
        });
    }

    fn agent(&self) -> Option<Rc<Agent>> {
        self.agent.borrow().clone()
    }

    fn add_actions(self: &Rc<Self>, app: &adw::Application) {
        let classify = gio::ActionEntry::builder("classify-network")
            .parameter_type(Some(&<(String, String)>::static_variant_type()))
            .activate(move |app: &adw::Application, _, parameter| {
                let Some((uuid, zone)) = parameter.and_then(|p| p.get::<(String, String)>()) else {
                    return;
                };
                // Only the three choices of the question.
                if ZoneChoice::from_zone(&zone).is_none() {
                    return;
                }
                app.withdraw_notification(&agent::question_id(&uuid));
                set_zone(app, uuid, zone);
            })
            .build();

        let b = Rc::downgrade(self);
        let ask = gio::ActionEntry::builder("ask-network")
            .parameter_type(Some(glib::VariantTy::STRING))
            .activate(move |app: &adw::Application, _, parameter| {
                let Some(uuid) = parameter.and_then(|p| p.get::<String>()) else {
                    return;
                };
                let window = show_window(app);
                window.show_section("overview");
                let agent = b.upgrade().and_then(|b| b.agent());
                let Some(agent) = agent else {
                    return;
                };
                if let Some(connection) = agent.connection(&uuid) {
                    app.withdraw_notification(&agent::question_id(&uuid));
                    window.ask_network(&connection, agent.backends());
                }
            })
            .build();

        let revert = gio::ActionEntry::builder("revert-zone")
            .parameter_type(Some(&<(String, String)>::static_variant_type()))
            .activate(move |app: &adw::Application, _, parameter| {
                let Some((uuid, zone)) = parameter.and_then(|p| p.get::<(String, String)>()) else {
                    return;
                };
                // Brama never moves a network to trusted itself.
                if zone == brama_core::TRUSTED_ZONE {
                    return;
                }
                app.withdraw_notification(&agent::alert_id(&uuid));
                set_zone(app, uuid, zone);
            })
            .build();

        let overview = gio::ActionEntry::builder("show-overview")
            .activate(move |app: &adw::Application, _, _| {
                show_window(app).show_section("overview");
            })
            .build();

        let explain = gio::ActionEntry::builder("explain-zone")
            .parameter_type(Some(
                &<(String, String, String, String)>::static_variant_type(),
            ))
            .activate(move |app: &adw::Application, _, parameter| {
                let Some((network, interface, zone, expected)) =
                    parameter.and_then(|p| p.get::<(String, String, String, String)>())
                else {
                    return;
                };
                let window = show_window(app);
                window.show_section("overview");
                window.explain_zone(&network, &interface, &zone, &expected);
            })
            .build();

        app.add_action_entries([classify, ask, revert, overview, explain]);
    }
}

/// The window of the process, created if there is none, and presented.
fn show_window(app: &adw::Application) -> BramaWindow {
    let window = agent::windows(app)
        .into_iter()
        .next()
        .unwrap_or_else(|| BramaWindow::new(app));
    window.present();
    window
}

/// A zone chosen in a notification. Without a window a failure is told by a
/// notification as well. The process stays until NetworkManager answers.
fn set_zone(app: &adw::Application, uuid: String, zone: String) {
    let guard = app.hold();
    let app = app.downgrade();
    glib::spawn_future_local(async move {
        let result = match Backends::shared().await {
            Ok(backends) => backends.set_network_zone(&uuid, &zone).await,
            Err(err) => Err(err),
        };
        if let (Err(err), Some(app)) = (result, app.upgrade()) {
            let notification = gio::Notification::new(&gettext("Could not change the zone"));
            notification.set_body(Some(&err.to_string()));
            app.send_notification(Some(agent::ERROR_ID), &notification);
        }
        drop(guard);
    });
}
