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
//! - «Restart» (after a change of language) ends `run` and gives `main` what
//!   to start in place of this process (docs/recon.md §11.3).
//! - After an upgrade of the package the process starts the new program the
//!   same way, once no window is shown (`upgrade`).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use adw::prelude::*;
use brama_core::ZoneChoice;
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::agent::{self, Agent};
use crate::backends::Backends;
use crate::config;
use crate::failure;
use crate::indicator::Indicator;
use crate::settings::{self, BACKGROUND_KEY, WELCOME_KEY};
use crate::upgrade::UpgradeWatch;
use crate::window::BramaWindow;

const REPOSITORY: &str = "https://github.com/vladyslavnetwork/brama-firewall";

#[derive(Default)]
struct Brama {
    /// `--background`: no window at start; networks already connected are
    /// asked about.
    background_start: Cell<bool>,
    settings: RefCell<Option<gio::Settings>>,
    hold: RefCell<Option<gio::ApplicationHoldGuard>>,
    agent: RefCell<Option<Rc<Agent>>>,
    /// The session bus connection that owns the application's name.
    connection: RefCell<Option<gio::DBusConnection>>,
    upgrade: RefCell<Option<Rc<UpgradeWatch>>>,
    /// Set by «Restart»: the arguments of the process to start.
    restart: RefCell<Option<Vec<String>>>,
}

/// What `main` starts in place of this process after `run`.
pub struct Restart {
    pub args: Vec<String>,
    /// To give up the application's name before the new process asks for it.
    pub connection: Option<gio::DBusConnection>,
}

impl Restart {
    /// Releases the name and waits for the bus to confirm it, so the new
    /// process becomes the primary instance, not a remote of this one.
    pub fn release_name(&self) {
        let Some(connection) = &self.connection else {
            return;
        };
        let result = connection.call_sync(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "ReleaseName",
            Some(&(config::APP_ID,).to_variant()),
            None,
            gio::DBusCallFlags::NONE,
            -1,
            gio::Cancellable::NONE,
        );
        if let Err(err) = result {
            eprintln!("brama-firewall: cannot release the bus name: {err}");
        }
    }
}

pub fn run() -> (glib::ExitCode, Option<Restart>) {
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
        let window = b.show_window(app);
        b.welcome(&window);
    });

    let code = app.run();
    let restart = brama.restart.take().map(|args| Restart {
        args,
        connection: brama.connection.take(),
    });
    (code, restart)
}

impl Brama {
    fn startup(self: &Rc<Self>, app: &adw::Application) {
        self.connection.replace(app.dbus_connection());
        self.add_actions(app);
        app.set_accels_for_action("app.preferences", &["<Control>comma"]);

        if let Some(settings) = settings::open() {
            let b = Rc::downgrade(self);
            let a = app.downgrade();
            settings.connect_changed(Some(BACKGROUND_KEY), move |_, _| {
                if let (Some(b), Some(app)) = (b.upgrade(), a.upgrade()) {
                    b.apply_background(&app);
                }
            });
            self.settings.replace(Some(settings));
        }
        self.apply_background(app);

        let b = Rc::downgrade(self);
        self.upgrade.replace(UpgradeWatch::start(app, move |app| {
            if let Some(b) = b.upgrade() {
                b.start_again(app, vec!["--background".to_owned()]);
            }
        }));

        let b = Rc::downgrade(self);
        let a = app.downgrade();
        let ask_existing = self.background_start.get();
        let indicator = Indicator::start(app, self.settings.borrow().clone());
        glib::spawn_future_local(async move {
            match Backends::shared().await {
                Ok(backends) => {
                    if let (Some(b), Some(app)) = (b.upgrade(), a.upgrade()) {
                        b.agent.replace(Some(Agent::start(
                            &app,
                            backends,
                            indicator,
                            ask_existing,
                        )));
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
            let reason = gettext("Watch for new networks and for changes made by other programs");
            if let Err(err) =
                brama_dbus::request_background(config::APP_ID, background, &commandline, &reason)
                    .await
            {
                eprintln!("brama-firewall: cannot set up autostart: {err}");
            }
            drop(guard);
        });
    }

    /// The window, presented; what the indicator warned about is seen then.
    fn show_window(&self, app: &adw::Application) -> BramaWindow {
        let window = show_window(app);
        if let Some(agent) = self.agent() {
            agent.seen();
        }
        window
    }

    /// «How It Works» comes by itself once.
    fn welcome(&self, window: &BramaWindow) {
        let settings = self.settings.borrow().clone();
        if let Some(settings) = settings
            && !settings.boolean(WELCOME_KEY)
        {
            settings::set_boolean(&settings, WELCOME_KEY, true);
            crate::welcome::present(window);
        }
    }

    /// Ends the main loop; `main` starts the installed program with `args`.
    fn start_again(&self, app: &adw::Application, args: Vec<String>) {
        self.restart.replace(Some(args));
        app.quit();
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

        let b = Rc::downgrade(self);
        let overview = gio::ActionEntry::builder("show-overview")
            .activate(move |app: &adw::Application, _, _| {
                if let Some(b) = b.upgrade() {
                    b.show_window(app).show_section("overview");
                }
            })
            .build();

        // From the indicator: the window as it was left.
        let b = Rc::downgrade(self);
        let open = gio::ActionEntry::builder("show-window")
            .activate(move |app: &adw::Application, _, _| {
                if let Some(b) = b.upgrade() {
                    let window = b.show_window(app);
                    b.welcome(&window);
                }
            })
            .build();

        // From the indicator too: the question is asked in the window.
        let ask_panic = gio::ActionEntry::builder("ask-panic")
            .parameter_type(Some(glib::VariantTy::BOOLEAN))
            .activate(move |app: &adw::Application, _, parameter| {
                if let Some(block) = parameter.and_then(|p| p.get::<bool>()) {
                    show_window(app).ask_panic(block);
                }
            })
            .build();

        let welcome = gio::ActionEntry::builder("how-it-works")
            .activate(move |app: &adw::Application, _, _| {
                crate::welcome::present(&show_window(app));
            })
            .build();

        let report = gio::ActionEntry::builder("report-problem")
            .activate(move |app: &adw::Application, _, _| {
                let window = show_window(app);
                let shown = window.clone();
                gtk::UriLauncher::new(&format!("{REPOSITORY}/issues")).launch(
                    Some(&window),
                    gio::Cancellable::NONE,
                    move |result| {
                        if let Err(err) = result
                            && !err.matches(gtk::DialogError::Dismissed)
                        {
                            crate::actions::tell(&shown, &gettext("Could not open the browser"));
                            eprintln!("brama-firewall: {err}");
                        }
                    },
                );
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

        let preferences = gio::ActionEntry::builder("preferences")
            .activate(move |app: &adw::Application, _, _| {
                crate::preferences::present(&show_window(app));
            })
            .build();

        let about = gio::ActionEntry::builder("about")
            .activate(move |app: &adw::Application, _, _| {
                present_about(&show_window(app));
            })
            .build();

        // The same process starts again: with its window if one is shown,
        // otherwise in the background.
        let b = Rc::downgrade(self);
        let restart = gio::ActionEntry::builder("restart")
            .activate(move |app: &adw::Application, _, _| {
                let Some(b) = b.upgrade() else {
                    return;
                };
                let shown = agent::windows(app).iter().any(|w| w.is_visible());
                let args = if shown {
                    Vec::new()
                } else {
                    vec!["--background".to_owned()]
                };
                // Not from inside the activation: the button that triggered
                // it (a toast's, for one) is still handling the event, and an
                // accessibility client that pressed it still waits for the
                // reply. Quitting here destroys the windows under them, and
                // GTK aborts building that reply.
                let app = app.clone();
                glib::idle_add_local_once(move || b.start_again(&app, args));
            })
            .build();

        app.add_action_entries([
            classify,
            ask,
            revert,
            overview,
            explain,
            preferences,
            about,
            restart,
            open,
            ask_panic,
            welcome,
            report,
        ]);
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
            eprintln!("brama-firewall: {err}");
            let notification =
                gio::Notification::new(&gettext("Could not change the type of the network"));
            notification.set_body(Some(&failure::sentence(&failure::reason(&err))));
            app.send_notification(Some(agent::ERROR_ID), &notification);
        }
        drop(guard);
    });
}

fn present_about(parent: &BramaWindow) {
    let about = adw::AboutDialog::builder()
        .application_name(gettext("Brama Firewall"))
        .application_icon(config::APP_ID)
        .version(config::VERSION)
        .developer_name("Vladyslav Verkhusha")
        .developers(["Vladyslav Verkhusha"])
        .copyright("© 2026 Vladyslav Verkhusha")
        .license_type(gtk::License::Gpl30)
        .website(REPOSITORY)
        .issue_url(format!("{REPOSITORY}/issues"))
        .build();
    // Translators: your names, one per line, or «Brama Firewall contributors».
    let translators = gettext("translator-credits");
    if translators != "translator-credits" {
        about.set_translator_credits(&translators);
    }
    about.present(Some(parent));
}
