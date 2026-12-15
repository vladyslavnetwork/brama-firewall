// SPDX-License-Identifier: GPL-3.0-or-later

mod actions;
mod backends;
mod config;
mod journal_page;
mod journal_watch;
mod labels;
mod listeners_page;
mod overview_page;
mod watch;
mod window;
mod zone_switcher;
mod zones_page;

use adw::prelude::*;
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::window::BramaWindow;

/// Binds the message catalogue. The locale itself is set by GTK when it is
/// initialised (in `startup`), so no translated string may be looked up
/// before that.
fn init_i18n() -> Result<(), std::io::Error> {
    gettextrs::bindtextdomain(config::GETTEXT_PACKAGE, config::LOCALEDIR)?;
    gettextrs::bind_textdomain_codeset(config::GETTEXT_PACKAGE, "UTF-8")?;
    gettextrs::textdomain(config::GETTEXT_PACKAGE)?;
    Ok(())
}

fn main() -> glib::ExitCode {
    // Without translations the application still works, in English.
    if let Err(err) = init_i18n() {
        eprintln!("brama-firewall: cannot set up translations: {err}");
    }

    let resources = match gio::Resource::load(config::RESOURCES_FILE) {
        Ok(resources) => resources,
        Err(err) => {
            eprintln!(
                "brama-firewall: cannot load {}: {err}",
                config::RESOURCES_FILE
            );
            return glib::ExitCode::FAILURE;
        }
    };
    gio::resources_register(&resources);

    let app = adw::Application::builder()
        .application_id(config::APP_ID)
        .resource_base_path(config::RESOURCE_BASE_PATH)
        .build();

    app.connect_startup(|_| {
        glib::set_application_name(&gettext("Brama Firewall"));
    });

    app.connect_activate(|app| {
        let window = match app.active_window() {
            Some(window) => window,
            None => BramaWindow::new(app).upcast(),
        };
        window.present();
    });

    app.run()
}
