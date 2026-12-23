// SPDX-License-Identifier: GPL-3.0-or-later

mod actions;
mod agent;
mod application;
mod backends;
mod config;
mod detail_page;
mod failure;
mod indicator;
mod journal_page;
mod journal_watch;
mod labels;
mod language;
mod listeners_page;
mod log_denied;
mod names;
mod network_question;
mod overview_page;
mod preferences;
mod program_page;
mod rule_dialogs;
mod service_dialogs;
mod service_page;
mod settings;
mod timed_store;
mod upgrade;
mod watch;
mod welcome;
mod window;
mod zone_switcher;
mod zones_page;

use gtk::{gio, glib};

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
    // Starts again with the chosen interface language, if needed; before
    // anything else, as GTK reads the locale when it starts.
    language::ensure();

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

    let (code, restart) = application::run();
    let Some(restart) = restart else {
        return code;
    };
    restart.release_name();
    let err = language::restart(&restart.args);
    eprintln!("brama-firewall: cannot start again: {err}");
    glib::ExitCode::FAILURE
}
