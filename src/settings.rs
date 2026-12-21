// SPDX-License-Identifier: GPL-3.0-or-later
//! The GSettings keys and the settings themselves.

use gtk::gio;
use gtk::prelude::*;

use crate::config;

/// Run in the background and start at login.
pub const BACKGROUND_KEY: &str = "background";
/// Show the state in the top bar.
pub const INDICATOR_KEY: &str = "indicator";
/// The welcome dialog was shown.
pub const WELCOME_KEY: &str = "welcome-shown";

/// `None` when the schema is not installed: `gio::Settings::new` would abort
/// the process.
pub fn open() -> Option<gio::Settings> {
    let schema =
        gio::SettingsSchemaSource::default().and_then(|source| source.lookup(config::APP_ID, true));
    if schema.is_none() {
        eprintln!(
            "brama-firewall: settings schema {} not installed",
            config::APP_ID
        );
        return None;
    }
    Some(gio::Settings::new(config::APP_ID))
}

/// Saves a switch; a failure is only logged, as nothing depends on it.
pub fn set_boolean(settings: &gio::Settings, key: &str, value: bool) {
    if let Err(err) = settings.set_boolean(key, value) {
        eprintln!("brama-firewall: cannot save the setting {key}: {err}");
    }
}
