// SPDX-License-Identifier: GPL-3.0-or-later
//! The interface language chosen in the preferences.
//!
//! The process needs `LANGUAGE` (and, in the `C` locale, `LC_MESSAGES`) set
//! before GTK starts. The choice is in GSettings, and reading it starts
//! GLib's threads, after which changing the environment is not safe. So the
//! program starts itself again, at once, with the variables it needs; with
//! the right ones already set it just goes on (docs/recon.md §11.1).

use std::collections::HashSet;
use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use brama_core::language::{
    self, LocaleEnv, SYSTEM_MARKER, VARIABLES, normalize_locale, saved_name,
};
use gtk::gio;
use gtk::prelude::*;

use crate::config;

pub const LANGUAGE_KEY: &str = "language";

/// Called first thing in `main`. Returns only when the environment is right
/// already, or when starting again failed (then the interface keeps the
/// system's language).
pub fn ensure() {
    let current = LocaleEnv::from_lookup(var);
    let system = system_env(&current);

    let Some(choice) = chosen() else {
        return;
    };
    // The language of the system needs nothing more.
    if choice.is_empty() && var(SYSTEM_MARKER).is_none() {
        return;
    }
    let installed = installed_locales();
    let wanted = language::plan(&choice, &system, |locale| {
        installed.contains(&normalize_locale(locale))
    });
    let changes = changes(&system, &wanted);
    if changes.is_empty() {
        return;
    }
    let mut command = Command::new(own_binary());
    command.args(std::env::args_os().skip(1));
    for (name, value) in changes {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    let err = command.exec();
    eprintln!("brama-firewall: cannot start again with the chosen language: {err}");
}

/// Starts the program again in place of this process, after the
/// application has given up its D-Bus name (`main` after `run`).
pub fn restart(args: &[String]) -> std::io::Error {
    Command::new(own_binary()).args(args).exec()
}

/// The running binary; after an upgrade it is gone, so the installed one.
fn own_binary() -> PathBuf {
    std::env::current_exe()
        .ok()
        .filter(|path| path.exists())
        .unwrap_or_else(|| PathBuf::from(config::BIN_PATH))
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// The system's own variables: kept by an earlier start, or the current ones.
fn system_env(current: &LocaleEnv) -> LocaleEnv {
    if var(SYSTEM_MARKER).is_some() {
        LocaleEnv::from_lookup(|name| var(&saved_name(name)))
    } else {
        current.clone()
    }
}

/// The installed locales, as `locale -a` lists them (normalized names).
/// Asked before GLib starts its threads; none when it cannot be run.
fn installed_locales() -> HashSet<String> {
    match Command::new("locale").arg("-a").output() {
        Ok(output) if output.status.success() => String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(normalize_locale)
            .collect(),
        Ok(output) => {
            eprintln!("brama-firewall: locale -a failed: {}", output.status);
            HashSet::new()
        }
        Err(err) => {
            eprintln!("brama-firewall: cannot run locale -a: {err}");
            HashSet::new()
        }
    }
}

/// The language chosen in the preferences; `None` without the schema.
fn chosen() -> Option<String> {
    let schema = gio::SettingsSchemaSource::default()
        .and_then(|source| source.lookup(config::APP_ID, true))?;
    if !schema.has_key(LANGUAGE_KEY) {
        return None;
    }
    let settings = gio::Settings::new(config::APP_ID);
    Some(settings.string(LANGUAGE_KEY).to_string())
}

/// The variables to set (`Some`) or remove (`None`) so that the process has
/// `wanted`, with the system's values kept while they differ.
fn changes(system: &LocaleEnv, wanted: &LocaleEnv) -> Vec<(OsString, Option<String>)> {
    let mut target: Vec<(String, Option<String>)> = VARIABLES
        .iter()
        .map(|name| ((*name).to_owned(), wanted.get(name).map(str::to_owned)))
        .collect();
    let keep = wanted != system;
    target.push((SYSTEM_MARKER.to_owned(), keep.then(|| "1".to_owned())));
    for name in VARIABLES {
        let saved = if keep {
            system.get(name).map(str::to_owned)
        } else {
            None
        };
        target.push((saved_name(name), saved));
    }
    target
        .into_iter()
        .filter(|(name, value)| var(name) != *value)
        .map(|(name, value)| (OsString::from(name), value))
        .collect()
}

/// The package to install when GTK and libadwaita have no translation to
/// `code` on this computer (docs/recon.md §11.2).
pub fn toolkit_missing(code: &str) -> Option<String> {
    let package = language::toolkit_package(code)?;
    let present = language::toolkit_catalogues(code)
        .iter()
        .any(|path| std::path::Path::new(path).exists());
    (!present).then_some(package)
}
