// SPDX-License-Identifier: GPL-3.0-or-later
//! The preferences: interface language, background mode, logging.

use std::rc::Rc;

use adw::prelude::*;
use brama_core::AccessLevel;
use brama_core::language::LANGUAGES;
use brama_dbus::FirewallBackend;
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::backends::Backends;
use crate::config;
use crate::language::{self, LANGUAGE_KEY};
use crate::log_denied;

const BACKGROUND_KEY: &str = "background";
/// Signals often come in bursts; they are merged into one re-read.
const RELOAD_DELAY: std::time::Duration = std::time::Duration::from_millis(150);

/// Opens the preferences over `parent`.
pub fn present(parent: &impl IsA<gtk::Widget>) {
    let schema =
        gio::SettingsSchemaSource::default().and_then(|source| source.lookup(config::APP_ID, true));
    if schema.is_none() {
        eprintln!(
            "brama-firewall: settings schema {} not installed",
            config::APP_ID
        );
        return;
    }
    let settings = gio::Settings::new(config::APP_ID);
    let dialog = adw::PreferencesDialog::new();
    dialog.add(&general_page(&dialog, &settings));
    dialog.add(&logging_page(&dialog));
    dialog.present(Some(parent));
}

fn general_page(dialog: &adw::PreferencesDialog, settings: &gio::Settings) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::builder()
        .title(gettext("General"))
        .icon_name("preferences-system-symbolic")
        .build();

    // Language: «Same as system», then each language by its own name.
    let interface = adw::PreferencesGroup::builder()
        .title(gettext("Interface"))
        .build();
    let mut names = vec![gettext("Same as System")];
    names.extend(LANGUAGES.iter().map(|(_, name)| (*name).to_owned()));
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let codes: Vec<&'static str> = std::iter::once("")
        .chain(LANGUAGES.iter().map(|(code, _)| *code))
        .collect();
    let row = adw::ComboRow::builder()
        .title(gettext("Interface Language"))
        .model(&gtk::StringList::new(&names))
        .build();
    let current = settings.string(LANGUAGE_KEY);
    let selected = codes
        .iter()
        .position(|code| *code == current.as_str())
        .unwrap_or(0);
    row.set_selected(u32::try_from(selected).unwrap_or(0));
    language_subtitle(&row, codes[selected]);

    let settings_ = settings.clone();
    let dialog_ = dialog.downgrade();
    row.connect_selected_notify(move |row| {
        let Some(code) = usize::try_from(row.selected())
            .ok()
            .and_then(|i| codes.get(i))
        else {
            return;
        };
        if settings_.string(LANGUAGE_KEY).as_str() == *code {
            return;
        }
        if let Err(err) = settings_.set_string(LANGUAGE_KEY, code) {
            eprintln!("brama-firewall: cannot save the language: {err}");
            return;
        }
        language_subtitle(row, code);
        if let Some(dialog) = dialog_.upgrade() {
            let toast = adw::Toast::builder()
                .title(gettext("The language changes after a restart"))
                .button_label(gettext("Restart"))
                .action_name("app.restart")
                .timeout(0)
                .build();
            dialog.add_toast(toast);
        }
    });
    interface.add(&row);
    page.add(&interface);

    // Background mode.
    let background = adw::PreferencesGroup::builder()
        .title(gettext("Background"))
        .build();
    let row = adw::SwitchRow::builder()
        .title(gettext("Run in the Background"))
        .subtitle(gettext(
            "Starts at login without a window to ask about new networks and tell about zone changes made not through Brama. Turning it off also removes it from autostart.",
        ))
        .build();
    settings.bind(BACKGROUND_KEY, &row, "active").build();
    background.add(&row);
    page.add(&background);
    page
}

/// What the language row says: nothing, or which package translates the
/// standard buttons and dialogs (docs/recon.md §11.2).
fn language_subtitle(row: &adw::ComboRow, code: &str) {
    let subtitle = match language::toolkit_missing(code) {
        Some(package) => gettext(
            "Standard buttons and dialogs stay in English until the package {package} is installed",
        )
        .replace("{package}", &package),
        None => String::new(),
    };
    row.set_subtitle(&subtitle);
}

fn logging_page(dialog: &adw::PreferencesDialog) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::builder()
        .title(gettext("Logging"))
        .icon_name("document-open-recent-symbolic")
        .build();
    let group = adw::PreferencesGroup::builder()
        .title(gettext("Logging"))
        .description(gettext(
            "Refused packets help to see who knocks; the “Log” page shows them.",
        ))
        .build();
    let row = adw::ActionRow::builder()
        .title(gettext("Logging of refused packets"))
        .subtitle_selectable(true)
        .build();
    let unlock = gtk::Button::builder()
        .label(gettext("Unlock"))
        .valign(gtk::Align::Center)
        .visible(false)
        .css_classes(["flat"])
        .build();
    let change = gtk::Button::builder()
        .label(gettext("Change…"))
        .valign(gtk::Align::Center)
        .sensitive(false)
        .build();
    row.add_suffix(&unlock);
    row.add_suffix(&change);
    group.add(&row);
    page.add(&group);

    let state = Rc::new(LoggingRow {
        dialog: dialog.downgrade(),
        row,
        unlock: unlock.clone(),
        change: change.clone(),
        value: Default::default(),
        access: Default::default(),
        scheduled: Default::default(),
        generation: Default::default(),
    });
    let s = state.clone();
    unlock.connect_clicked(move |_| s.unlock());
    let s = state.clone();
    change.connect_clicked(move |_| s.choose());
    follow(&state);
    page
}

/// Re-reads the row whenever it is shown and on every signal that may change
/// it, as the pages of the window do: the same LogDenied can be changed or
/// unlocked elsewhere while the dialog is open.
fn follow(state: &Rc<LoggingRow>) {
    let actions = gio::SimpleActionGroup::new();
    let reload = gio::SimpleAction::new("reload", None);
    let s = Rc::downgrade(state);
    reload.connect_activate(move |_, _| {
        if let Some(s) = s.upgrade() {
            s.schedule_reload();
        }
    });
    actions.add_action(&reload);
    state.row.insert_action_group("logging", Some(&actions));
    state.row.connect_map(reload_row);
    let row = state.row.downgrade();
    glib::spawn_future_local(async move {
        let (Ok(backends), Some(row)) = (Backends::shared().await, row.upgrade()) else {
            return;
        };
        crate::watch::follow_changes(&backends, &row, reload_row);
    });
}

fn reload_row(row: &adw::ActionRow) {
    if let Err(err) = row.activate_action("logging.reload", None) {
        eprintln!("brama-firewall: logging row: {err}");
    }
}

/// The LogDenied row of the preferences.
struct LoggingRow {
    dialog: glib::WeakRef<adw::PreferencesDialog>,
    row: adw::ActionRow,
    unlock: gtk::Button,
    change: gtk::Button,
    value: std::cell::RefCell<Option<String>>,
    access: std::cell::Cell<Option<AccessLevel>>,
    /// A re-read is already waiting for the burst of signals to end.
    scheduled: std::cell::Cell<bool>,
    /// Counts the re-reads, so that an older one finishing late does not
    /// overwrite a newer result.
    generation: std::cell::Cell<u64>,
}

impl LoggingRow {
    /// A reload of firewalld sends hundreds of signals: they are merged into
    /// one re-read, as on the pages of the window.
    fn schedule_reload(self: &Rc<Self>) {
        if self.scheduled.replace(true) {
            return;
        }
        let this = Rc::downgrade(self);
        glib::timeout_add_local_once(RELOAD_DELAY, move || {
            if let Some(this) = this.upgrade() {
                this.scheduled.set(false);
                this.reload();
            }
        });
    }

    fn reload(self: &Rc<Self>) {
        let generation = self.generation.get().wrapping_add(1);
        self.generation.set(generation);
        let this = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            let Ok(backends) = Backends::shared().await else {
                return;
            };
            let firewall = brama_dbus::load_firewall_state(
                &backends.firewall,
                &backends.authority,
                &backends.services,
            )
            .await;
            let access = firewall.as_ref().ok().map(|(access, _)| *access);
            let value = match access {
                Some(access) if access.can_read_runtime() => {
                    backends.firewall.log_denied().await.ok()
                }
                _ => None,
            };
            if let Some(this) = this.upgrade()
                && this.generation.get() == generation
            {
                this.render(access, value);
            }
        });
    }

    fn render(&self, access: Option<AccessLevel>, value: Option<String>) {
        let subtitle = match &value {
            Some(value) => log_denied::state_text(value),
            None => log_denied::unknown_text(),
        };
        self.row.set_subtitle(&subtitle);
        self.unlock
            .set_visible(value.is_none() && access == Some(AccessLevel::Locked));
        self.change.set_sensitive(access.is_some());
        self.value.replace(value);
        self.access.set(access);
    }

    fn toast(&self, message: &str) {
        match self.dialog.upgrade() {
            Some(dialog) => dialog.add_toast(adw::Toast::new(message)),
            None => eprintln!("brama-firewall: {message}"),
        }
    }

    fn unlock(self: &Rc<Self>) {
        let this = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            let Ok(backends) = Backends::shared().await else {
                return;
            };
            let message = crate::actions::unlock(&backends).await;
            if let Some(this) = this.upgrade() {
                if let Some(message) = message {
                    this.toast(&message);
                }
                this.reload();
            }
        });
    }

    fn choose(self: &Rc<Self>) {
        let Some(access) = self.access.get() else {
            return;
        };
        let this = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            let Ok(backends) = Backends::shared().await else {
                return;
            };
            let Some(row) = this.upgrade() else {
                return;
            };
            let toast_row = this.clone();
            let reload_row = this.clone();
            let host = log_denied::Host {
                parent: row.row.clone().upcast(),
                toast: Rc::new(move |message| {
                    if let Some(row) = toast_row.upgrade() {
                        row.toast(message);
                    }
                }),
                reload: Rc::new(move || {
                    if let Some(row) = reload_row.upgrade() {
                        row.reload();
                    }
                }),
            };
            let current = row.value.borrow().clone();
            log_denied::choose(host, backends, current, access);
        });
    }
}
