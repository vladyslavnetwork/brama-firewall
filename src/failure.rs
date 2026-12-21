// SPDX-License-Identifier: GPL-3.0-or-later
//! What to tell when something did not work: a sentence for people, and
//! the original text for those who ask for the details.

use adw::prelude::*;
use brama_dbus::Error;
use gettextrs::gettext;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub message: String,
    pub details: Option<String>,
}

impl Failure {
    /// `message` has a place `{error}` for what went wrong.
    pub fn new(message: &str, error: &Error) -> Self {
        if is_refused(error) {
            return Self::not_unlocked();
        }
        Self {
            message: message.replace("{error}", &reason(error)),
            details: Some(error.to_string()),
        }
    }

    /// The password was not given, so nothing was done.
    pub fn not_unlocked() -> Self {
        Self {
            message: gettext("Not unlocked"),
            details: None,
        }
    }

    /// The toast that tells it, with the original text behind «Details».
    pub fn toast(&self, parent: &impl IsA<gtk::Widget>) -> adw::Toast {
        let toast = adw::Toast::builder()
            .title(&self.message)
            .use_markup(false)
            .build();
        if let Some(details) = self.details.clone() {
            toast.set_button_label(Some(&gettext("Details")));
            let message = self.message.clone();
            let parent = parent.upcast_ref::<gtk::Widget>().downgrade();
            toast.connect_button_clicked(move |_| {
                let Some(parent) = parent.upgrade() else {
                    return;
                };
                let text = gtk::Label::builder()
                    .label(&details)
                    .selectable(true)
                    .wrap(true)
                    .wrap_mode(gtk::pango::WrapMode::WordChar)
                    .css_classes(["monospace"])
                    .build();
                let dialog = adw::AlertDialog::new(Some(&gettext("What Went Wrong")), None);
                dialog.set_body(&message);
                dialog.set_extra_child(Some(&text));
                dialog.add_response("close", &gettext("Close"));
                // Not the text, which would open selected.
                dialog.set_default_response(Some("close"));
                dialog.present(Some(&parent));
            });
        }
        toast
    }
}

/// The user, or the policy, did not give the permission.
pub fn is_refused(error: &Error) -> bool {
    matches!(error, Error::Cancelled | Error::NotAuthorized(_))
}

/// What went wrong, in words; the end of a sentence.
pub fn reason(error: &Error) -> String {
    match error {
        Error::Cancelled | Error::NotAuthorized(_) => gettext("the password was not given"),
        Error::Firewall { code, .. } => firewall_reason(code),
        Error::UnknownConnection(_) => gettext("this network is no longer connected"),
        Error::DBus(_) | Error::Fdo(_) => gettext("a system service did not answer"),
        Error::InvalidData { .. } => gettext("a system service gave an unexpected answer"),
    }
}

/// Codes of `firewall/errors.py` a user of Brama can meet.
fn firewall_reason(code: &str) -> String {
    match code {
        "INVALID_RULE" | "MISSING_FAMILY" => gettext("the firewall does not accept such a rule"),
        "INVALID_ADDR" | "INVALID_SOURCE" => gettext("the firewall does not accept this address"),
        "INVALID_PORT" | "INVALID_PROTOCOL" => gettext("the firewall does not accept this port"),
        "INVALID_SERVICE" => gettext("the firewall does not know this service"),
        "INVALID_ZONE" => gettext("the firewall does not know this network type"),
        "INVALID_NAME" => gettext("the firewall does not accept this name"),
        "NAME_CONFLICT" => gettext("a service with this name already exists"),
        "ALREADY_ENABLED" | "ALREADY_SET" | "ZONE_ALREADY_SET" => gettext("it is already so"),
        "NOT_ENABLED" => gettext("it was already removed"),
        "BUILTIN_SERVICE" => gettext("this service comes with the firewall and cannot be changed"),
        "COMMAND_FAILED" => gettext("the system did not accept the change"),
        "NOT_RUNNING" => gettext("the firewall is not running"),
        _ => gettext("the firewall refused it"),
    }
}

/// A sentence from a reason: the first letter becomes a capital.
pub fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}
