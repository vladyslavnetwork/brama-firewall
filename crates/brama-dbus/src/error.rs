// SPDX-License-Identifier: GPL-3.0-or-later

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("D-Bus: {0}")]
    DBus(#[from] zbus::Error),

    #[error("D-Bus: {0}")]
    Fdo(#[from] zbus::fdo::Error),

    /// The service refused the call for lack of authorization.
    #[error("not authorized: {0}")]
    NotAuthorized(String),

    /// The user dismissed the password dialog.
    #[error("authorization cancelled")]
    Cancelled,

    /// firewalld refused the call, e.g. `ALREADY_ENABLED` or `INVALID_PORT`.
    #[error("firewalld: {message}")]
    Firewall { code: String, message: String },

    #[error("no connection with UUID {0}")]
    UnknownConnection(String),

    #[error("unexpected data from {service}: {detail}")]
    InvalidData {
        service: &'static str,
        detail: String,
    },
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// Classifies errors of firewalld and NetworkManager calls that come from
    /// polkit, so the UI can tell «not allowed» from a failure.
    pub(crate) fn from_call(err: zbus::Error) -> Self {
        if let zbus::Error::MethodError(name, message, _) = &err {
            let name = name.as_str();
            let message = message.clone().unwrap_or_default();
            if name.ends_with("NotAuthorizedException")
                || name == "org.freedesktop.NetworkManager.Settings.PermissionDenied"
                || name == "org.freedesktop.DBus.Error.AccessDenied"
            {
                return Self::NotAuthorized(message);
            }
            if name == "org.freedesktop.PolicyKit1.Error.Cancelled" {
                return Self::Cancelled;
            }
            if name == "org.fedoraproject.FirewallD1.Exception" {
                let code = message
                    .split(':')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                return Self::Firewall { code, message };
            }
        }
        Self::DBus(err)
    }
}
