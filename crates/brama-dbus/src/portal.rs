// SPDX-License-Identifier: GPL-3.0-or-later
//! Autostart through the portal `org.freedesktop.portal.Background` on the
//! session bus (docs/recon.md §10.1). The portal itself writes and removes
//! `~/.config/autostart/<app id>.desktop`; Brama writes no such file.

use std::collections::HashMap;

use futures_util::StreamExt;

use crate::{Error, Result};

const PORTAL: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
const REQUEST_PREFIX: &str = "/org/freedesktop/portal/desktop/request";
const TOKEN: &str = "brama_background";

/// Asks the portal to start `commandline` at login (`autostart`) or not.
/// Returns whether autostart is now on.
///
/// Outside a sandbox the portal cannot tell which application calls, so
/// the call first registers `app_id` with the host registry; that has to
/// be the first portal call of a connection, hence a connection of its own.
pub async fn request_background(
    app_id: &str,
    autostart: bool,
    commandline: &[&str],
    reason: &str,
) -> Result<bool> {
    let connection = zbus::Connection::session().await?;
    connection
        .call_method(
            Some(PORTAL),
            PORTAL_PATH,
            Some("org.freedesktop.host.portal.Registry"),
            "Register",
            &(app_id, HashMap::<&str, zbus::Variant<'_>>::new()),
        )
        .await?;

    let sender = connection
        .unique_name()
        .ok_or_else(|| invalid("the session bus gave no unique name".to_owned()))?;
    let handle = request_handle(sender.as_str(), TOKEN);
    // Subscribe before the call: the response may come right after it.
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.freedesktop.portal.Request")
        .member("Response")
        .path(handle.as_str())
        .build()?;
    let mut responses = zbus::MessageStream::for_match_rule(rule, &connection, None).await?;

    let options: HashMap<&str, zbus::Variant<'_>> = HashMap::from([
        ("handle_token", TOKEN.into()),
        ("reason", reason.into()),
        ("autostart", autostart.into()),
        ("commandline", commandline.to_vec().into()),
        ("dbus-activatable", false.into()),
    ]);
    connection
        .call_method(
            Some(PORTAL),
            PORTAL_PATH,
            Some("org.freedesktop.portal.Background"),
            "RequestBackground",
            &("", options),
        )
        .await?;

    let message = responses
        .next()
        .await
        .ok_or_else(|| invalid("no response".to_owned()))??;
    let (code, results): (u32, HashMap<String, zbus::OwnedVariant>) =
        message.body().deserialize()?;
    if code != 0 {
        return Err(Error::Cancelled);
    }
    Ok(results
        .get("autostart")
        .and_then(|value| bool::try_from(&**value).ok())
        .unwrap_or(false))
}

/// The object path of a portal request: the sender's unique name without
/// the colon, dots replaced by underscores.
fn request_handle(unique_name: &str, token: &str) -> String {
    let sender = unique_name.trim_start_matches(':').replace('.', "_");
    format!("{REQUEST_PREFIX}/{sender}/{token}")
}

fn invalid(detail: String) -> Error {
    Error::InvalidData {
        service: "xdg-desktop-portal",
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_of_a_request() {
        assert_eq!(
            request_handle(":1.100", "brama_background"),
            "/org/freedesktop/portal/desktop/request/1_100/brama_background"
        );
    }
}
