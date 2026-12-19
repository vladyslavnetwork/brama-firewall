// SPDX-License-Identifier: GPL-3.0-or-later
//! Changes of zones made by the user, shared by the «Zones» and
//! «Listeners» pages.
//!
//! A change is a user action, so it may show the password dialog: below
//! Unlocked it first asks to unlock (`authorizeAll`), then changes the
//! runtime and the permanent configuration. A part that fails is reported
//! and shown as it is after the re-read, never rolled back by guess.

use brama_core::{AccessLevel, Layer, ZoneAction};
use brama_dbus::{ChangeFailure, Error, FirewallBackend};
use gettextrs::gettext;

use crate::backends::Backends;

/// How long «for 1 hour» opens something, in the runtime configuration only.
pub const TEMPORARY_SECONDS: u32 = 3600;

/// Carries out `action` in `zone`; returns the message to show when
/// something did not work.
pub async fn perform(
    backends: &Backends,
    access: AccessLevel,
    zone: &str,
    action: &ZoneAction,
) -> Option<String> {
    let unlocked =
        access == AccessLevel::Unlocked || backends.firewall.authorize_all().await.is_ok();
    if !unlocked {
        return Some(gettext("Not unlocked"));
    }
    let failures = brama_dbus::apply_action(&backends.firewall, zone, action).await;
    if let (ZoneAction::OpenFor(item, seconds), true) = (action, failures.is_empty()) {
        backends.record_timed(zone, item, *seconds);
    }
    failure_message(&failures)
}

/// «Unlock»: asks for the password once; the access level is re-read by
/// the caller either way.
pub async fn unlock(backends: &Backends) -> Option<String> {
    match backends.firewall.authorize_all().await {
        Ok(()) => None,
        Err(_) => Some(gettext("Not unlocked")),
    }
}

fn failure_message(failures: &[ChangeFailure]) -> Option<String> {
    let first = failures.first()?;
    if matches!(first.error, Error::Cancelled | Error::NotAuthorized(_)) {
        return Some(gettext("Not unlocked"));
    }
    let message = if failures.len() > 1 {
        gettext("The change failed: {error}")
    } else {
        match first.layer {
            Layer::Runtime => {
                gettext("The change applies after the next start, but not now: {error}")
            }
            Layer::Permanent => {
                gettext("The change applies now, but not after the next start: {error}")
            }
        }
    };
    Some(message.replace("{error}", &first.error.to_string()))
}
