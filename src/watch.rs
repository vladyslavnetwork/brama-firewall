// SPDX-License-Identifier: GPL-3.0-or-later
//! Follows the signals of firewalld, NetworkManager and polkit for a page.

use std::rc::Rc;

use brama_dbus::{AuthorityBackend, FirewallBackend, FirewallEvent, NetworkBackend};
use futures_util::{Stream, StreamExt};
use gtk::glib;
use gtk::prelude::*;

use crate::backends::Backends;

/// Calls `on_change` for every signal that may change what `widget` shows,
/// for as long as the widget lives.
pub fn follow_changes<W: IsA<glib::Object>>(
    backends: &Rc<Backends>,
    widget: &W,
    on_change: fn(&W),
) {
    let b = backends.clone();
    let w = widget.downgrade();
    glib::spawn_future_local(async move {
        let cache = b.services.clone();
        // Service definitions change only with a reload.
        let events = b.firewall.events().await.map(|events| {
            events.inspect(move |event| {
                if matches!(
                    event,
                    FirewallEvent::Reloaded | FirewallEvent::ServiceRestarted
                ) {
                    cache.clear();
                }
            })
        });
        drain(events, "firewalld", w, on_change).await;
    });
    let b = backends.clone();
    let w = widget.downgrade();
    glib::spawn_future_local(async move {
        drain(b.network.events().await, "NetworkManager", w, on_change).await;
    });
    let b = backends.clone();
    let w = widget.downgrade();
    glib::spawn_future_local(async move {
        drain(b.authority.changes().await, "polkit", w, on_change).await;
    });
}

async fn drain<W: IsA<glib::Object>, S: Stream + Unpin>(
    events: brama_dbus::Result<S>,
    what: &str,
    widget: glib::WeakRef<W>,
    on_change: fn(&W),
) {
    match events {
        Ok(mut events) => {
            while events.next().await.is_some() {
                let Some(widget) = widget.upgrade() else {
                    break;
                };
                on_change(&widget);
            }
        }
        Err(err) => eprintln!("brama-firewall: {what} signals: {err}"),
    }
}
