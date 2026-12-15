// SPDX-License-Identifier: GPL-3.0-or-later
//! Signal subscriptions by match rule. The application re-reads the whole
//! state after a change, so a signal only needs its member name.

use futures_util::stream::{self, StreamExt};

use crate::{EventStream, Result};

/// Every signal of `service`, plus the service (re)appearing on the bus.
/// Each item is the signal's member name; a restart yields `NameOwnerChanged`.
pub(crate) async fn service_signals(
    connection: &zbus::Connection,
    service: &'static str,
) -> Result<EventStream<String>> {
    let rules = [
        zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(service)
            .build()?,
        zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender("org.freedesktop.DBus")
            .interface("org.freedesktop.DBus")
            .member("NameOwnerChanged")
            .arg(0, service)
            .build()?,
    ];

    let mut streams = Vec::with_capacity(rules.len());
    for rule in rules {
        streams.push(zbus::MessageStream::for_match_rule(rule, connection, None).await?);
    }
    let merged = stream::select_all(streams).filter_map(|message| async move {
        let message = message.ok()?;
        let member = message.header().member()?.to_string();
        Some(member)
    });
    Ok(merged.boxed())
}
