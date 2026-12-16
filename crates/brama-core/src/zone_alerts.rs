// SPDX-License-Identifier: GPL-3.0-or-later
//! What the background process says about networks: the question about a
//! new network, and alerts about zone changes made not through Brama.
//!
//! Any process of a user in the group `sudo` may move a network to
//! `trusted` without a password (docs/recon.md §2.3). Brama cannot forbid
//! that, so it notices it. It speaks about transitions, never about a
//! state: a network that was already in `trusted` when Brama first saw it
//! (the LXD bridge, for one) gives no alert.

use std::collections::HashMap;

use crate::journal::{MINUTE, Usec};
use crate::network::{ConnectionKind, NetConnection, TRUSTED_ZONE};

/// Whether to ask what a newly connected network is: only for a network
/// the user set up or joined (wired, Wi-Fi, mobile, VPN, WireGuard) whose
/// zone is not chosen yet. Never for connections NetworkManager only shows
/// (bridges of LXD or Docker, veth of containers), loopback or a shared
/// connection.
pub fn should_ask(connection: &NetConnection) -> bool {
    connection.is_users()
        && connection.configured_zone.is_none()
        && matches!(
            connection.kind,
            ConnectionKind::Ethernet
                | ConnectionKind::Wifi
                | ConnectionKind::Mobile
                | ConnectionKind::Vpn
                | ConnectionKind::WireGuard
        )
}

/// How long a zone change of Brama's own waits for NetworkManager to show
/// it. NetworkManager applies it in well under a second (docs/recon.md §3).
pub const OWN_CHANGE_TTL: Usec = MINUTE / 2;

/// Zone changes Brama made itself, kept in memory until NetworkManager shows
/// them, so they are not taken for someone else's.
#[derive(Debug, Default)]
pub struct OwnChanges {
    entries: Vec<OwnChange>,
}

#[derive(Debug)]
struct OwnChange {
    uuid: String,
    zone: Option<String>,
    expires: Usec,
}

impl OwnChanges {
    /// Brama is about to write `zone` (empty = not chosen) to the
    /// connection `uuid`.
    pub fn record(&mut self, uuid: &str, zone: &str, now: Usec) {
        self.entries.retain(|e| e.expires > now && e.uuid != uuid);
        self.entries.push(OwnChange {
            uuid: uuid.to_owned(),
            zone: Some(zone.to_owned()).filter(|z| !z.is_empty()),
            expires: now.saturating_add(OWN_CHANGE_TTL),
        });
    }

    /// Whether the connection `uuid` has `zone` because Brama wrote it. A
    /// confirmed record is used up.
    pub fn confirm(&mut self, uuid: &str, zone: Option<&str>, now: Usec) -> bool {
        self.entries.retain(|e| e.expires > now);
        let found = self
            .entries
            .iter()
            .position(|e| e.uuid == uuid && e.zone.as_deref() == zone);
        match found {
            Some(index) => {
                self.entries.remove(index);
                true
            }
            None => false,
        }
    }
}

/// Who changed the zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertSource {
    /// `connection.zone` in NetworkManager.
    NetworkManager,
    /// The zone of the interface directly in firewalld, outside
    /// NetworkManager (for example `firewall-cmd --change-interface`).
    Firewall,
}

/// A zone change made not through Brama.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub uuid: String,
    pub name: String,
    pub interface: Option<String>,
    pub source: AlertSource,
    /// NetworkManager: the previous `connection.zone` (`None` = not
    /// chosen). Firewall: the zone NetworkManager means the interface to
    /// have.
    pub previous: Option<String>,
    /// NetworkManager: the new `connection.zone`. Firewall: the zone
    /// firewalld now applies.
    pub zone: Option<String>,
    /// Everything coming in is now accepted.
    pub urgent: bool,
}

impl Alert {
    /// Whether Brama offers to put the previous zone back. Only a change in
    /// NetworkManager can be reverted there (no `changeZoneOfInterface`,
    /// docs/architecture.md), and Brama never moves a network to `trusted`
    /// itself.
    pub fn revertible(&self) -> bool {
        self.source == AlertSource::NetworkManager && self.previous.as_deref() != Some(TRUSTED_ZONE)
    }
}

/// The change of one connection between two readings, as an alert, or
/// `None` when there is nothing to say: the change was Brama's own
/// (`own_pending`), it is not the user's network, or firewalld merely
/// applies what NetworkManager says.
pub fn classify_zone_change(
    before: &NetConnection,
    after: &NetConnection,
    own_pending: bool,
    default_zone: Option<&str>,
) -> Option<Alert> {
    if !after.is_users() {
        return None;
    }
    let alert = |source, previous: Option<&str>, zone: Option<&str>| Alert {
        uuid: after.uuid.clone(),
        name: after.name.clone(),
        interface: after.interface.clone(),
        source,
        previous: previous.map(str::to_owned),
        zone: zone.map(str::to_owned),
        urgent: zone == Some(TRUSTED_ZONE),
    };

    if before.configured_zone != after.configured_zone {
        if own_pending {
            return None;
        }
        return Some(alert(
            AlertSource::NetworkManager,
            before.configured_zone.as_deref(),
            after.configured_zone.as_deref(),
        ));
    }

    // connection.zone is the same: did firewalld move the interface on its
    // own? An interface leaving firewalld (no zone) is a disconnect or a
    // reload in progress, not a move.
    if after.interface.is_none() || before.effective_zone == after.effective_zone {
        return None;
    }
    let zone = after.effective_zone.as_deref()?;
    let expected = after.expected_zone(default_zone);
    if Some(zone) == expected {
        return None;
    }
    Some(alert(AlertSource::Firewall, expected, Some(zone)))
}

/// What the background process does after a new reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchEvent {
    /// Ask what this newly connected network is.
    Ask(NetConnection),
    /// The question about this connection is no longer needed: it went
    /// away, or its zone was chosen.
    Answered(String),
    Alert(Alert),
}

/// Follows the active connections from reading to reading.
#[derive(Debug, Default)]
pub struct NetworkWatch {
    /// Activated connections by UUID; `None` before the first reading.
    known: Option<HashMap<String, NetConnection>>,
}

impl NetworkWatch {
    /// Compares a new reading of the active connections with the previous
    /// one. On the first reading connections are only remembered, unless
    /// `ask_existing` (the process was started at login): then the networks
    /// already connected are asked about as if they had just connected.
    pub fn update(
        &mut self,
        connections: Vec<NetConnection>,
        default_zone: Option<&str>,
        own: &mut OwnChanges,
        now: Usec,
        ask_existing: bool,
    ) -> Vec<WatchEvent> {
        let current: HashMap<String, NetConnection> = connections
            .into_iter()
            // Still connecting: may fail (a wrong Wi-Fi password), so it is
            // not asked about yet.
            .filter(|c| c.activated)
            .map(|c| (c.uuid.clone(), c))
            .collect();

        let mut events = Vec::new();
        match &self.known {
            None => {
                if ask_existing {
                    events.extend(
                        current
                            .values()
                            .filter(|c| should_ask(c))
                            .cloned()
                            .map(WatchEvent::Ask),
                    );
                }
            }
            Some(known) => {
                for (uuid, after) in &current {
                    match known.get(uuid) {
                        None => {
                            if should_ask(after) {
                                events.push(WatchEvent::Ask(after.clone()));
                            }
                        }
                        Some(before) => {
                            if before.configured_zone.is_none() && after.configured_zone.is_some() {
                                events.push(WatchEvent::Answered(uuid.clone()));
                            }
                            let own_pending = before.configured_zone != after.configured_zone
                                && own.confirm(uuid, after.configured_zone.as_deref(), now);
                            if let Some(alert) =
                                classify_zone_change(before, after, own_pending, default_zone)
                            {
                                events.push(WatchEvent::Alert(alert));
                            }
                        }
                    }
                }
                for uuid in known.keys() {
                    if !current.contains_key(uuid) {
                        events.push(WatchEvent::Answered(uuid.clone()));
                    }
                }
            }
        }
        // Stable order for the caller and the tests.
        events.sort_by_key(|e| match e {
            WatchEvent::Answered(uuid) => (0, uuid.clone()),
            WatchEvent::Alert(alert) => (1, alert.uuid.clone()),
            WatchEvent::Ask(c) => (2, c.uuid.clone()),
        });
        self.known = Some(current);
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::connection;

    const T0: Usec = 1_000_000_000;

    fn wifi(uuid: &str, configured: Option<&str>, effective: Option<&str>) -> NetConnection {
        NetConnection {
            kind: ConnectionKind::Wifi,
            ..connection(uuid, Some("wlan0"), configured, effective)
        }
    }

    #[test]
    fn asks_only_about_the_users_networks_without_a_zone() {
        assert!(should_ask(&wifi("a", None, Some("public"))));
        assert!(should_ask(&connection("a", Some("eth0"), None, None)));
        for kind in [
            ConnectionKind::Mobile,
            ConnectionKind::Vpn,
            ConnectionKind::WireGuard,
        ] {
            assert!(should_ask(&NetConnection {
                kind,
                ..wifi("a", None, None)
            }));
        }
        // The zone is chosen already.
        assert!(!should_ask(&wifi("a", Some("public"), Some("public"))));
        // Shown by NetworkManager only: LXD or Docker bridge, loopback.
        let external = NetConnection {
            external: true,
            ..connection("b", Some("lxdbr0"), None, None)
        };
        assert!(!should_ask(&external));
        assert!(!should_ask(&NetConnection {
            kind: ConnectionKind::Loopback,
            ..connection("lo", Some("lo"), None, None)
        }));
        // Shared out to others: NetworkManager puts it in nm-shared.
        assert!(!should_ask(&NetConnection {
            shared: true,
            ..wifi("c", None, None)
        }));
        // A bridge or anything else the user did not join as a network.
        assert!(!should_ask(&NetConnection {
            kind: ConnectionKind::Bridge,
            ..connection("d", Some("br0"), None, None)
        }));
        assert!(!should_ask(&NetConnection {
            kind: ConnectionKind::Other("tun".into()),
            ..connection("e", Some("tun0"), None, None)
        }));
    }

    #[test]
    fn own_changes_are_used_up_and_expire() {
        let mut own = OwnChanges::default();
        own.record("a", "work", T0);
        assert!(!own.confirm("a", Some("home"), T0 + 1), "another zone");
        assert!(
            !own.confirm("b", Some("work"), T0 + 1),
            "another connection"
        );
        assert!(own.confirm("a", Some("work"), T0 + 1));
        assert!(!own.confirm("a", Some("work"), T0 + 2), "used up");

        own.record("a", "", T0);
        assert!(own.confirm("a", None, T0 + 1), "empty = not chosen");

        own.record("a", "home", T0);
        assert!(
            !own.confirm("a", Some("home"), T0 + OWN_CHANGE_TTL),
            "expired"
        );

        // A newer change of the same connection replaces the older one.
        own.record("a", "home", T0);
        own.record("a", "work", T0 + 1);
        assert!(!own.confirm("a", Some("home"), T0 + 2));
        assert!(own.confirm("a", Some("work"), T0 + 2));
    }

    #[test]
    fn network_manager_changes() {
        let before = wifi("a", Some("home"), Some("home"));
        let after = wifi("a", Some("trusted"), Some("trusted"));
        // Brama's own change: nothing to say.
        assert_eq!(
            classify_zone_change(&before, &after, true, Some("public")),
            None
        );

        let alert = classify_zone_change(&before, &after, false, Some("public")).expect("alert");
        assert_eq!(alert.source, AlertSource::NetworkManager);
        assert_eq!(alert.previous.as_deref(), Some("home"));
        assert_eq!(alert.zone.as_deref(), Some("trusted"));
        assert!(alert.urgent, "trusted accepts everything");
        assert!(alert.revertible());

        let after = wifi("a", Some("work"), Some("work"));
        let alert = classify_zone_change(&before, &after, false, Some("public")).expect("alert");
        assert!(!alert.urgent);

        // Cleared: back to «not chosen».
        let after = wifi("a", None, Some("public"));
        let alert = classify_zone_change(&before, &after, false, Some("public")).expect("alert");
        assert_eq!(alert.zone, None);
        assert!(alert.revertible());

        // Out of trusted: Brama does not move a network to trusted itself.
        let before = wifi("a", Some("trusted"), Some("trusted"));
        let alert = classify_zone_change(&before, &after, false, Some("public")).expect("alert");
        assert!(!alert.revertible());
    }

    #[test]
    fn firewall_changes() {
        let before = wifi("a", Some("home"), Some("home"));
        // firewall-cmd --change-interface: NetworkManager still says home.
        let after = wifi("a", Some("home"), Some("trusted"));
        let alert = classify_zone_change(&before, &after, false, Some("public")).expect("alert");
        assert_eq!(alert.source, AlertSource::Firewall);
        assert_eq!(alert.previous.as_deref(), Some("home"));
        assert_eq!(alert.zone.as_deref(), Some("trusted"));
        assert!(alert.urgent);
        assert!(!alert.revertible(), "no changeZoneOfInterface");

        // Not chosen: the default zone is what NetworkManager means.
        let before = wifi("b", None, Some("public"));
        let after = wifi("b", None, Some("work"));
        let alert = classify_zone_change(&before, &after, false, Some("public")).expect("alert");
        assert_eq!(alert.previous.as_deref(), Some("public"));
        assert!(!alert.urgent);

        // Back to what NetworkManager says (a reload, a reconnect): fine.
        let before = wifi("a", Some("home"), Some("trusted"));
        let after = wifi("a", Some("home"), Some("home"));
        assert_eq!(
            classify_zone_change(&before, &after, false, Some("public")),
            None
        );

        // Leaving firewalld for a moment: not a move.
        let after = wifi("a", Some("home"), None);
        assert_eq!(
            classify_zone_change(&before, &after, false, Some("public")),
            None
        );

        // Nothing changed, even if it disagrees: a state, not a transition.
        let state = wifi("a", Some("home"), Some("trusted"));
        assert_eq!(
            classify_zone_change(&state, &state, false, Some("public")),
            None
        );

        // No interface (some VPNs): nothing firewalld could move.
        let before = connection("v", None, Some("home"), None);
        let after = NetConnection {
            effective_zone: Some("trusted".into()),
            ..before.clone()
        };
        assert_eq!(
            classify_zone_change(&before, &after, false, Some("public")),
            None
        );
    }

    #[test]
    fn not_the_users_network() {
        let before = NetConnection {
            external: true,
            ..connection("l", Some("lxdbr0"), None, None)
        };
        let after = NetConnection {
            effective_zone: Some("trusted".into()),
            ..before.clone()
        };
        assert_eq!(
            classify_zone_change(&before, &after, false, Some("public")),
            None
        );
        let shared = NetConnection {
            shared: true,
            ..wifi("s", None, Some("nm-shared"))
        };
        let moved = NetConnection {
            effective_zone: Some("trusted".into()),
            ..shared.clone()
        };
        assert_eq!(
            classify_zone_change(&shared, &moved, false, Some("public")),
            None
        );
    }

    #[test]
    fn watch_speaks_about_transitions() {
        let mut watch = NetworkWatch::default();
        let mut own = OwnChanges::default();
        let lxd = NetConnection {
            external: true,
            ..connection("lxd", Some("lxdbr0"), Some("trusted"), Some("trusted"))
        };
        // Already trusted when first seen: remembered, no alert, no question.
        let wired = connection("w", Some("eth0"), Some("trusted"), Some("trusted"));
        let unchosen = connection("u", Some("eth1"), None, Some("public"));
        let first = vec![lxd.clone(), wired.clone(), unchosen.clone()];
        assert!(
            watch
                .update(first.clone(), Some("public"), &mut own, T0, false)
                .is_empty()
        );
        // Nothing changed.
        assert!(
            watch
                .update(first, Some("public"), &mut own, T0, false)
                .is_empty()
        );

        // A new network connects; another one is still connecting.
        let new = wifi("n", None, Some("public"));
        let connecting = NetConnection {
            activated: false,
            ..wifi("c", None, None)
        };
        let events = watch.update(
            vec![
                lxd.clone(),
                wired.clone(),
                unchosen.clone(),
                new.clone(),
                connecting,
            ],
            Some("public"),
            &mut own,
            T0,
            false,
        );
        assert_eq!(events, vec![WatchEvent::Ask(new.clone())]);

        // Brama sets «work»: the question is answered, no alert.
        own.record("n", "work", T0);
        let chosen = wifi("n", Some("work"), Some("work"));
        let events = watch.update(
            vec![lxd.clone(), wired.clone(), unchosen.clone(), chosen.clone()],
            Some("public"),
            &mut own,
            T0 + 1,
            false,
        );
        assert_eq!(events, vec![WatchEvent::Answered("n".into())]);

        // Someone else moves it to trusted.
        let moved = wifi("n", Some("trusted"), Some("trusted"));
        let events = watch.update(
            vec![lxd.clone(), wired.clone(), unchosen.clone(), moved],
            Some("public"),
            &mut own,
            T0 + 2,
            false,
        );
        assert!(matches!(
            &events[..],
            [WatchEvent::Alert(Alert { uuid, urgent: true, .. })] if uuid == "n"
        ));

        // It disconnects, and connects again without a zone: asked again.
        let events = watch.update(
            vec![lxd.clone(), wired.clone()],
            Some("public"),
            &mut own,
            T0 + 3,
            false,
        );
        assert_eq!(
            events,
            vec![
                WatchEvent::Answered("n".into()),
                WatchEvent::Answered("u".into())
            ]
        );
        let events = watch.update(
            vec![lxd, wired, unchosen.clone()],
            Some("public"),
            &mut own,
            T0 + 4,
            false,
        );
        assert_eq!(events, vec![WatchEvent::Ask(unchosen)]);
    }

    #[test]
    fn started_at_login_asks_about_networks_already_connected() {
        let mut watch = NetworkWatch::default();
        let mut own = OwnChanges::default();
        let unchosen = connection("u", Some("eth1"), None, Some("public"));
        let chosen = connection("c", Some("eth0"), Some("home"), Some("home"));
        let events = watch.update(
            vec![unchosen.clone(), chosen],
            Some("public"),
            &mut own,
            T0,
            true,
        );
        assert_eq!(events, vec![WatchEvent::Ask(unchosen)]);
    }
}
