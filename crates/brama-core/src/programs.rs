// SPDX-License-Identifier: GPL-3.0-or-later
//! Listening sockets put together by the program they belong to: one row of
//! «Apps on the Network» each. As on the level of sockets, nothing is
//! guessed from a port number.

use std::collections::{BTreeSet, HashMap};

use crate::listeners::{Exposure, Listener, ListenerFix, ListenerGroup};

/// Accounts of people on Linux; below are those of the system, above the
/// ones systemd makes up for services (`DynamicUser=`).
const PEOPLE: std::ops::Range<u32> = 1000..60000;

/// What makes sockets one program.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ProgramKey {
    /// An installed application, whatever its windows and helpers.
    App(u32, String),
    /// A program of the user's: its name, so several copies are one row.
    Process(u32, String),
    /// A systemd unit without its type: `cups.socket` and `cups.service`
    /// are one program.
    Unit(u32, String),
    /// Nothing is known but the account and the port. The same port on
    /// several addresses is one row: dnsmasq of LXD, outside any unit,
    /// opens one socket for each.
    Port(u32, u16),
}

impl ProgramKey {
    fn of(listener: &Listener) -> Self {
        let uid = listener.uid;
        if let Some(app) = &listener.owner.app_id {
            return Self::App(uid, app.clone());
        }
        if let Some(process) = &listener.process {
            return Self::Process(uid, process.name.clone());
        }
        match &listener.owner.unit {
            Some(unit) => Self::Unit(uid, unit_stem(unit).to_owned()),
            None => Self::Port(uid, listener.socket.port),
        }
    }
}

/// `ssh` for `ssh.socket` and `ssh.service`.
pub fn unit_stem(unit: &str) -> &str {
    unit.strip_suffix(".service")
        .or_else(|| unit.strip_suffix(".socket"))
        .unwrap_or(unit)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub key: ProgramKey,
    /// A service of the system, not something a person runs.
    pub system: bool,
    /// The worst verdict of its sockets.
    pub exposure: Exposure,
    /// Its sockets, the most reachable first.
    pub sockets: Vec<ListenerGroup>,
}

impl Program {
    /// Whether it may be put away with the other system services. Never one
    /// that the network reaches, or may reach.
    pub fn can_be_folded(&self) -> bool {
        self.system && self.exposure <= Exposure::Blocked
    }

    /// The network reaches it only when a sender routes through this
    /// computer.
    pub fn only_routed(&self) -> bool {
        self.sockets
            .iter()
            .filter(|s| s.visibility.exposure == self.exposure)
            .all(|s| s.visibility.only_routed())
    }

    /// The interfaces through which the worst verdict comes, sorted.
    pub fn through(&self) -> BTreeSet<&str> {
        self.sockets
            .iter()
            .flat_map(|s| &s.visibility.interfaces)
            .filter(|v| v.exposure == self.exposure)
            .map(|v| v.interface.as_str())
            .collect()
    }

    /// Any socket stands for the program: they have its unit and process.
    pub fn first(&self) -> Option<&Listener> {
        self.sockets.first().map(|s| &s.first)
    }
}

/// Programs in the order of their exposure, the most reachable first.
pub fn programs(groups: Vec<ListenerGroup>) -> Vec<Program> {
    let mut programs: Vec<Program> = Vec::new();
    let mut index: HashMap<ProgramKey, usize> = HashMap::new();
    for group in groups {
        let key = ProgramKey::of(&group.first);
        let at = *index.entry(key.clone()).or_insert_with(|| {
            programs.push(Program {
                system: !PEOPLE.contains(&group.first.uid),
                key,
                exposure: Exposure::LocalOnly,
                sockets: Vec::new(),
            });
            programs.len() - 1
        });
        let program = &mut programs[at];
        program.exposure = program.exposure.max(group.visibility.exposure);
        program.sockets.push(group);
    }
    for program in &mut programs {
        program
            .sockets
            .sort_by_key(|s| std::cmp::Reverse(s.visibility.exposure));
    }
    programs.sort_by_key(|p| std::cmp::Reverse(p.exposure));
    programs
}

/// What «Close Access» changes: every rule of a zone Brama edits that lets
/// the network in to the program. The flag tells whether that is all; the
/// rest is let in by zones of others, such as `trusted` or `docker`.
pub fn close_access(program: &Program) -> (Vec<ListenerFix>, bool) {
    let mut fixes: Vec<ListenerFix> = Vec::new();
    let mut complete = true;
    for group in &program.sockets {
        for verdict in &group.visibility.interfaces {
            if verdict.exposure <= Exposure::Blocked {
                continue;
            }
            match ListenerFix::for_verdict(&group.first.socket, verdict) {
                Some(fix) if fixes.contains(&fix) => {}
                Some(fix) => fixes.push(fix),
                None => complete = false,
            }
        }
    }
    (fixes, complete)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listeners::{
        FirewallState, Interface, Owner, Process, ServicePorts, Socket, group_listeners,
    };
    use crate::zone_rules::{Port, Protocol, ZoneRules, ZoneTarget};

    fn listener(address: &str, port: u16, uid: u32, unit: &str) -> Listener {
        Listener {
            socket: Socket {
                protocol: Protocol::Tcp,
                address: address.parse().expect("an address"),
                port,
                v6only: false,
                device: None,
            },
            uid,
            user: None,
            inode: u32::from(port) + uid,
            owner: Owner {
                unit: Some(unit.to_owned()),
                app_id: None,
            },
            process: None,
        }
    }

    fn own(address: &str, port: u16, pid: u32, name: &str) -> Listener {
        Listener {
            process: Some(Process {
                pid,
                name: name.to_owned(),
            }),
            ..listener(address, port, 1000, "app-terminal.scope")
        }
    }

    fn interface(name: &str, address: &str) -> Interface {
        Interface {
            name: name.to_owned(),
            bridge: None,
            loopback: false,
            up: true,
            ipv6_disabled: true,
            route_localnet: false,
            addresses: vec![address.parse().expect("an address")],
            networks: Vec::new(),
            broadcasts: Vec::new(),
        }
    }

    fn state() -> FirewallState {
        let ssh = ServicePorts {
            ports: vec![Port::parse("22", Protocol::Tcp).expect("a port")],
            protocols: Vec::new(),
        };
        FirewallState {
            default_zone: Some("public".into()),
            interface_zones: [("br0".to_owned(), "trusted".to_owned())].into(),
            zones: Some(
                [
                    (
                        "public".to_owned(),
                        ZoneRules {
                            services: vec!["ssh".into()],
                            ..ZoneRules::default()
                        },
                    ),
                    (
                        "trusted".to_owned(),
                        ZoneRules {
                            target: ZoneTarget::Accept,
                            ..ZoneRules::default()
                        },
                    ),
                ]
                .into(),
            ),
            services: [("ssh".to_owned(), ssh)].into(),
            panic: false,
        }
    }

    fn read(listeners: &[Listener], interfaces: &[Interface]) -> Vec<Program> {
        programs(group_listeners(listeners, interfaces, &state()))
    }

    #[test]
    fn one_row_for_a_program() {
        let lan = [interface("eth0", "10.0.0.2")];
        let found = read(
            &[
                listener("127.0.0.1", 631, 0, "cups.service"),
                listener("0.0.0.0", 631, 0, "cups.socket"),
                own("127.0.0.1", 8000, 10, "python3"),
                own("0.0.0.0", 9000, 11, "python3"),
                listener("0.0.0.0", 22, 0, "ssh.socket"),
            ],
            &lan,
        );
        let shown: Vec<_> = found
            .iter()
            .map(|p| (p.key.clone(), p.system, p.exposure, p.sockets.len()))
            .collect();
        assert_eq!(
            shown,
            [
                (
                    ProgramKey::Unit(0, "ssh".into()),
                    true,
                    Exposure::Exposed,
                    1
                ),
                (
                    ProgramKey::Unit(0, "cups".into()),
                    true,
                    Exposure::Blocked,
                    2
                ),
                (
                    ProgramKey::Process(1000, "python3".into()),
                    false,
                    Exposure::Blocked,
                    2
                ),
            ]
        );
        // The worst socket first.
        assert_eq!(found[2].sockets[0].first.socket.port, 9000);
    }

    #[test]
    fn a_reachable_system_service_is_never_folded() {
        let lan = [interface("eth0", "10.0.0.2")];
        let found = read(
            &[
                listener("0.0.0.0", 22, 0, "ssh.socket"),
                listener("127.0.0.53", 53, 991, "systemd-resolved.service"),
            ],
            &lan,
        );
        assert!(!found[0].can_be_folded());
        assert!(found[1].can_be_folded());

        // Not known, because the rules are hidden: shown as well.
        let hidden = FirewallState {
            zones: None,
            ..state()
        };
        let found = programs(group_listeners(
            &[listener("0.0.0.0", 631, 0, "cups.service")],
            &lan,
            &hidden,
        ));
        assert_eq!(found[0].exposure, Exposure::Unknown);
        assert!(!found[0].can_be_folded());
    }

    #[test]
    fn programs_of_dynamic_users_are_of_the_system() {
        let found = read(&[listener("127.0.0.1", 1, 61184, "x.service")], &[]);
        assert!(found[0].system);
        let found = read(&[own("127.0.0.1", 1, 5, "node")], &[]);
        assert!(!found[0].system);
    }

    #[test]
    fn closing_access() {
        let lan = [interface("eth0", "10.0.0.2")];
        let ssh = [listener("0.0.0.0", 22, 0, "ssh.socket")];
        let close = ListenerFix::CloseService {
            zone: "public".into(),
            service: "ssh".into(),
        };
        let found = read(&ssh, &lan);
        assert_eq!(close_access(&found[0]), (vec![close.clone()], true));

        // The bridge of others is in `trusted`, which Brama does not edit.
        let bridge = [interface("eth0", "10.0.0.2"), interface("br0", "10.9.0.1")];
        let found = read(&ssh, &bridge);
        assert_eq!(close_access(&found[0]), (vec![close], false));
    }
}
