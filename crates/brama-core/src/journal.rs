// SPDX-License-Identifier: GPL-3.0-or-later
//! Packets firewalld refused, as LogDenied writes them to the kernel
//! journal (docs/concept.md, screen 4; docs/recon.md §4, §9.4), grouped
//! «source → port».
//!
//! Only aggregates are kept: per group a count per minute, the interfaces
//! and a few recent raw events, so a week of noise stays small.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use crate::listeners::Listener;
use crate::zone_rules::Protocol;

/// Microseconds since the Unix epoch, as the journal stores time.
pub type Usec = u64;

pub(crate) const MINUTE: Usec = 60_000_000;

/// The firewall chain that refused the packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Chain {
    /// Addressed to this computer.
    In,
    /// Passing through it.
    Fwd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DenyAction {
    /// The sender is told (ICMP or TCP reset).
    Reject,
    /// Silently dropped.
    Drop,
}

/// Rules of firewalld itself, not of a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ServiceDrop {
    /// `STATE_INVALID_DROP`: no valid connection state (a stray TCP segment,
    /// an ICMP error about nothing).
    InvalidState,
    /// `rpfilter_DROP`: the source address is not routed through the
    /// interface the packet came in on (spoofing protection).
    ReversePath,
    /// `FINAL_REJECT`: the last rule, for packets no zone took.
    FinalReject,
    /// `RFC3964_IPv4_REJECT`: 6to4 addresses of private IPv4 networks.
    Rfc3964,
}

/// Why the packet was refused.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DenyCause {
    /// `filter_<IN|FWD>_<zone>_<REJECT|DROP>`: the zone does not allow it.
    Zone {
        zone: String,
        chain: Chain,
        action: DenyAction,
    },
    /// `filter_zone_<zone>_<HOST|FWD>_ICMP_BLOCK`: an ICMP type the zone blocks.
    IcmpBlock {
        zone: String,
        chain: Chain,
    },
    Service(ServiceDrop),
}

impl DenyCause {
    pub fn zone(&self) -> Option<&str> {
        match self {
            Self::Zone { zone, .. } | Self::IcmpBlock { zone, .. } => Some(zone),
            Self::Service(_) => None,
        }
    }

    pub fn chain(&self) -> Option<Chain> {
        match self {
            Self::Zone { chain, .. } | Self::IcmpBlock { chain, .. } => Some(*chain),
            Self::Service(_) => None,
        }
    }
}

/// The protocol of a refused packet.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PacketProtocol {
    Tcp,
    Udp,
    Sctp,
    Dccp,
    Icmp,
    Icmpv6,
    /// As the kernel names it (`PROTO=47`, `PROTO=UDPLITE`).
    Other(String),
}

impl PacketProtocol {
    /// From the `PROTO=` field of nf_log.
    pub fn from_log(proto: &str) -> Self {
        match proto {
            "TCP" => Self::Tcp,
            "UDP" => Self::Udp,
            "SCTP" => Self::Sctp,
            "DCCP" => Self::Dccp,
            "ICMP" => Self::Icmp,
            "ICMPv6" => Self::Icmpv6,
            other => Self::Other(other.to_owned()),
        }
    }

    /// The protocol of ports, for those that have them.
    pub fn port_protocol(&self) -> Option<Protocol> {
        match self {
            Self::Tcp => Some(Protocol::Tcp),
            Self::Udp => Some(Protocol::Udp),
            Self::Sctp => Some(Protocol::Sctp),
            Self::Dccp => Some(Protocol::Dccp),
            Self::Icmp | Self::Icmpv6 | Self::Other(_) => None,
        }
    }
}

impl fmt::Display for PacketProtocol {
    /// «tcp», «icmpv6», as firewalld writes protocols.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => f.write_str("tcp"),
            Self::Udp => f.write_str("udp"),
            Self::Sctp => f.write_str("sctp"),
            Self::Dccp => f.write_str("dccp"),
            Self::Icmp => f.write_str("icmp"),
            Self::Icmpv6 => f.write_str("icmpv6"),
            Self::Other(name) => write!(f, "{}", name.to_lowercase()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Icmp {
    pub kind: u8,
    pub code: u8,
}

/// One refused packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyEvent {
    pub time: Usec,
    pub cause: DenyCause,
    pub in_interface: Option<String>,
    pub out_interface: Option<String>,
    /// Destination, source and type of the link-layer header, as logged;
    /// `None` for packets looped back from this computer.
    pub mac: Option<String>,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: PacketProtocol,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub icmp: Option<Icmp>,
    /// `SYN`, `DF` and the other flags, in the order logged.
    pub flags: Vec<String>,
    /// Length of the IP packet.
    pub length: Option<u32>,
    /// `TTL` (IPv4) or `HOPLIMIT` (IPv6).
    pub ttl: Option<u8>,
    /// The journal message as it is.
    pub raw: String,
}

/// What was knocked on: a port, or an ICMP type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Target {
    Port(u16),
    Icmp(u8),
    Nothing,
}

impl DenyEvent {
    pub fn target(&self) -> Target {
        match (self.dst_port, self.icmp) {
            (Some(port), _) => Target::Port(port),
            (None, Some(icmp)) => Target::Icmp(icmp.kind),
            (None, None) => Target::Nothing,
        }
    }
}

/// The zone of a group, or the firewalld rule when no zone refused it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GroupCause {
    Zone(String),
    Service(ServiceDrop),
}

impl From<&DenyCause> for GroupCause {
    fn from(cause: &DenyCause) -> Self {
        match cause {
            DenyCause::Zone { zone, .. } | DenyCause::IcmpBlock { zone, .. } => {
                Self::Zone(zone.clone())
            }
            DenyCause::Service(drop) => Self::Service(*drop),
        }
    }
}

/// «source → port» in one zone.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GroupKey {
    pub src: IpAddr,
    pub protocol: PacketProtocol,
    pub target: Target,
    pub cause: GroupCause,
}

/// Broadcast and multicast destinations: `255.255.255.255`, the broadcast
/// address of a local network, `224.0.0.0/4` and `ff00::/8`.
pub fn is_broadcast(dst: IpAddr, local_broadcasts: &[Ipv4Addr]) -> bool {
    match dst {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.is_multicast() || local_broadcasts.contains(&v4),
        IpAddr::V6(v6) => v6.is_multicast(),
    }
}

/// The refused packets of one group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub key: GroupKey,
    /// Packets per minute (minutes since the epoch).
    minutes: BTreeMap<u64, u32>,
    pub first: Usec,
    pub last: Usec,
    pub interfaces: BTreeSet<String>,
    /// Addresses the packets were sent to, at most [`DESTINATIONS`].
    pub destinations: BTreeSet<IpAddr>,
    /// Every packet went to a broadcast or multicast address.
    pub broadcast: bool,
    /// The newest raw events, oldest first.
    pub recent: VecDeque<DenyEvent>,
}

/// How many destinations a group remembers.
pub const DESTINATIONS: usize = 8;

impl Group {
    pub fn count(&self) -> u64 {
        self.minutes.values().map(|n| u64::from(*n)).sum()
    }

    /// Packets since `since`.
    pub fn count_since(&self, since: Usec) -> u64 {
        self.minutes
            .range(since / MINUTE..)
            .map(|(minute, n)| {
                // The first minute is counted only if it started in time;
                // otherwise by its recent events, when they reach that far.
                if minute * MINUTE >= since {
                    u64::from(*n)
                } else {
                    0
                }
            })
            .sum::<u64>()
            + self.partial_minute(since)
    }

    /// Packets of the minute `since` falls in, counted from `since` on: the
    /// recent events tell, as far as they reach.
    fn partial_minute(&self, since: Usec) -> u64 {
        if since.is_multiple_of(MINUTE) {
            return 0;
        }
        let end = (since / MINUTE + 1) * MINUTE;
        self.recent
            .iter()
            .filter(|e| e.time >= since && e.time < end)
            .count() as u64
    }

    /// Whether `listener` takes these packets: same protocol and port, and
    /// an address they were sent to (or any address).
    pub fn reaches(&self, listener: &Listener) -> bool {
        let Target::Port(port) = self.key.target else {
            return false;
        };
        if self.key.protocol.port_protocol() != Some(listener.socket.protocol)
            || listener.socket.port != port
        {
            return false;
        }
        let bound = canonical(listener.socket.address);
        if bound.is_unspecified() {
            return match listener.socket.address {
                IpAddr::V4(_) => self.destinations.iter().any(|d| canonical(*d).is_ipv4()),
                IpAddr::V6(_) => {
                    !listener.socket.v6only || self.destinations.iter().any(IpAddr::is_ipv6)
                }
            };
        }
        self.destinations.iter().any(|d| canonical(*d) == bound)
    }
}

fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        IpAddr::V4(_) => address,
    }
}

/// The time a log screen looks back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Period {
    Quarter,
    #[default]
    Hour,
    Day,
    Week,
}

impl Period {
    pub const ALL: [Period; 4] = [Self::Quarter, Self::Hour, Self::Day, Self::Week];

    pub fn usec(self) -> Usec {
        let minutes = match self {
            Self::Quarter => 15,
            Self::Hour => 60,
            Self::Day => 24 * 60,
            Self::Week => 7 * 24 * 60,
        };
        minutes * MINUTE
    }
}

/// Refused packets since a moment, grouped.
#[derive(Debug, Clone)]
pub struct DenyLog {
    since: Usec,
    recent_limit: usize,
    groups: HashMap<GroupKey, Group>,
}

impl DenyLog {
    /// Keeps at most `recent_limit` raw events per group.
    pub fn new(since: Usec, recent_limit: usize) -> Self {
        Self {
            since,
            recent_limit,
            groups: HashMap::new(),
        }
    }

    pub fn since(&self) -> Usec {
        self.since
    }

    /// Adds a packet; older than the start of the log it is left out.
    pub fn add(&mut self, event: DenyEvent, local_broadcasts: &[Ipv4Addr]) {
        if event.time < self.since {
            return;
        }
        let key = GroupKey {
            src: event.src,
            protocol: event.protocol.clone(),
            target: event.target(),
            cause: GroupCause::from(&event.cause),
        };
        let broadcast = is_broadcast(event.dst, local_broadcasts);
        let group = self.groups.entry(key.clone()).or_insert_with(|| Group {
            key,
            minutes: BTreeMap::new(),
            first: event.time,
            last: event.time,
            interfaces: BTreeSet::new(),
            destinations: BTreeSet::new(),
            broadcast: true,
            recent: VecDeque::new(),
        });
        *group.minutes.entry(event.time / MINUTE).or_default() += 1;
        group.first = group.first.min(event.time);
        group.last = group.last.max(event.time);
        group.broadcast &= broadcast;
        if let Some(interface) = &event.in_interface {
            group.interfaces.insert(interface.clone());
        }
        if group.destinations.len() < DESTINATIONS {
            group.destinations.insert(event.dst);
        }
        if self.recent_limit > 0 {
            if group.recent.len() == self.recent_limit {
                group.recent.pop_front();
            }
            group.recent.push_back(event);
        }
    }

    /// Moves the start of the log forward, forgetting what is older. Whole
    /// minutes before `since` go; the minute `since` falls in stays whole
    /// (the counts are kept per minute).
    pub fn forget_before(&mut self, since: Usec) {
        if since <= self.since {
            return;
        }
        self.since = since;
        let first_minute = since / MINUTE;
        self.groups.retain(|_, group| {
            group.minutes = group.minutes.split_off(&first_minute);
            group.recent.retain(|e| e.time >= since);
            if group.first < since {
                group.first = group
                    .recent
                    .front()
                    .map_or(since, |e| e.time)
                    .min(group.last);
            }
            !group.minutes.is_empty()
        });
    }

    /// The groups, the latest first.
    pub fn groups(&self) -> Vec<&Group> {
        let mut groups: Vec<&Group> = self.groups.values().collect();
        groups.sort_by(|a, b| b.last.cmp(&a.last).then_with(|| a.key.cmp(&b.key)));
        groups
    }

    /// Packets refused since `since`.
    pub fn count_since(&self, since: Usec) -> u64 {
        self.groups.values().map(|g| g.count_since(since)).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listeners::{Owner, Socket};

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("address")
    }

    fn event(time: Usec, src: &str, dst: &str, port: u16) -> DenyEvent {
        DenyEvent {
            time,
            cause: DenyCause::Zone {
                zone: "public".into(),
                chain: Chain::In,
                action: DenyAction::Reject,
            },
            in_interface: Some("enp5s0".into()),
            out_interface: None,
            mac: None,
            src: ip(src),
            dst: ip(dst),
            protocol: PacketProtocol::Tcp,
            src_port: Some(40000),
            dst_port: Some(port),
            icmp: None,
            flags: vec!["SYN".into()],
            length: Some(60),
            ttl: Some(64),
            raw: String::new(),
        }
    }

    const T0: Usec = 1_797_326_100 * 1_000_000;

    #[test]
    fn same_source_and_port_is_one_group() {
        let mut log = DenyLog::new(T0, 3);
        for i in 0..5 {
            log.add(event(T0 + i * 1_000_000, "10.0.0.7", "10.0.0.1", 22), &[]);
        }
        log.add(event(T0 + 9_000_000, "10.0.0.7", "10.0.0.1", 23), &[]);
        let mut other = event(T0 + 8_000_000, "10.0.0.7", "10.0.0.1", 22);
        other.protocol = PacketProtocol::Udp;
        log.add(other, &[]);
        let mut wifi = event(T0 + 7_000_000, "10.0.0.7", "10.0.0.1", 22);
        wifi.in_interface = Some("wlan0".into());
        log.add(wifi, &[]);

        let groups = log.groups();
        assert_eq!(groups.len(), 3);
        // The latest first.
        assert_eq!(groups[0].key.target, Target::Port(23));
        let ssh = groups
            .iter()
            .find(|g| g.key.protocol == PacketProtocol::Tcp && g.key.target == Target::Port(22))
            .expect("ssh group");
        assert_eq!(ssh.count(), 6);
        assert_eq!((ssh.first, ssh.last), (T0, T0 + 7_000_000));
        assert_eq!(
            ssh.interfaces.iter().collect::<Vec<_>>(),
            ["enp5s0", "wlan0"]
        );
        // Only the newest raw events are kept.
        assert_eq!(ssh.recent.len(), 3);
        assert_eq!(ssh.recent.back().map(|e| e.time), Some(T0 + 7_000_000));
    }

    #[test]
    fn zones_and_firewall_rules_are_apart() {
        let mut log = DenyLog::new(T0, 1);
        log.add(event(T0, "10.0.0.7", "10.0.0.1", 22), &[]);
        let mut drop = event(T0, "10.0.0.7", "10.0.0.1", 22);
        drop.cause = DenyCause::Zone {
            zone: "drop".into(),
            chain: Chain::In,
            action: DenyAction::Drop,
        };
        log.add(drop, &[]);
        let mut invalid = event(T0, "10.0.0.7", "10.0.0.1", 22);
        invalid.cause = DenyCause::Service(ServiceDrop::InvalidState);
        log.add(invalid, &[]);
        let causes: BTreeSet<GroupCause> =
            log.groups().iter().map(|g| g.key.cause.clone()).collect();
        assert_eq!(
            causes,
            BTreeSet::from([
                GroupCause::Zone("drop".into()),
                GroupCause::Zone("public".into()),
                GroupCause::Service(ServiceDrop::InvalidState),
            ])
        );
        assert_eq!(DenyCause::Service(ServiceDrop::ReversePath).zone(), None);
    }

    #[test]
    fn icmp_groups_by_type() {
        let mut log = DenyLog::new(T0, 1);
        for kind in [8, 8, 13] {
            let mut ping = event(T0, "10.0.0.7", "10.0.0.1", 0);
            ping.dst_port = None;
            ping.src_port = None;
            ping.protocol = PacketProtocol::Icmp;
            ping.icmp = Some(Icmp { kind, code: 0 });
            log.add(ping, &[]);
        }
        let targets: Vec<(Target, u64)> = log
            .groups()
            .iter()
            .map(|g| (g.key.target, g.count()))
            .collect();
        assert!(targets.contains(&(Target::Icmp(8), 2)));
        assert!(targets.contains(&(Target::Icmp(13), 1)));
    }

    #[test]
    fn broadcasts() {
        let local = [Ipv4Addr::new(10, 209, 73, 255)];
        for dst in [
            "255.255.255.255",
            "10.209.73.255",
            "224.0.0.251",
            "239.255.255.250",
            "ff02::fb",
            "ff05::1:3",
        ] {
            assert!(is_broadcast(ip(dst), &local), "{dst}");
        }
        for dst in ["10.209.73.151", "10.0.0.255", "fd42::1", "fe80::1"] {
            assert!(!is_broadcast(ip(dst), &local), "{dst}");
        }

        let mut log = DenyLog::new(T0, 1);
        log.add(event(T0, "10.209.73.1", "10.209.73.255", 137), &local);
        log.add(event(T0, "10.209.73.1", "224.0.0.251", 5353), &local);
        log.add(event(T0, "10.209.73.1", "10.209.73.151", 5353), &local);
        let broadcast = |port| {
            log.groups()
                .iter()
                .find(|g| g.key.target == Target::Port(port))
                .map(|g| g.broadcast)
        };
        assert_eq!(broadcast(137), Some(true));
        // One unicast packet makes the group not a broadcast one.
        assert_eq!(broadcast(5353), Some(false));
    }

    #[test]
    fn period_bounds() {
        let since = T0 + 30 * 1_000_000;
        let mut log = DenyLog::new(since, 10);
        // Exactly at the start counts; a moment before does not.
        log.add(event(since - 1, "10.0.0.7", "10.0.0.1", 22), &[]);
        log.add(event(since, "10.0.0.7", "10.0.0.1", 22), &[]);
        log.add(event(since + MINUTE, "10.0.0.7", "10.0.0.1", 22), &[]);
        log.add(event(since + 3 * MINUTE, "10.0.0.8", "10.0.0.1", 80), &[]);
        assert_eq!(log.count_since(since), 3);
        assert_eq!(log.count_since(since + MINUTE), 2);
        assert_eq!(log.count_since(since + 2 * MINUTE), 1);

        log.forget_before(since + 2 * MINUTE);
        let groups = log.groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].key.src, ip("10.0.0.8"));
        assert_eq!(groups[0].first, since + 3 * MINUTE);
        // Moving back changes nothing.
        log.forget_before(T0);
        assert_eq!(log.since(), since + 2 * MINUTE);
        assert_eq!(Period::Hour.usec(), 60 * MINUTE);
        assert_eq!(Period::Week.usec(), 7 * 24 * 60 * MINUTE);
    }

    #[test]
    fn who_listens_on_the_port() {
        let listener = |address: &str, port, protocol, v6only| Listener {
            socket: Socket {
                protocol,
                address: ip(address),
                port,
                v6only,
                device: None,
            },
            uid: 0,
            user: None,
            inode: 1,
            owner: Owner::default(),
            process: None,
        };
        let mut log = DenyLog::new(T0, 1);
        log.add(event(T0, "10.0.0.7", "10.209.73.151", 22), &[]);
        let group = log.groups()[0].clone();
        assert!(group.reaches(&listener("0.0.0.0", 22, Protocol::Tcp, false)));
        assert!(group.reaches(&listener("10.209.73.151", 22, Protocol::Tcp, false)));
        assert!(group.reaches(&listener("::", 22, Protocol::Tcp, false)));
        assert!(!group.reaches(&listener("::", 22, Protocol::Tcp, true)));
        assert!(!group.reaches(&listener("127.0.0.1", 22, Protocol::Tcp, false)));
        assert!(!group.reaches(&listener("0.0.0.0", 22, Protocol::Udp, false)));
        assert!(!group.reaches(&listener("0.0.0.0", 2222, Protocol::Tcp, false)));
    }
}
