// SPDX-License-Identifier: GPL-3.0-or-later
//! Listening sockets and whether the current zones let the network reach
//! them (docs/concept.md, screen 3).
//!
//! Nothing here is guessed from a port number: a socket is named only by
//! what the kernel says about it (its cgroup, its process for sockets of the
//! user), and a verdict only says «exposed» when a rule of the zone allows
//! the port. Whatever cannot be known is reported as unknown.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;

use crate::own_rules::{Access, OwnRule, Source};
use crate::zone_choice::ZoneChoice;
use crate::zone_rules::{Port, Protocol, ZoneAction, ZoneItem, ZoneRules, ZoneTarget};

/// A network interface and its addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    /// The bridge it is a port of: packets of a port come in on the bridge,
    /// so the port is not a way of its own to a socket (docs/recon.md §13.2).
    pub bridge: Option<String>,
    pub loopback: bool,
    /// `IFF_UP`: a down interface takes no traffic at all.
    pub up: bool,
    /// `net.ipv6.conf.<if>.disable_ipv6`.
    pub ipv6_disabled: bool,
    /// `net.ipv4.conf.<if>.route_localnet`: packets for 127.0.0.0/8 coming
    /// in on the interface are accepted.
    pub route_localnet: bool,
    pub addresses: Vec<IpAddr>,
    /// The networks its addresses are in, loopback aside.
    pub networks: Vec<Source>,
    /// Broadcast addresses of its IPv4 networks.
    pub broadcasts: Vec<std::net::Ipv4Addr>,
}

impl Interface {
    /// What «only from this network» stands for: the networks other devices
    /// on it have addresses of. A lone address is no network, and link-local
    /// ones are left out, as every network has the same.
    pub fn neighbours(&self) -> Vec<Source> {
        let mut found: Vec<Source> = Vec::new();
        for network in &self.networks {
            if !network.is_host() && !network.is_link_local() && !found.contains(network) {
                found.push(*network);
            }
        }
        found
    }
}

/// Whether `address` is of a device on a network this computer is in.
pub fn is_neighbour(interfaces: &[Interface], address: IpAddr) -> bool {
    interfaces
        .iter()
        .flat_map(|i| &i.networks)
        .any(|network| !network.is_host() && network.contains(address))
}

/// Where a socket listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    pub protocol: Protocol,
    pub address: IpAddr,
    pub port: u16,
    /// For IPv6 sockets: `IPV6_V6ONLY`, so `[::]` takes no IPv4.
    pub v6only: bool,
    /// The interface of `SO_BINDTODEVICE`.
    pub device: Option<String>,
}

impl fmt::Display for Socket {
    /// «0.0.0.0:22/tcp», «[::]:22/tcp».
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.address {
            IpAddr::V4(address) => write!(f, "{address}")?,
            IpAddr::V6(address) => write!(f, "[{address}]")?,
        }
        write!(f, ":{}/{}", self.port, self.protocol.as_str())
    }
}

/// The systemd unit a socket belongs to, from its cgroup.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Owner {
    /// `ssh.socket`, `cups.service`, `app-gnome-org.gnome.Nautilus-1234.scope`.
    pub unit: Option<String>,
    /// The application ID of an application unit (systemd/XDG convention).
    pub app_id: Option<String>,
}

/// The process that holds a socket; only known for the user's own sockets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    /// `/proc/<pid>/comm`.
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    pub socket: Socket,
    pub uid: u32,
    /// The account name of `uid`, when it has one.
    pub user: Option<String>,
    pub inode: u32,
    pub owner: Owner,
    pub process: Option<Process>,
}

/// How far a socket can be reached. Ordered from the safest to the worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Exposure {
    /// Only from this computer.
    LocalOnly,
    /// Listens on the network, but the zone lets nothing in to it.
    Blocked,
    /// The rules of the zone cannot be read at this access level.
    Unknown,
    /// Rules the application does not interpret may let it in.
    Possibly,
    /// A rule of the zone lets the network in.
    Exposed,
}

/// Why a verdict was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// The socket listens on a loopback address or device.
    Loopback,
    /// No interface carries an address the socket could take traffic on.
    NoNetwork,
    /// The socket is bound to an address no interface has.
    AddressNotAssigned,
    /// Panic mode drops everything.
    PanicMode,
    /// The zone's rules are hidden by the system policy.
    RulesHidden,
    /// The interface is in no zone and there is no default zone.
    NoZone,
    /// The zone has target `ACCEPT`.
    ZoneAcceptsAll,
    Service(String),
    Port(Port),
    /// The zone or a service of it allows a whole protocol.
    Protocol(String),
    /// «Allow only from…» lets this source in, and nobody else.
    OnlyFrom(OwnRule),
    /// The zone has rich rules, forward ports or sources.
    AdvancedRules,
    /// A zone bound to source addresses allows the port for those addresses.
    SourceZone(String),
    /// A service of the zone whose ports could not be read.
    ServiceUnknown(String),
    /// No rule of the zone allows the port.
    NotAllowed,
}

/// How traffic coming in on an interface reaches a socket.
///
/// Linux is a weak host: a packet for any local address is accepted on any
/// interface, and firewalld picks the zone by the interface the packet came
/// in on, not by its destination address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Path {
    /// The interface has the socket's address (for a wildcard socket, an
    /// address of a family it takes), or the socket is bound to it.
    Direct,
    /// The interface does not have the address, but takes packets for it
    /// when a sender on that interface routes through this computer
    /// (containers, virtual machines, VPN peers, neighbours).
    Routed,
    /// A loopback socket reached through an interface with `route_localnet`.
    RouteLocalnet,
}

/// The verdict for one interface the socket can be reached from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceVerdict {
    pub interface: String,
    pub path: Path,
    /// The zone that applies to traffic coming in on the interface.
    pub zone: Option<String>,
    /// The interface is in no zone of its own, so the default zone applies.
    pub via_default: bool,
    pub exposure: Exposure,
    pub reason: Reason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Visibility {
    /// The worst verdict of all interfaces, routed paths included.
    pub exposure: Exposure,
    /// The reason when no interface is involved (loopback, no network).
    pub reason: Option<Reason>,
    pub interfaces: Vec<InterfaceVerdict>,
}

/// Ports and protocols a firewalld service opens.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServicePorts {
    pub ports: Vec<Port>,
    pub protocols: Vec<String>,
}

/// Everything about firewalld a verdict depends on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FirewallState {
    pub default_zone: Option<String>,
    /// Zone of each interface bound to one.
    pub interface_zones: HashMap<String, String>,
    /// Runtime rules of the active zones; `None` while they are hidden.
    pub zones: Option<HashMap<String, ZoneRules>>,
    /// Ports of the services those zones use, as far as read.
    pub services: HashMap<String, ServicePorts>,
    pub panic: bool,
}

impl FirewallState {
    /// The zone of traffic coming in on `interface`.
    fn zone_of(&self, interface: &str) -> (Option<&str>, bool) {
        match self.interface_zones.get(interface) {
            Some(zone) => (Some(zone.as_str()), false),
            None => (self.default_zone.as_deref(), true),
        }
    }
}

/// Which interfaces a socket takes traffic from, and the verdict for each.
pub fn visibility(
    socket: &Socket,
    interfaces: &[Interface],
    firewall: &FirewallState,
) -> Visibility {
    let local = |reason| Visibility {
        exposure: Exposure::LocalOnly,
        reason: Some(reason),
        interfaces: Vec::new(),
    };

    let paths = match paths(socket, interfaces) {
        Ok(paths) => paths,
        Err(Reason::AddressNotAssigned) => {
            return Visibility {
                exposure: Exposure::Unknown,
                reason: Some(Reason::AddressNotAssigned),
                interfaces: Vec::new(),
            };
        }
        Err(reason) => return local(reason),
    };

    let verdicts: Vec<InterfaceVerdict> = paths
        .into_iter()
        .map(|(interface, path)| interface_verdict(socket, interface, path, firewall))
        .collect();
    Visibility {
        exposure: verdicts
            .iter()
            .map(|v| v.exposure)
            .max()
            .unwrap_or(Exposure::LocalOnly),
        reason: None,
        interfaces: verdicts,
    }
}

impl Visibility {
    /// The summary comes only from routed paths: the socket is not reachable
    /// that way from the interfaces that carry its address.
    pub fn only_routed(&self) -> bool {
        let is_worst = |v: &&InterfaceVerdict| v.exposure == self.exposure;
        let mut worst = self.interfaces.iter().filter(is_worst).peekable();
        worst.peek().is_some() && worst.all(|v| v.path != Path::Direct)
    }

    /// Takes in the verdict of another socket of the same group: the worst
    /// of both, for every interface and as a whole.
    fn merge(&mut self, other: Visibility) {
        for verdict in other.interfaces {
            let same = self
                .interfaces
                .iter_mut()
                .find(|v| v.interface == verdict.interface && v.path == verdict.path);
            match same {
                Some(own) if own.exposure < verdict.exposure => *own = verdict,
                Some(_) => {}
                None => self.interfaces.push(verdict),
            }
        }
        self.interfaces.sort_by_key(|v| v.path);
        if other.exposure > self.exposure {
            self.exposure = other.exposure;
            self.reason = other.reason;
        }
    }
}

/// Whose socket it is, as far as that is known.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Holder {
    Process(u32),
    /// Someone else's socket: the process is not known, its unit is.
    Unit(u32, String),
    /// Nothing is known, so nothing says two such sockets belong together.
    Socket(u32),
}

/// What makes sockets one row: the program, protocol, address and port.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ListenerKey {
    protocol: Protocol,
    address: IpAddr,
    port: u16,
    holder: Holder,
}

impl Listener {
    pub fn key(&self) -> ListenerKey {
        let holder = match (&self.process, &self.owner.unit) {
            (Some(process), _) => Holder::Process(process.pid),
            (None, Some(unit)) => Holder::Unit(self.uid, unit.clone()),
            (None, None) => Holder::Socket(self.inode),
        };
        ListenerKey {
            protocol: self.socket.protocol,
            address: self.socket.address,
            port: self.socket.port,
            holder,
        }
    }
}

/// Sockets of one program that differ only in the interface, as a program
/// opens them when it needs one per interface (wsdd, mDNS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerGroup {
    /// The first socket stands for the group.
    pub first: Listener,
    /// How many sockets there are, the first included.
    pub sockets: usize,
    /// The interfaces they are bound to, sorted; empty when at least one is
    /// bound to none, as it is not limited to an interface.
    pub devices: Vec<String>,
    /// The worst verdict of all of them: reachable when any one is.
    pub visibility: Visibility,
}

/// Puts the sockets that are the same to the user into one group each, in
/// the order of their first sockets.
pub fn group_listeners(
    listeners: &[Listener],
    interfaces: &[Interface],
    firewall: &FirewallState,
) -> Vec<ListenerGroup> {
    let mut groups: Vec<ListenerGroup> = Vec::new();
    let mut unbound: Vec<bool> = Vec::new();
    let mut index: HashMap<ListenerKey, usize> = HashMap::new();
    for listener in listeners {
        let seen = visibility(&listener.socket, interfaces, firewall);
        let at = *index.entry(listener.key()).or_insert_with(|| {
            groups.push(ListenerGroup {
                first: listener.clone(),
                sockets: 0,
                devices: Vec::new(),
                visibility: seen.clone(),
            });
            unbound.push(false);
            groups.len() - 1
        });
        let group = &mut groups[at];
        group.sockets += 1;
        group.visibility.merge(seen);
        match &listener.socket.device {
            Some(device) => group.devices.push(device.clone()),
            None => unbound[at] = true,
        }
    }
    for (group, unbound) in groups.iter_mut().zip(unbound) {
        if unbound {
            group.devices.clear();
        }
        group.devices.sort();
        group.devices.dedup();
    }
    groups
}

/// The interfaces traffic can reach the socket from, direct ones first;
/// the error is the reason when none can.
fn paths<'a>(
    socket: &Socket,
    interfaces: &'a [Interface],
) -> Result<Vec<(&'a Interface, Path)>, Reason> {
    let address = canonical(socket.address);
    let up: Vec<&Interface> = interfaces
        .iter()
        .filter(|i| i.up && !i.loopback && i.bridge.is_none())
        .collect();
    let has = |interface: &Interface| interface.addresses.iter().any(|a| canonical(*a) == address);

    let mut paths: Vec<(&Interface, Path)> = if let Some(device) = &socket.device {
        // SO_BINDTODEVICE, also set by binding to a link-local address with
        // its scope: that interface only.
        match interfaces.iter().find(|i| &i.name == device) {
            Some(interface) if interface.loopback => return Err(Reason::Loopback),
            // Nothing for this computer comes in on the port of a bridge.
            Some(interface) if interface.bridge.is_some() => return Err(Reason::NoNetwork),
            Some(interface) if interface.up => vec![(interface, Path::Direct)],
            // Down or gone: nothing reaches the socket.
            _ => return Err(Reason::NoNetwork),
        }
    } else if address.is_loopback() {
        // Only IPv4 has route_localnet; ::1 never leaves the computer.
        let routed: Vec<_> = match address {
            IpAddr::V4(_) => up
                .iter()
                .filter(|i| i.route_localnet)
                .map(|i| (*i, Path::RouteLocalnet))
                .collect(),
            IpAddr::V6(_) => Vec::new(),
        };
        if routed.is_empty() {
            return Err(Reason::Loopback);
        }
        routed
    } else if is_link_local(address) {
        up.iter()
            .filter(|i| has(i))
            .map(|i| (*i, Path::Direct))
            .collect()
    } else if address.is_unspecified() || address.is_multicast() {
        // No interface has the address of a group: packets to it come in
        // on the interfaces where the program joined it, which the kernel
        // does not tell for a socket. All that could are taken.
        let (ipv4, ipv6) = match socket.address {
            IpAddr::V4(_) => (true, false),
            IpAddr::V6(_) if address.is_multicast() => (address.is_ipv4(), address.is_ipv6()),
            IpAddr::V6(_) => (!socket.v6only, true),
        };
        up.iter()
            .filter_map(|i| {
                let ipv6 = ipv6 && !i.ipv6_disabled;
                if !ipv4 && !ipv6 {
                    return None;
                }
                let direct = i.addresses.iter().any(|a| match canonical(*a) {
                    IpAddr::V4(_) => ipv4,
                    IpAddr::V6(_) => ipv6,
                });
                Some((*i, if direct { Path::Direct } else { Path::Routed }))
            })
            .collect()
    } else {
        // An address no interface has is not local: nothing is delivered.
        if !interfaces.iter().any(&has) {
            return Err(Reason::AddressNotAssigned);
        }
        let ipv6 = address.is_ipv6();
        up.iter()
            .filter(|i| !(ipv6 && i.ipv6_disabled))
            .map(|i| (*i, if has(i) { Path::Direct } else { Path::Routed }))
            .collect()
    };
    if paths.is_empty() {
        return Err(Reason::NoNetwork);
    }
    paths.sort_by_key(|(_, path)| *path);
    Ok(paths)
}

/// An IPv4-mapped IPv6 address as the IPv4 address it stands for.
fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => address,
        },
        IpAddr::V4(_) => address,
    }
}

fn is_link_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
        IpAddr::V4(_) => false,
    }
}

fn interface_verdict(
    socket: &Socket,
    interface: &Interface,
    path: Path,
    firewall: &FirewallState,
) -> InterfaceVerdict {
    let (zone, via_default) = firewall.zone_of(&interface.name);
    // firewalld treats both paths alike: the zone of the incoming interface.
    let (exposure, reason) = zone_verdict(socket, zone, firewall);
    InterfaceVerdict {
        interface: interface.name.clone(),
        path,
        zone: zone.map(str::to_owned),
        via_default,
        exposure,
        reason,
    }
}

fn zone_verdict(
    socket: &Socket,
    zone: Option<&str>,
    firewall: &FirewallState,
) -> (Exposure, Reason) {
    if firewall.panic {
        return (Exposure::Blocked, Reason::PanicMode);
    }
    let Some(zone) = zone else {
        return (Exposure::Unknown, Reason::NoZone);
    };
    let Some(zones) = &firewall.zones else {
        return (Exposure::Unknown, Reason::RulesHidden);
    };
    let Some(rules) = zones.get(zone) else {
        return (Exposure::Unknown, Reason::RulesHidden);
    };

    match allows(socket, rules, &firewall.services) {
        Allows::Yes(reason) => return (Exposure::Exposed, reason),
        Allows::Maybe(reason) => return (Exposure::Possibly, reason),
        Allows::No => {}
    }
    if rules.foreign_rules().next().is_some()
        || !rules.forward_ports.is_empty()
        || !rules.sources.is_empty()
    {
        return (Exposure::Possibly, Reason::AdvancedRules);
    }
    // Traffic from the sources of another zone is handled by that zone,
    // whatever interface it comes in on.
    let mut source_zones: Vec<(&String, &ZoneRules)> = zones
        .iter()
        .filter(|(name, rules)| name.as_str() != zone && !rules.sources.is_empty())
        .collect();
    source_zones.sort_by_key(|(name, _)| name.as_str());
    for (name, rules) in source_zones {
        if !matches!(allows(socket, rules, &firewall.services), Allows::No) {
            return (Exposure::Possibly, Reason::SourceZone(name.clone()));
        }
    }
    (Exposure::Blocked, Reason::NotAllowed)
}

enum Allows {
    Yes(Reason),
    Maybe(Reason),
    No,
}

/// Whether the simple rules of a zone let traffic in to the socket.
fn allows(socket: &Socket, rules: &ZoneRules, services: &HashMap<String, ServicePorts>) -> Allows {
    if rules.target == ZoneTarget::Accept {
        return Allows::Yes(Reason::ZoneAcceptsAll);
    }
    let protocol = socket.protocol.as_str();
    let mut unknown = None;
    for name in &rules.services {
        match services.get(name) {
            Some(service) => {
                if service.ports.iter().any(|p| covers(p, socket))
                    || service.protocols.iter().any(|p| p == protocol)
                {
                    return Allows::Yes(Reason::Service(name.clone()));
                }
            }
            None => {
                unknown.get_or_insert_with(|| name.clone());
            }
        }
    }
    if let Some(port) = rules.ports.iter().find(|p| covers(p, socket)) {
        return Allows::Yes(Reason::Port(*port));
    }
    if rules.protocols.iter().any(|p| p == protocol) {
        return Allows::Yes(Reason::Protocol(protocol.to_owned()));
    }
    // A blocked address takes nothing back from a verdict: the others still
    // get in.
    for rule in rules.own_rules() {
        let OwnRule::AllowFrom { access, .. } = &rule else {
            continue;
        };
        match access {
            Access::Port(port) if covers(port, socket) => {
                return Allows::Yes(Reason::OnlyFrom(rule));
            }
            Access::Port(_) => {}
            Access::Service(name) => match services.get(name.as_str()) {
                Some(service) => {
                    if service.ports.iter().any(|p| covers(p, socket))
                        || service.protocols.iter().any(|p| p == protocol)
                    {
                        return Allows::Yes(Reason::OnlyFrom(rule));
                    }
                }
                None => {
                    unknown.get_or_insert_with(|| name.as_str().to_owned());
                }
            },
        }
    }
    match unknown {
        Some(service) => Allows::Maybe(Reason::ServiceUnknown(service)),
        None => Allows::No,
    }
}

fn covers(port: &Port, socket: &Socket) -> bool {
    port.protocol == socket.protocol && (port.start..=port.end).contains(&socket.port)
}

/// What the user can do about one interface verdict on the «Listeners»
/// screen. Only zones of the Home / Work / Public switcher are changed, as
/// on the «Zones» screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenerFix {
    /// Turn off the service that opens the port.
    CloseService { zone: String, service: String },
    /// Remove the zone's port (or range) that covers the socket.
    ClosePort { zone: String, port: Port },
    /// Take back «allow only from…».
    RemoveRule { zone: String, rule: OwnRule },
    /// Open the socket's port in the zone.
    Allow { zone: String, port: Port },
}

impl ListenerFix {
    pub fn for_verdict(socket: &Socket, verdict: &InterfaceVerdict) -> Option<Self> {
        let zone = verdict.zone.as_deref()?;
        ZoneChoice::from_zone(zone)?;
        let zone = zone.to_owned();
        match (&verdict.exposure, &verdict.reason) {
            (Exposure::Exposed, Reason::Service(service)) => Some(Self::CloseService {
                zone,
                service: service.clone(),
            }),
            (Exposure::Exposed, Reason::Port(port)) => Some(Self::ClosePort { zone, port: *port }),
            (Exposure::Exposed, Reason::OnlyFrom(rule)) => Some(Self::RemoveRule {
                zone,
                rule: rule.clone(),
            }),
            // Opening a port is offered where the socket is reached directly,
            // not to make a routed path work.
            (Exposure::Blocked, Reason::NotAllowed) if verdict.path == Path::Direct => {
                Some(Self::Allow {
                    zone,
                    port: Port {
                        start: socket.port,
                        end: socket.port,
                        protocol: socket.protocol,
                    },
                })
            }
            _ => None,
        }
    }

    pub fn zone(&self) -> &str {
        match self {
            Self::CloseService { zone, .. }
            | Self::ClosePort { zone, .. }
            | Self::RemoveRule { zone, .. }
            | Self::Allow { zone, .. } => zone,
        }
    }

    /// The change to make; `temporary` only applies to [`Self::Allow`] and
    /// opens the port in the runtime configuration for that many seconds.
    pub fn action(&self, temporary: Option<u32>) -> ZoneAction {
        match self {
            Self::CloseService { service, .. } => {
                ZoneAction::Disable(ZoneItem::Service(service.clone()))
            }
            Self::ClosePort { port, .. } => ZoneAction::Disable(ZoneItem::Port(*port)),
            Self::RemoveRule { rule, .. } => ZoneAction::Disable(ZoneItem::Rule(rule.clone())),
            Self::Allow { port, .. } => match temporary {
                Some(seconds) => ZoneAction::OpenFor(ZoneItem::Port(*port), seconds),
                None => ZoneAction::Enable(ZoneItem::Port(*port)),
            },
        }
    }
}

/// Ports other than `socket`'s that turning off `service` closes too.
pub fn also_closed(service: &ServicePorts, socket: &Socket) -> Vec<Port> {
    service
        .ports
        .iter()
        .filter(|p| !covers(p, socket) || p.start != p.end)
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zone_rules::ForwardPort;
    use std::net::Ipv6Addr;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("test address")
    }

    fn socket(address: &str, port: u16, protocol: Protocol) -> Socket {
        Socket {
            protocol,
            address: ip(address),
            port,
            v6only: true,
            device: None,
        }
    }

    fn tcp(port: u16) -> Port {
        Port {
            start: port,
            end: port,
            protocol: Protocol::Tcp,
        }
    }

    fn iface(name: &str, addresses: &[&str]) -> Interface {
        Interface {
            name: name.into(),
            bridge: None,
            loopback: name == "lo",
            up: true,
            ipv6_disabled: false,
            route_localnet: false,
            addresses: addresses.iter().map(|a| ip(a)).collect(),
            networks: Vec::new(),
            broadcasts: Vec::new(),
        }
    }

    fn interfaces() -> Vec<Interface> {
        vec![
            iface("lo", &["127.0.0.1", "::1"]),
            iface("enp5s0", &["10.209.73.151", "fd42::1", "fe80::1"]),
            iface("dummy0", &["10.99.0.1"]),
        ]
    }

    fn rules(services: &[&str], ports: &[Port]) -> ZoneRules {
        ZoneRules {
            services: services.iter().map(|s| s.to_string()).collect(),
            ports: ports.to_vec(),
            ..ZoneRules::default()
        }
    }

    /// enp5s0 in public (ssh, dhcpv6-client), dummy0 not bound, default public.
    fn firewall() -> FirewallState {
        let mut zones = HashMap::new();
        zones.insert("public".to_owned(), rules(&["ssh", "dhcpv6-client"], &[]));
        let mut services = HashMap::new();
        services.insert(
            "ssh".to_owned(),
            ServicePorts {
                ports: vec![tcp(22)],
                protocols: vec![],
            },
        );
        services.insert(
            "dhcpv6-client".to_owned(),
            ServicePorts {
                ports: vec![Port {
                    start: 546,
                    end: 546,
                    protocol: Protocol::Udp,
                }],
                protocols: vec![],
            },
        );
        FirewallState {
            default_zone: Some("public".into()),
            interface_zones: HashMap::from([("enp5s0".to_owned(), "public".to_owned())]),
            zones: Some(zones),
            services,
            panic: false,
        }
    }

    fn only(visibility: &Visibility) -> &InterfaceVerdict {
        assert_eq!(visibility.interfaces.len(), 1, "{visibility:?}");
        &visibility.interfaces[0]
    }

    /// The one interface that has the socket's address.
    fn direct(visibility: &Visibility) -> &InterfaceVerdict {
        let direct: Vec<_> = visibility
            .interfaces
            .iter()
            .filter(|v| v.path == Path::Direct)
            .collect();
        assert_eq!(direct.len(), 1, "{visibility:?}");
        direct[0]
    }

    fn paths(visibility: &Visibility) -> Vec<(String, Path)> {
        visibility
            .interfaces
            .iter()
            .map(|v| (v.interface.clone(), v.path))
            .collect()
    }

    fn named(list: &[(&str, Path)]) -> Vec<(String, Path)> {
        list.iter().map(|(n, p)| (n.to_string(), *p)).collect()
    }

    fn trusted(fw: &mut FirewallState, interface: &str) {
        fw.interface_zones
            .insert(interface.into(), "trusted".into());
        if let Some(zones) = fw.zones.as_mut() {
            zones.insert(
                "trusted".into(),
                ZoneRules {
                    target: ZoneTarget::Accept,
                    ..ZoneRules::default()
                },
            );
        }
    }

    #[test]
    fn loopback_is_local_only() {
        let fw = firewall();
        for address in ["127.0.0.1", "127.0.0.53", "::1", "::ffff:127.0.0.1"] {
            let v = visibility(&socket(address, 631, Protocol::Tcp), &interfaces(), &fw);
            assert_eq!(v.exposure, Exposure::LocalOnly, "{address}");
            assert_eq!(v.reason, Some(Reason::Loopback));
        }
        let mut on_lo = socket("0.0.0.0", 53, Protocol::Udp);
        on_lo.device = Some("lo".into());
        assert_eq!(
            visibility(&on_lo, &interfaces(), &fw).exposure,
            Exposure::LocalOnly
        );
    }

    #[test]
    fn service_exposes_and_says_which() {
        let v = visibility(
            &socket("0.0.0.0", 22, Protocol::Tcp),
            &interfaces(),
            &firewall(),
        );
        assert_eq!(v.exposure, Exposure::Exposed);
        // Both interfaces with IPv4; dummy0 falls to the default zone.
        assert_eq!(v.interfaces.len(), 2);
        assert!(
            v.interfaces
                .iter()
                .all(|i| i.reason == Reason::Service("ssh".into()))
        );
        let dummy = &v.interfaces[1];
        assert_eq!(
            (dummy.interface.as_str(), dummy.via_default),
            ("dummy0", true)
        );
        assert_eq!(dummy.zone.as_deref(), Some("public"));
    }

    #[test]
    fn other_protocol_of_the_same_port_is_blocked() {
        let v = visibility(
            &socket("0.0.0.0", 22, Protocol::Udp),
            &interfaces(),
            &firewall(),
        );
        assert_eq!(v.exposure, Exposure::Blocked);
        assert!(v.interfaces.iter().all(|i| i.reason == Reason::NotAllowed));
    }

    #[test]
    fn port_ranges() {
        let mut fw = firewall();
        let range = Port {
            start: 6000,
            end: 6010,
            protocol: Protocol::Tcp,
        };
        fw.zones = Some(HashMap::from([("public".to_owned(), rules(&[], &[range]))]));
        let at = |port| {
            visibility(
                &socket("10.209.73.151", port, Protocol::Tcp),
                &interfaces(),
                &fw,
            )
        };
        for port in [6000, 6005, 6010] {
            assert_eq!(direct(&at(port)).reason, Reason::Port(range), "{port}");
        }
        for port in [5999, 6011] {
            assert_eq!(at(port).exposure, Exposure::Blocked, "{port}");
        }
    }

    #[test]
    fn dual_stack() {
        use Path::*;
        let fw = firewall();
        let ifaces = interfaces();
        let mut v6 = socket("::", 22, Protocol::Tcp);
        // v6only: enp5s0 has IPv6; dummy0 has none, but takes IPv6 routed to it.
        let seen = |s: &Socket| paths(&visibility(s, &ifaces, &fw));
        assert_eq!(seen(&v6), named(&[("enp5s0", Direct), ("dummy0", Routed)]));
        // Not v6only: dummy0 has IPv4, so it is direct as well.
        v6.v6only = false;
        assert_eq!(seen(&v6), named(&[("enp5s0", Direct), ("dummy0", Direct)]));
        let v4 = socket("0.0.0.0", 22, Protocol::Tcp);
        assert_eq!(seen(&v4), named(&[("enp5s0", Direct), ("dummy0", Direct)]));
        // A mapped address is the IPv4 address of enp5s0.
        let mapped = socket("::ffff:10.209.73.151", 22, Protocol::Tcp);
        assert_eq!(
            seen(&mapped),
            named(&[("enp5s0", Direct), ("dummy0", Routed)])
        );
    }

    #[test]
    fn specific_address_and_device() {
        let fw = firewall();
        let ifaces = interfaces();
        let link_local = socket("fe80::1", 546, Protocol::Udp);
        let v = visibility(&link_local, &ifaces, &fw);
        assert_eq!(only(&v).reason, Reason::Service("dhcpv6-client".into()));

        let mut bound = socket("0.0.0.0", 22, Protocol::Tcp);
        bound.device = Some("dummy0".into());
        assert_eq!(only(&visibility(&bound, &ifaces, &fw)).interface, "dummy0");

        let elsewhere = socket("192.0.2.7", 22, Protocol::Tcp);
        let v = visibility(&elsewhere, &ifaces, &fw);
        assert_eq!(
            (v.exposure, v.reason),
            (Exposure::Unknown, Some(Reason::AddressNotAssigned))
        );

        let mut gone = socket("0.0.0.0", 22, Protocol::Tcp);
        gone.device = Some("wlan9".into());
        assert_eq!(
            visibility(&gone, &ifaces, &fw).exposure,
            Exposure::LocalOnly
        );

        let no_network = &ifaces[..1];
        let v = visibility(&socket("0.0.0.0", 22, Protocol::Tcp), no_network, &fw);
        assert_eq!(v.reason, Some(Reason::NoNetwork));
    }

    #[test]
    fn trusted_interface_and_worst_verdict() {
        let mut fw = firewall();
        fw.interface_zones.insert("dummy0".into(), "trusted".into());
        if let Some(zones) = fw.zones.as_mut() {
            zones.insert(
                "trusted".into(),
                ZoneRules {
                    target: ZoneTarget::Accept,
                    ..ZoneRules::default()
                },
            );
        }
        let v = visibility(&socket("0.0.0.0", 8000, Protocol::Tcp), &interfaces(), &fw);
        assert_eq!(v.exposure, Exposure::Exposed);
        assert_eq!(v.interfaces[0].exposure, Exposure::Blocked);
        assert_eq!(v.interfaces[1].reason, Reason::ZoneAcceptsAll);
        assert!(!v.interfaces[1].via_default);
    }

    #[test]
    fn hidden_rules_are_unknown_not_blocked() {
        let mut fw = firewall();
        fw.zones = None;
        let v = visibility(&socket("0.0.0.0", 22, Protocol::Tcp), &interfaces(), &fw);
        assert_eq!(v.exposure, Exposure::Unknown);
        assert!(v.interfaces.iter().all(|i| i.reason == Reason::RulesHidden));
        // Loopback stays local even then.
        let v = visibility(&socket("127.0.0.1", 631, Protocol::Tcp), &interfaces(), &fw);
        assert_eq!(v.exposure, Exposure::LocalOnly);
    }

    #[test]
    fn advanced_rules_make_it_possible() {
        let fw_with = |change: fn(&mut ZoneRules)| {
            let mut fw = firewall();
            if let Some(public) = fw.zones.as_mut().and_then(|z| z.get_mut("public")) {
                change(public);
            }
            fw
        };
        let s = socket("10.209.73.151", 8000, Protocol::Tcp);
        for fw in [
            fw_with(|r| {
                r.rich_rules
                    .push("rule port port=\"8000\" protocol=\"tcp\" accept".into())
            }),
            fw_with(|r| {
                r.forward_ports.push(ForwardPort {
                    port: "80".into(),
                    protocol: "tcp".into(),
                    to_port: "8000".into(),
                    to_address: String::new(),
                })
            }),
            fw_with(|r| r.sources.push("192.0.2.0/24".into())),
        ] {
            let v = visibility(&s, &interfaces(), &fw);
            assert_eq!(direct(&v).reason, Reason::AdvancedRules);
            assert_eq!(v.exposure, Exposure::Possibly);
        }
        // An explicit allow wins over «possibly».
        let fw = fw_with(|r| r.rich_rules.push("rule …".into()));
        let v = visibility(
            &socket("10.209.73.151", 22, Protocol::Tcp),
            &interfaces(),
            &fw,
        );
        assert_eq!(v.exposure, Exposure::Exposed);
    }

    #[test]
    fn source_zone_that_allows_the_port() {
        let mut fw = firewall();
        if let Some(zones) = fw.zones.as_mut() {
            let mut internal = rules(&[], &[tcp(8000)]);
            internal.sources.push("192.0.2.0/24".into());
            zones.insert("internal".into(), internal);
        }
        let v = visibility(
            &socket("10.209.73.151", 8000, Protocol::Tcp),
            &interfaces(),
            &fw,
        );
        assert_eq!(direct(&v).reason, Reason::SourceZone("internal".into()));
        // Not for a port the source zone does not allow.
        let v = visibility(
            &socket("10.209.73.151", 8001, Protocol::Tcp),
            &interfaces(),
            &fw,
        );
        assert_eq!(v.exposure, Exposure::Blocked);
    }

    #[test]
    fn protocols_and_unknown_services() {
        let mut fw = firewall();
        if let Some(public) = fw.zones.as_mut().and_then(|z| z.get_mut("public")) {
            public.protocols.push("udp".into());
            public.services.push("custom".into());
        }
        let v = visibility(
            &socket("10.209.73.151", 9999, Protocol::Udp),
            &interfaces(),
            &fw,
        );
        assert_eq!(direct(&v).reason, Reason::Protocol("udp".into()));
        let v = visibility(
            &socket("10.209.73.151", 9999, Protocol::Tcp),
            &interfaces(),
            &fw,
        );
        assert_eq!(
            (v.exposure, direct(&v).reason.clone()),
            (Exposure::Possibly, Reason::ServiceUnknown("custom".into()))
        );
    }

    #[test]
    fn panic_blocks_everything() {
        let mut fw = firewall();
        fw.panic = true;
        let v = visibility(&socket("0.0.0.0", 22, Protocol::Tcp), &interfaces(), &fw);
        assert_eq!(v.exposure, Exposure::Blocked);
        assert!(v.interfaces.iter().all(|i| i.reason == Reason::PanicMode));
    }

    #[test]
    fn no_zone_at_all_is_unknown() {
        let mut fw = firewall();
        fw.default_zone = None;
        let v = visibility(&socket("10.99.0.1", 22, Protocol::Tcp), &interfaces(), &fw);
        assert_eq!(direct(&v).reason, Reason::NoZone);
    }

    #[test]
    fn exposure_order() {
        use Exposure::*;
        let mut all = [Blocked, Exposed, LocalOnly, Possibly, Unknown];
        all.sort();
        assert_eq!(all, [LocalOnly, Blocked, Unknown, Possibly, Exposed]);
    }

    #[test]
    fn fixes() {
        let s = socket("0.0.0.0", 22, Protocol::Tcp);
        let verdict = |zone: &str, exposure, reason| InterfaceVerdict {
            interface: "enp5s0".into(),
            path: Path::Direct,
            zone: Some(zone.into()),
            via_default: false,
            exposure,
            reason,
        };
        let close = ListenerFix::for_verdict(
            &s,
            &verdict("public", Exposure::Exposed, Reason::Service("ssh".into())),
        );
        assert_eq!(
            close.as_ref().map(|f| f.action(None)),
            Some(ZoneAction::Disable(ZoneItem::Service("ssh".into())))
        );
        let allow =
            ListenerFix::for_verdict(&s, &verdict("home", Exposure::Blocked, Reason::NotAllowed));
        assert_eq!(
            allow.as_ref().map(|f| f.action(Some(3600))),
            Some(ZoneAction::OpenFor(ZoneItem::Port(tcp(22)), 3600))
        );
        assert_eq!(
            allow.map(|f| f.action(None)),
            Some(ZoneAction::Enable(ZoneItem::Port(tcp(22))))
        );
        let port = ListenerFix::for_verdict(
            &s,
            &verdict("work", Exposure::Exposed, Reason::Port(tcp(22))),
        );
        assert_eq!(port.as_ref().map(ListenerFix::zone), Some("work"));
        // Nothing for zones outside the switcher, trusted, panic or hidden rules.
        for v in [
            verdict("trusted", Exposure::Exposed, Reason::ZoneAcceptsAll),
            verdict("internal", Exposure::Blocked, Reason::NotAllowed),
            verdict("public", Exposure::Blocked, Reason::PanicMode),
            verdict("public", Exposure::Unknown, Reason::RulesHidden),
            verdict("public", Exposure::Possibly, Reason::AdvancedRules),
        ] {
            assert_eq!(ListenerFix::for_verdict(&s, &v), None, "{v:?}");
        }
    }

    #[test]
    fn other_ports_of_a_service() {
        let kdeconnect = ServicePorts {
            ports: vec![
                Port {
                    start: 1714,
                    end: 1764,
                    protocol: Protocol::Tcp,
                },
                Port {
                    start: 1714,
                    end: 1764,
                    protocol: Protocol::Udp,
                },
            ],
            protocols: vec![],
        };
        let s = socket("0.0.0.0", 1716, Protocol::Tcp);
        assert_eq!(also_closed(&kdeconnect, &s).len(), 2);
        let ssh = ServicePorts {
            ports: vec![tcp(22)],
            protocols: vec![],
        };
        assert!(also_closed(&ssh, &socket("0.0.0.0", 22, Protocol::Tcp)).is_empty());
    }

    #[test]
    fn socket_display() {
        assert_eq!(
            socket("0.0.0.0", 22, Protocol::Tcp).to_string(),
            "0.0.0.0:22/tcp"
        );
        let v6 = Socket {
            address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ..socket("0.0.0.0", 5353, Protocol::Udp)
        };
        assert_eq!(v6.to_string(), "[::]:5353/udp");
    }

    /// The case of docs/tasks/05.md: a socket on the LAN address, closed in
    /// public, is reachable from a trusted bridge whose hosts route through
    /// this computer.
    #[test]
    fn lan_address_with_trusted_bridge_is_exposed_routed() {
        let mut fw = firewall();
        trusted(&mut fw, "dummy0");
        let s = socket("10.209.73.151", 8010, Protocol::Tcp);
        let v = visibility(&s, &interfaces(), &fw);
        assert_eq!(v.exposure, Exposure::Exposed);
        assert!(v.only_routed());
        let lan = direct(&v);
        assert_eq!(
            (lan.interface.as_str(), lan.exposure),
            ("enp5s0", Exposure::Blocked)
        );
        let bridge = &v.interfaces[1];
        assert_eq!(
            (
                bridge.interface.as_str(),
                bridge.path,
                bridge.reason.clone()
            ),
            ("dummy0", Path::Routed, Reason::ZoneAcceptsAll)
        );
        // Opening the port is offered only for the direct path.
        assert!(ListenerFix::for_verdict(&s, lan).is_some());
        let mut blocked_routed = bridge.clone();
        blocked_routed.exposure = Exposure::Blocked;
        blocked_routed.reason = Reason::NotAllowed;
        blocked_routed.zone = Some("public".into());
        assert_eq!(ListenerFix::for_verdict(&s, &blocked_routed), None);
    }

    #[test]
    fn bound_device_is_its_interface_only() {
        let mut fw = firewall();
        trusted(&mut fw, "dummy0");
        let mut s = socket("10.209.73.151", 8010, Protocol::Tcp);
        s.device = Some("enp5s0".into());
        let v = visibility(&s, &interfaces(), &fw);
        assert_eq!(paths(&v), named(&[("enp5s0", Path::Direct)]));
        assert_eq!(v.exposure, Exposure::Blocked);
        assert!(!v.only_routed());
    }

    #[test]
    fn route_localnet() {
        let mut fw = firewall();
        trusted(&mut fw, "dummy0");
        let mut ifaces = interfaces();
        let s = socket("127.0.0.1", 8011, Protocol::Tcp);
        assert_eq!(visibility(&s, &ifaces, &fw).exposure, Exposure::LocalOnly);

        ifaces[2].route_localnet = true;
        let v = visibility(&s, &ifaces, &fw);
        assert_eq!(paths(&v), named(&[("dummy0", Path::RouteLocalnet)]));
        assert_eq!(v.exposure, Exposure::Exposed);
        assert!(v.only_routed());
        // Mapped IPv4 loopback too; ::1 never.
        let mapped = socket("::ffff:127.0.0.1", 8011, Protocol::Tcp);
        assert_eq!(
            visibility(&mapped, &ifaces, &fw).exposure,
            Exposure::Exposed
        );
        let v6 = socket("::1", 8011, Protocol::Tcp);
        assert_eq!(visibility(&v6, &ifaces, &fw).exposure, Exposure::LocalOnly);
        // Not on a down interface.
        ifaces[2].up = false;
        assert_eq!(visibility(&s, &ifaces, &fw).exposure, Exposure::LocalOnly);
    }

    #[test]
    fn link_local_only_on_its_interface() {
        let mut fw = firewall();
        trusted(&mut fw, "dummy0");
        // With the scope set by bind (sock_diag reports it as the device)...
        let mut scoped = socket("fe80::1", 546, Protocol::Udp);
        scoped.device = Some("enp5s0".into());
        let v = visibility(&scoped, &interfaces(), &fw);
        assert_eq!(paths(&v), named(&[("enp5s0", Path::Direct)]));
        // ...and without it: still only the interface with the address.
        let unscoped = socket("fe80::1", 546, Protocol::Udp);
        let v = visibility(&unscoped, &interfaces(), &fw);
        assert_eq!(paths(&v), named(&[("enp5s0", Path::Direct)]));
        assert_eq!(v.exposure, Exposure::Exposed);
    }

    #[test]
    fn down_interface_is_left_out() {
        let mut fw = firewall();
        trusted(&mut fw, "dummy0");
        let mut ifaces = interfaces();
        ifaces[2].up = false;
        for address in ["0.0.0.0", "10.209.73.151"] {
            let v = visibility(&socket(address, 8012, Protocol::Tcp), &ifaces, &fw);
            assert_eq!(paths(&v), named(&[("enp5s0", Path::Direct)]), "{address}");
            assert_eq!(v.exposure, Exposure::Blocked);
        }
        // The address of a down interface is still local: reached routed.
        let v = visibility(&socket("10.99.0.1", 22, Protocol::Tcp), &ifaces, &fw);
        assert_eq!(paths(&v), named(&[("enp5s0", Path::Routed)]));
        assert_eq!(v.exposure, Exposure::Exposed);
        // A socket bound to a down interface takes nothing.
        let mut bound = socket("0.0.0.0", 22, Protocol::Tcp);
        bound.device = Some("dummy0".into());
        assert_eq!(
            visibility(&bound, &ifaces, &fw).reason,
            Some(Reason::NoNetwork)
        );
    }

    #[test]
    fn disabled_ipv6() {
        let mut fw = firewall();
        trusted(&mut fw, "dummy0");
        let mut ifaces = interfaces();
        ifaces[2].ipv6_disabled = true;
        let v6only = socket("::", 8013, Protocol::Tcp);
        let v = visibility(&v6only, &ifaces, &fw);
        assert_eq!(paths(&v), named(&[("enp5s0", Path::Direct)]));
        let specific = socket("fd42::1", 8013, Protocol::Tcp);
        assert_eq!(
            paths(&visibility(&specific, &ifaces, &fw)),
            named(&[("enp5s0", Path::Direct)])
        );
        // Dual-stack still takes IPv4 there.
        let mut dual = v6only.clone();
        dual.v6only = false;
        assert_eq!(
            paths(&visibility(&dual, &ifaces, &fw)),
            named(&[("enp5s0", Path::Direct), ("dummy0", Path::Direct)])
        );
    }

    /// docs/recon.md §13.2: the zone of a port decides nothing.
    #[test]
    fn bridge_port_is_not_a_way_of_its_own() {
        let mut fw = firewall();
        trusted(&mut fw, "tap0");
        let mut ifaces = interfaces();
        ifaces.push(Interface {
            bridge: Some("dummy0".into()),
            ..iface("tap0", &[])
        });
        let s = socket("0.0.0.0", 8012, Protocol::Tcp);
        let v = visibility(&s, &ifaces, &fw);
        assert_eq!(
            paths(&v),
            named(&[("enp5s0", Path::Direct), ("dummy0", Path::Direct)])
        );
        assert_eq!(v.exposure, Exposure::Blocked);
        let mut bound = s.clone();
        bound.device = Some("tap0".into());
        assert_eq!(
            visibility(&bound, &ifaces, &fw).reason,
            Some(Reason::NoNetwork)
        );
        // Through the bridge the port is as reachable as the bridge.
        trusted(&mut fw, "dummy0");
        assert_eq!(visibility(&s, &ifaces, &fw).exposure, Exposure::Exposed);
    }

    fn listener(inode: u32, socket: Socket, pid: Option<u32>, unit: Option<&str>) -> Listener {
        Listener {
            socket,
            uid: 1000,
            user: None,
            inode,
            owner: Owner {
                unit: unit.map(str::to_owned),
                app_id: None,
            },
            process: pid.map(|pid| Process {
                pid,
                name: "python3".into(),
            }),
        }
    }

    fn on(device: &str, address: &str, port: u16) -> Socket {
        Socket {
            device: Some(device.into()),
            ..socket(address, port, Protocol::Udp)
        }
    }

    /// wsdd: one socket of the same address and port for every interface.
    #[test]
    fn same_sockets_are_one_group() {
        let fw = firewall();
        let ws = || socket("239.255.255.250", 3702, Protocol::Udp);
        let unit = Some("gvfs-daemon.service");
        let listeners = [
            listener(1, ws(), Some(7), unit),
            listener(2, ws(), Some(7), unit),
            listener(3, ws(), Some(7), unit),
            // Another port, protocol, address or process is another row.
            listener(
                4,
                socket("239.255.255.250", 3703, Protocol::Udp),
                Some(7),
                unit,
            ),
            listener(
                5,
                socket("239.255.255.250", 3702, Protocol::Tcp),
                Some(7),
                unit,
            ),
            listener(6, socket("0.0.0.0", 3702, Protocol::Udp), Some(7), unit),
            listener(7, ws(), Some(8), unit),
            // Of another user: by the unit, or not at all.
            listener(8, ws(), None, Some("a.service")),
            listener(9, ws(), None, Some("a.service")),
            listener(10, ws(), None, None),
            listener(11, ws(), None, None),
        ];
        let groups = group_listeners(&listeners, &interfaces(), &fw);
        let seen: Vec<_> = groups.iter().map(|g| (g.first.inode, g.sockets)).collect();
        assert_eq!(
            seen,
            [
                (1, 3),
                (4, 1),
                (5, 1),
                (6, 1),
                (7, 1),
                (8, 2),
                (10, 1),
                (11, 1)
            ]
        );
        assert!(groups.iter().all(|g| g.devices.is_empty()));
        let sockets: usize = groups.iter().map(|g| g.sockets).sum();
        assert_eq!(sockets, listeners.len(), "no socket is lost");
    }

    #[test]
    fn group_verdict_is_the_worst() {
        let mut fw = firewall();
        trusted(&mut fw, "dummy0");
        let blocked = || listener(1, on("enp5s0", "0.0.0.0", 8000), Some(7), None);
        let exposed = || listener(2, on("dummy0", "0.0.0.0", 8000), Some(7), None);
        let gone = || listener(3, on("wlan9", "0.0.0.0", 8000), Some(7), None);
        let orders = [
            [blocked(), exposed(), gone()],
            [gone(), exposed(), blocked()],
            [exposed(), gone(), blocked()],
        ];
        for listeners in orders {
            let groups = group_listeners(&listeners, &interfaces(), &fw);
            assert_eq!(groups.len(), 1);
            let group = &groups[0];
            assert_eq!(group.sockets, 3);
            assert_eq!(group.devices, ["dummy0", "enp5s0", "wlan9"]);
            assert_eq!(group.visibility.exposure, Exposure::Exposed);
            assert_eq!(group.visibility.reason, None);
            assert!(!group.visibility.only_routed());
            // Every interface keeps its own verdict.
            let verdict = |name: &str| {
                let found = group
                    .visibility
                    .interfaces
                    .iter()
                    .find(|v| v.interface == name);
                found.map(|v| v.exposure)
            };
            assert_eq!(verdict("enp5s0"), Some(Exposure::Blocked));
            assert_eq!(verdict("dummy0"), Some(Exposure::Exposed));
        }

        // Not limited to an interface as soon as one socket is not.
        let any = listener(4, socket("0.0.0.0", 8000, Protocol::Udp), Some(7), None);
        let groups = group_listeners(&[blocked(), any], &interfaces(), &fw);
        assert_eq!(groups.len(), 1);
        assert!(groups[0].devices.is_empty());
        assert_eq!(groups[0].visibility.interfaces.len(), 2);
        assert_eq!(groups[0].visibility.exposure, Exposure::Exposed);
    }

    #[test]
    fn wildcard_through_an_interface_without_an_address() {
        let mut fw = firewall();
        let mut ifaces = interfaces();
        ifaces.push(iface("veth0", &[]));
        trusted(&mut fw, "veth0");
        let v = visibility(&socket("0.0.0.0", 8012, Protocol::Tcp), &ifaces, &fw);
        assert_eq!(
            paths(&v),
            named(&[
                ("enp5s0", Path::Direct),
                ("dummy0", Path::Direct),
                ("veth0", Path::Routed)
            ])
        );
        assert_eq!(v.exposure, Exposure::Exposed);
        assert!(v.only_routed());
    }

    /// «Allow only from…»: the network reaches the socket, and the reason
    /// says who.
    #[test]
    fn allowed_only_from_a_source() {
        let only = |rule: &str| {
            let mut state = firewall();
            if let Some(zones) = &mut state.zones {
                zones.insert(
                    "public".to_owned(),
                    ZoneRules {
                        rich_rules: vec![rule.to_owned()],
                        ..rules(&[], &[])
                    },
                );
            }
            let lan = [iface("enp5s0", &["10.209.73.151"])];
            let v = visibility(&socket("0.0.0.0", 22, Protocol::Tcp), &lan, &state);
            (v.exposure, v.interfaces[0].clone())
        };
        let service = r#"rule family="ipv4" source address="10.0.0.0/8" service name="ssh" accept"#;
        let (exposure, verdict) = only(service);
        assert_eq!(exposure, Exposure::Exposed);
        let rule = OwnRule::parse(service).expect("ours");
        assert_eq!(verdict.reason, Reason::OnlyFrom(rule.clone()));
        let fix = ListenerFix::for_verdict(&socket("0.0.0.0", 22, Protocol::Tcp), &verdict);
        assert_eq!(
            fix.map(|f| f.action(None)),
            Some(ZoneAction::Disable(ZoneItem::Rule(rule)))
        );

        let port = r#"rule family="ipv4" source address="10.0.0.0/8" port port="20-23" protocol="tcp" accept"#;
        assert_eq!(only(port).0, Exposure::Exposed);
        let other = r#"rule family="ipv4" source address="10.0.0.0/8" port port="80" protocol="tcp" accept"#;
        assert_eq!(only(other).0, Exposure::Blocked);
        // A blocked address opens nothing.
        let block = r#"rule family="ipv4" source address="10.0.0.5" drop"#;
        assert_eq!(only(block).0, Exposure::Blocked);
        // A service whose ports are not known.
        let unknown = r#"rule family="ipv4" source address="10.0.0.0/8" service name="x" accept"#;
        assert_eq!(only(unknown).0, Exposure::Possibly);
        // Not in Brama's form: still for the user to check.
        let foreign = r#"rule family="ipv4" source address="10.0.0.5" log drop"#;
        assert_eq!(only(foreign).1.reason, Reason::AdvancedRules);
    }

    /// No interface has the address of a multicast group, yet packets to it
    /// come in and the zone filters them by port.
    #[test]
    fn multicast_groups_are_filtered_by_the_zone() {
        let wsd = socket("239.255.255.250", 3702, Protocol::Udp);
        let v = visibility(&wsd, &interfaces(), &firewall());
        assert_eq!(v.exposure, Exposure::Blocked);
        let names: Vec<_> = v.interfaces.iter().map(|i| i.interface.as_str()).collect();
        assert_eq!(names, ["enp5s0", "dummy0"]);

        let mut open = firewall();
        if let Some(public) = open.zones.as_mut().and_then(|z| z.get_mut("public")) {
            public.ports.push(Port {
                start: 3702,
                end: 3702,
                protocol: Protocol::Udp,
            });
        }
        assert_eq!(
            visibility(&wsd, &interfaces(), &open).exposure,
            Exposure::Exposed
        );
        let v6 = socket("ff02::c", 3702, Protocol::Udp);
        let v = visibility(&v6, &interfaces(), &open);
        assert_eq!(v.interfaces[0].interface, "enp5s0");
        assert_eq!(v.interfaces[0].path, Path::Direct);
    }

    #[test]
    fn networks_of_an_interface() {
        let network = |text: &str| Source::parse(text).expect("a network");
        let lan = Interface {
            networks: vec![
                network("192.168.1.0/24"),
                network("fe80::/64"),
                network("fd00:1::/64"),
                network("fd00:1::5"),
                network("fd00:1::/64"),
            ],
            ..iface("eth0", &["192.168.1.5"])
        };
        assert_eq!(
            lan.neighbours(),
            [network("192.168.1.0/24"), network("fd00:1::/64")]
        );
        let all = [lan];
        assert!(is_neighbour(&all, ip("192.168.1.77")));
        assert!(is_neighbour(&all, ip("fe80::1")));
        assert!(!is_neighbour(&all, ip("192.168.2.77")));
        assert!(!is_neighbour(&all, ip("fd00:2::5")));
    }
}
