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

use crate::zone_choice::ZoneChoice;
use crate::zone_rules::{Port, Protocol, ZoneAction, ZoneItem, ZoneRules, ZoneTarget};

/// A network interface and its addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub loopback: bool,
    pub addresses: Vec<IpAddr>,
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
    /// The zone has rich rules, forward ports or sources.
    AdvancedRules,
    /// A zone bound to source addresses allows the port for those addresses.
    SourceZone(String),
    /// A service of the zone whose ports could not be read.
    ServiceUnknown(String),
    /// No rule of the zone allows the port.
    NotAllowed,
}

/// The verdict for one interface the socket can be reached from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceVerdict {
    pub interface: String,
    /// The zone that applies to traffic coming in on the interface.
    pub zone: Option<String>,
    /// The interface is in no zone of its own, so the default zone applies.
    pub via_default: bool,
    pub exposure: Exposure,
    pub reason: Reason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Visibility {
    /// The worst verdict of all interfaces.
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

    let address = canonical(socket.address);
    if address.is_loopback() {
        return local(Reason::Loopback);
    }
    let bound_device = match &socket.device {
        Some(device) => match interfaces.iter().find(|i| &i.name == device) {
            Some(interface) if interface.loopback => return local(Reason::Loopback),
            Some(interface) => Some(interface),
            // The device is gone: nothing can reach the socket.
            None => return local(Reason::NoNetwork),
        },
        None => None,
    };

    let reachable: Vec<&Interface> = interfaces
        .iter()
        .filter(|i| !i.loopback)
        .filter(|i| bound_device.is_none_or(|d| d.name == i.name))
        .filter(|i| takes_traffic(socket, address, i))
        .collect();

    if reachable.is_empty() {
        return if address.is_unspecified() {
            local(Reason::NoNetwork)
        } else {
            Visibility {
                exposure: Exposure::Unknown,
                reason: Some(Reason::AddressNotAssigned),
                interfaces: Vec::new(),
            }
        };
    }

    let verdicts: Vec<InterfaceVerdict> = reachable
        .into_iter()
        .map(|interface| interface_verdict(socket, interface, firewall))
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

/// Whether the socket takes traffic arriving for the addresses of `interface`.
fn takes_traffic(socket: &Socket, address: IpAddr, interface: &Interface) -> bool {
    if !address.is_unspecified() {
        return interface.addresses.iter().any(|a| canonical(*a) == address);
    }
    let (ipv4, ipv6) = match socket.address {
        IpAddr::V4(_) => (true, false),
        IpAddr::V6(_) => (!socket.v6only, true),
    };
    interface.addresses.iter().any(|a| match a {
        IpAddr::V4(_) => ipv4,
        IpAddr::V6(_) => ipv6,
    })
}

fn interface_verdict(
    socket: &Socket,
    interface: &Interface,
    firewall: &FirewallState,
) -> InterfaceVerdict {
    let (zone, via_default) = firewall.zone_of(&interface.name);
    let (exposure, reason) = zone_verdict(socket, zone, firewall);
    InterfaceVerdict {
        interface: interface.name.clone(),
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
    if !rules.rich_rules.is_empty() || !rules.forward_ports.is_empty() || !rules.sources.is_empty()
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
            (Exposure::Blocked, Reason::NotAllowed) => Some(Self::Allow {
                zone,
                port: Port {
                    start: socket.port,
                    end: socket.port,
                    protocol: socket.protocol,
                },
            }),
            _ => None,
        }
    }

    pub fn zone(&self) -> &str {
        match self {
            Self::CloseService { zone, .. }
            | Self::ClosePort { zone, .. }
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

    fn interfaces() -> Vec<Interface> {
        vec![
            Interface {
                name: "lo".into(),
                loopback: true,
                addresses: vec![ip("127.0.0.1"), ip("::1")],
            },
            Interface {
                name: "enp5s0".into(),
                loopback: false,
                addresses: vec![ip("10.209.73.151"), ip("fd42::1"), ip("fe80::1")],
            },
            Interface {
                name: "dummy0".into(),
                loopback: false,
                addresses: vec![ip("10.99.0.1")],
            },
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
            assert_eq!(only(&at(port)).reason, Reason::Port(range), "{port}");
        }
        for port in [5999, 6011] {
            assert_eq!(at(port).exposure, Exposure::Blocked, "{port}");
        }
    }

    #[test]
    fn dual_stack() {
        let fw = firewall();
        let ifaces = interfaces();
        let mut v6 = socket("::", 22, Protocol::Tcp);
        // v6only: only interfaces with IPv6 (dummy0 has none).
        let names = |v: &Visibility| {
            v.interfaces
                .iter()
                .map(|i| i.interface.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&visibility(&v6, &ifaces, &fw)), ["enp5s0"]);
        // Not v6only: takes IPv4 as well.
        v6.v6only = false;
        assert_eq!(names(&visibility(&v6, &ifaces, &fw)), ["enp5s0", "dummy0"]);
        // IPv4 wildcard: interfaces with IPv4.
        let v4 = socket("0.0.0.0", 22, Protocol::Tcp);
        assert_eq!(names(&visibility(&v4, &ifaces, &fw)), ["enp5s0", "dummy0"]);
        // A mapped address is the IPv4 address.
        let mapped = socket("::ffff:10.209.73.151", 22, Protocol::Tcp);
        assert_eq!(names(&visibility(&mapped, &ifaces, &fw)), ["enp5s0"]);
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
            assert_eq!(only(&v).reason, Reason::AdvancedRules);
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
        assert_eq!(only(&v).reason, Reason::SourceZone("internal".into()));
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
        assert_eq!(only(&v).reason, Reason::Protocol("udp".into()));
        let v = visibility(
            &socket("10.209.73.151", 9999, Protocol::Tcp),
            &interfaces(),
            &fw,
        );
        assert_eq!(
            (v.exposure, only(&v).reason.clone()),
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
        assert_eq!(only(&v).reason, Reason::NoZone);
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
}
