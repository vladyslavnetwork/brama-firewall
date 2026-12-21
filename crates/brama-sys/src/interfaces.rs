// SPDX-License-Identifier: GPL-3.0-or-later
//! Network interfaces and their addresses through `NETLINK_ROUTE`
//! (`RTM_GETLINK`, `RTM_GETADDR`), and their `disable_ipv6` and
//! `route_localnet` settings from `/proc/sys`, all without privileges.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::netlink::{self, Family};
use crate::{Error, Result};

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const IFLA_IFNAME: u16 = 3;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_SLAVE_KIND: u16 = 4;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_BROADCAST: u16 = 4;
const IFF_UP: u32 = 0x1;
const IFF_LOOPBACK: u32 = 0x8;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
/// `struct ifinfomsg`.
const LINK_HEADER: usize = 16;
/// `struct ifaddrmsg`.
const ADDRESS_HEADER: usize = 8;

/// An interface as the kernel reports it, by index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawInterface {
    pub index: u32,
    pub name: String,
    /// The index of the bridge this interface is a port of.
    pub bridge: Option<u32>,
    pub loopback: bool,
    pub up: bool,
    pub ipv6_disabled: bool,
    pub route_localnet: bool,
    pub addresses: Vec<IpAddr>,
    /// The same addresses with the length of their network prefix.
    pub prefixes: Vec<(IpAddr, u8)>,
    /// Broadcast addresses of the IPv4 networks (`IFA_BROADCAST`).
    pub broadcasts: Vec<Ipv4Addr>,
}

pub fn interfaces() -> Result<Vec<RawInterface>> {
    let links = netlink::dump(Family::Route, RTM_GETLINK, &[0u8; LINK_HEADER])?;
    let addresses = netlink::dump(Family::Route, RTM_GETADDR, &[0u8; ADDRESS_HEADER])?;
    let mut interfaces = combine(&links, &addresses)?;
    for interface in &mut interfaces {
        read_settings(interface);
    }
    Ok(interfaces)
}

/// The bridge of every interface that is a port of one, both by name.
pub fn bridge_ports() -> Result<HashMap<String, String>> {
    let links = netlink::dump(Family::Route, RTM_GETLINK, &[0u8; LINK_HEADER])?;
    Ok(ports(&combine(&links, &[])?))
}

pub(crate) fn ports(interfaces: &[RawInterface]) -> HashMap<String, String> {
    interfaces
        .iter()
        .filter_map(|port| {
            let bridge = interfaces.iter().find(|i| Some(i.index) == port.bridge)?;
            Some((port.name.clone(), bridge.name.clone()))
        })
        .collect()
}

/// Reads the per-interface sysctls. Without IPv6 in the kernel the
/// `ipv6` directory is missing: IPv6 counts as disabled then.
fn read_settings(interface: &mut RawInterface) {
    // Interface names never contain a slash; refuse anything that would
    // leave the interface's directory.
    if interface.name.contains('/') || interface.name.starts_with('.') {
        return;
    }
    let flag = |path: String| {
        std::fs::read_to_string(path)
            .ok()
            .map(|value| value.trim() != "0")
    };
    interface.ipv6_disabled = flag(format!(
        "/proc/sys/net/ipv6/conf/{}/disable_ipv6",
        interface.name
    ))
    .unwrap_or(true);
    interface.route_localnet = flag(format!(
        "/proc/sys/net/ipv4/conf/{}/route_localnet",
        interface.name
    ))
    .unwrap_or(false);
}

/// A NUL-terminated string attribute.
fn text(value: &[u8]) -> String {
    let text = value.split(|b| *b == 0).next().unwrap_or(value);
    String::from_utf8_lossy(text).into_owned()
}

pub(crate) fn combine(links: &[u8], addresses: &[u8]) -> Result<Vec<RawInterface>> {
    let mut interfaces = BTreeMap::new();
    for message in netlink::messages(links)? {
        if message.kind != RTM_NEWLINK {
            continue;
        }
        let index = netlink::read_u32(message.payload, 4)?;
        let flags = netlink::read_u32(message.payload, 8)?;
        let attributes = message
            .payload
            .get(LINK_HEADER..)
            .ok_or(Error::Malformed("short link message"))?;
        let attributes = netlink::attributes(attributes)?;
        let find = |wanted| {
            attributes
                .iter()
                .find(|(kind, _)| *kind == wanted)
                .map(|(_, value)| *value)
        };
        let name = find(IFLA_IFNAME)
            .map(text)
            .ok_or(Error::Malformed("link without a name"))?;
        // Ports of a bond or a VRF have a master too.
        let port_kind = match find(IFLA_LINKINFO) {
            Some(info) => netlink::attributes(info)?
                .into_iter()
                .find(|(kind, _)| *kind == IFLA_INFO_SLAVE_KIND)
                .map(|(_, value)| text(value)),
            None => None,
        };
        let bridge = match find(IFLA_MASTER) {
            Some(master) if port_kind.as_deref() == Some("bridge") => {
                Some(netlink::read_u32(master, 0)?)
            }
            _ => None,
        };
        interfaces.insert(
            index,
            RawInterface {
                index,
                name,
                bridge,
                loopback: flags & IFF_LOOPBACK != 0,
                up: flags & IFF_UP != 0,
                ipv6_disabled: false,
                route_localnet: false,
                addresses: Vec::new(),
                prefixes: Vec::new(),
                broadcasts: Vec::new(),
            },
        );
    }
    for message in netlink::messages(addresses)? {
        if message.kind != RTM_NEWADDR {
            continue;
        }
        let family = *message
            .payload
            .first()
            .ok_or(Error::Malformed("empty address message"))?;
        let prefix = *message
            .payload
            .get(1)
            .ok_or(Error::Malformed("short address message"))?;
        let index = netlink::read_u32(message.payload, 4)?;
        let attributes = message
            .payload
            .get(ADDRESS_HEADER..)
            .ok_or(Error::Malformed("short address message"))?;
        let attributes = netlink::attributes(attributes)?;
        // On point-to-point links IFA_ADDRESS is the peer; IFA_LOCAL is ours.
        let value = attributes
            .iter()
            .find(|(kind, _)| *kind == IFA_LOCAL)
            .or_else(|| attributes.iter().find(|(kind, _)| *kind == IFA_ADDRESS))
            .map(|(_, value)| *value);
        let address = match (family, value) {
            (AF_INET, Some(value)) => {
                IpAddr::V4(Ipv4Addr::from(netlink::read_array::<4>(value, 0)?))
            }
            (AF_INET6, Some(value)) => {
                IpAddr::V6(Ipv6Addr::from(netlink::read_array::<16>(value, 0)?))
            }
            _ => continue,
        };
        let broadcast = match family {
            AF_INET => attributes
                .iter()
                .find(|(kind, _)| *kind == IFA_BROADCAST)
                .map(|(_, value)| netlink::read_array::<4>(value, 0).map(Ipv4Addr::from))
                .transpose()?,
            _ => None,
        };
        if let Some(interface) = interfaces.get_mut(&index) {
            interface.addresses.push(address);
            interface.prefixes.push((address, prefix));
            interface.broadcasts.extend(broadcast);
        }
    }
    Ok(interfaces.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The interfaces of this machine have their settings read.
    #[test]
    fn settings_are_readable() {
        let interfaces = interfaces().expect("netlink");
        let lo = interfaces.iter().find(|i| i.loopback).expect("loopback");
        assert!(lo.up);
        assert!(!lo.route_localnet);
    }

    /// Recorded in the test VM: containers of LXD and Docker, a tap in the
    /// LXD bridge, and a port of a bond, which is not a bridge port.
    #[test]
    fn ports_of_bridges() {
        let interfaces = combine(
            include_bytes!("../tests/fixtures/rtm-getlink-bridges.bin"),
            &[],
        )
        .expect("fixture parses");
        let ports = ports(&interfaces);
        assert_eq!(ports.get("tap4test").map(String::as_str), Some("lxdbr0"));
        let veths = ports.keys().filter(|p| p.starts_with("veth")).count();
        assert_eq!(veths, 2);
        assert!(interfaces.iter().any(|i| i.name == "bondport"));
        assert_eq!(ports.len(), 3);
    }

    #[test]
    fn vm_interfaces() {
        let interfaces = combine(
            include_bytes!("../tests/fixtures/rtm-getlink.bin"),
            include_bytes!("../tests/fixtures/rtm-getaddr.bin"),
        )
        .expect("fixtures parse");
        assert_eq!(interfaces.len(), 2);
        let lo = &interfaces[0];
        assert_eq!((lo.index, lo.name.as_str(), lo.loopback), (1, "lo", true));
        assert!(interfaces.iter().all(|i| i.up));
        assert_eq!(
            lo.addresses,
            [
                "127.0.0.1".parse::<IpAddr>().expect("ip"),
                "::1".parse().expect("ip")
            ]
        );
        let enp = &interfaces[1];
        assert_eq!(
            (enp.index, enp.name.as_str(), enp.loopback),
            (2, "enp5s0", false)
        );
        assert_eq!(enp.addresses.len(), 5);
        assert!(enp.prefixes.iter().any(|(address, prefix)| {
            *address == "10.209.73.151".parse::<IpAddr>().expect("ip") && *prefix == 24
        }));
        assert!(lo.broadcasts.is_empty());
        assert_eq!(enp.broadcasts, [Ipv4Addr::new(10, 209, 73, 255)]);
        assert_eq!(
            enp.addresses[0],
            "10.209.73.151".parse::<IpAddr>().expect("ip")
        );
        assert!(
            enp.addresses
                .contains(&"fe80::216:3eff:fe91:bc62".parse().expect("ip"))
        );
    }
}
