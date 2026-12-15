// SPDX-License-Identifier: GPL-3.0-or-later
//! Network interfaces and their addresses through `NETLINK_ROUTE`
//! (`RTM_GETLINK`, `RTM_GETADDR`), and their `disable_ipv6` and
//! `route_localnet` settings from `/proc/sys`, all without privileges.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::netlink::{self, Family};
use crate::{Error, Result};

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const IFLA_IFNAME: u16 = 3;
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
    pub loopback: bool,
    pub up: bool,
    pub ipv6_disabled: bool,
    pub route_localnet: bool,
    pub addresses: Vec<IpAddr>,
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
        let name = netlink::attributes(attributes)?
            .into_iter()
            .find(|(kind, _)| *kind == IFLA_IFNAME)
            .map(|(_, value)| {
                let end = value.iter().position(|b| *b == 0).unwrap_or(value.len());
                String::from_utf8_lossy(&value[..end]).into_owned()
            })
            .ok_or(Error::Malformed("link without a name"))?;
        interfaces.insert(
            index,
            RawInterface {
                index,
                name,
                loopback: flags & IFF_LOOPBACK != 0,
                up: flags & IFF_UP != 0,
                ipv6_disabled: false,
                route_localnet: false,
                addresses: Vec::new(),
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
