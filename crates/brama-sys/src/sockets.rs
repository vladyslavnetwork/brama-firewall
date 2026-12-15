// SPDX-License-Identifier: GPL-3.0-or-later
//! Listening sockets through `NETLINK_SOCK_DIAG`, without privileges
//! (docs/recon.md §5): TCP in `LISTEN` and UDP without a remote address,
//! IPv4 and IPv6.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use brama_core::Protocol;

use crate::netlink::{self, Family};
use crate::{Error, Result};

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const TCP_LISTEN: u8 = 10;
/// Unconnected UDP sockets are in `TCP_CLOSE`.
const TCP_CLOSE: u8 = 7;
const INET_DIAG_SKV6ONLY: u16 = 11;
const INET_DIAG_CGROUP_ID: u16 = 21;
/// `struct inet_diag_msg`.
const MESSAGE_LEN: usize = 72;

/// A socket as the kernel reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSocket {
    pub protocol: Protocol,
    pub address: IpAddr,
    pub port: u16,
    pub v6only: bool,
    /// Index of the `SO_BINDTODEVICE` interface; 0 when none.
    pub device: u32,
    pub uid: u32,
    pub inode: u32,
    /// `INET_DIAG_CGROUP_ID`: the inode of the cgroup v2 directory.
    pub cgroup: Option<u64>,
}

/// All listening sockets of the system.
pub fn listening_sockets() -> Result<Vec<RawSocket>> {
    let mut sockets = Vec::new();
    for family in [AF_INET, AF_INET6] {
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            let raw = netlink::dump(
                Family::SockDiag,
                SOCK_DIAG_BY_FAMILY,
                &request(family, protocol),
            )?;
            sockets.extend(parse(&raw, protocol)?);
        }
    }
    Ok(sockets)
}

/// `struct inet_diag_req_v2` for all sockets of a family and protocol in
/// the listening state.
fn request(family: u8, protocol: Protocol) -> Vec<u8> {
    let (number, state) = match protocol {
        Protocol::Udp => (IPPROTO_UDP, TCP_CLOSE),
        _ => (IPPROTO_TCP, TCP_LISTEN),
    };
    let mut body = vec![family, number, 0, 0];
    body.extend_from_slice(&(1u32 << state).to_ne_bytes());
    // `struct inet_diag_sockid`: all zero, no filter.
    body.extend_from_slice(&[0u8; 48]);
    body
}

/// Parses the replies of one dump.
pub(crate) fn parse(raw: &[u8], protocol: Protocol) -> Result<Vec<RawSocket>> {
    let mut sockets = Vec::new();
    for message in netlink::messages(raw)? {
        if message.kind != SOCK_DIAG_BY_FAMILY {
            continue;
        }
        if let Some(socket) = parse_message(message.payload, protocol)? {
            sockets.push(socket);
        }
    }
    Ok(sockets)
}

fn parse_message(data: &[u8], protocol: Protocol) -> Result<Option<RawSocket>> {
    let family = *data
        .first()
        .ok_or(Error::Malformed("empty sock_diag message"))?;
    let state = *data
        .get(1)
        .ok_or(Error::Malformed("short sock_diag message"))?;
    let wanted = match protocol {
        Protocol::Udp => TCP_CLOSE,
        _ => TCP_LISTEN,
    };
    if state != wanted {
        return Ok(None);
    }
    let port = netlink::read_be16(data, 4)?;
    let remote_port = netlink::read_be16(data, 6)?;
    let (address, remote) = match family {
        AF_INET => (
            IpAddr::V4(Ipv4Addr::from(netlink::read_array::<4>(data, 8)?)),
            IpAddr::V4(Ipv4Addr::from(netlink::read_array::<4>(data, 24)?)),
        ),
        AF_INET6 => (
            IpAddr::V6(Ipv6Addr::from(netlink::read_array::<16>(data, 8)?)),
            IpAddr::V6(Ipv6Addr::from(netlink::read_array::<16>(data, 24)?)),
        ),
        _ => return Err(Error::Malformed("unknown address family")),
    };
    // A UDP socket with a remote end is a client, not a listener.
    if remote_port != 0 || !remote.is_unspecified() {
        return Ok(None);
    }
    let device = netlink::read_u32(data, 40)?;
    let uid = netlink::read_u32(data, 64)?;
    let inode = netlink::read_u32(data, 68)?;

    let mut v6only = false;
    let mut cgroup = None;
    let extra = data
        .get(MESSAGE_LEN..)
        .ok_or(Error::Malformed("short sock_diag message"))?;
    for (kind, value) in netlink::attributes(extra)? {
        match kind {
            INET_DIAG_SKV6ONLY => v6only = value.first().is_some_and(|v| *v != 0),
            INET_DIAG_CGROUP_ID => cgroup = Some(netlink::read_u64(value, 0)?),
            _ => {}
        }
    }
    Ok(Some(RawSocket {
        protocol,
        address,
        port,
        v6only,
        device,
        uid,
        inode,
        cgroup,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(raw: &[u8], protocol: Protocol) -> Vec<RawSocket> {
        parse(raw, protocol).expect("fixture parses")
    }

    fn find<'a>(sockets: &'a [RawSocket], address: &str, port: u16) -> &'a RawSocket {
        let address: IpAddr = address.parse().expect("address");
        sockets
            .iter()
            .find(|s| s.address == address && s.port == port)
            .unwrap_or_else(|| panic!("{address}:{port} in {sockets:?}"))
    }

    // Recorded in the test VM, see docs/recon.md §5.1.
    #[test]
    fn tcp4() {
        let sockets = fixture(
            include_bytes!("../tests/fixtures/sockdiag-tcp4.bin"),
            Protocol::Tcp,
        );
        assert_eq!(sockets.len(), 4);
        let ssh = find(&sockets, "0.0.0.0", 22);
        assert_eq!(
            (ssh.uid, ssh.inode, ssh.cgroup, ssh.device, ssh.v6only),
            (0, 16468, Some(4273), 0, false)
        );
        let resolved = find(&sockets, "127.0.0.53", 53);
        assert_eq!(
            (resolved.uid, resolved.device, resolved.cgroup),
            (989, 1, Some(2789))
        );
        assert_eq!(find(&sockets, "127.0.0.1", 631).cgroup, Some(5854));
    }

    #[test]
    fn tcp6_has_v6only() {
        let sockets = fixture(
            include_bytes!("../tests/fixtures/sockdiag-tcp6.bin"),
            Protocol::Tcp,
        );
        assert_eq!(sockets.len(), 2);
        let ssh = find(&sockets, "::", 22);
        assert!(ssh.v6only);
        assert_eq!((ssh.inode, ssh.cgroup), (15862, Some(4273)));
        assert!(find(&sockets, "::1", 631).v6only);
    }

    #[test]
    fn udp() {
        let udp4 = fixture(
            include_bytes!("../tests/fixtures/sockdiag-udp4.bin"),
            Protocol::Udp,
        );
        assert_eq!(udp4.len(), 5);
        let dhcp = find(&udp4, "10.209.73.151", 68);
        assert_eq!((dhcp.device, dhcp.uid, dhcp.cgroup), (2, 998, Some(15053)));
        assert_eq!(find(&udp4, "0.0.0.0", 5353).uid, 104);
        assert!(udp4.iter().all(|s| s.protocol == Protocol::Udp));

        let udp6 = fixture(
            include_bytes!("../tests/fixtures/sockdiag-udp6.bin"),
            Protocol::Udp,
        );
        assert_eq!(udp6.len(), 4);
        let mdns = find(&udp6, "::", 5353);
        assert!(mdns.v6only);
        assert_eq!(mdns.cgroup, Some(4426));
    }

    #[test]
    fn request_layout() {
        let body = request(AF_INET6, Protocol::Udp);
        assert_eq!(body.len(), 56);
        assert_eq!(&body[..4], &[AF_INET6, IPPROTO_UDP, 0, 0]);
        assert_eq!(
            u32::from_ne_bytes([body[4], body[5], body[6], body[7]]),
            1 << TCP_CLOSE
        );
    }
}
