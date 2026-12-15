// SPDX-License-Identifier: GPL-3.0-or-later
//! A minimal netlink dump: one request, all replies until `NLMSG_DONE`.
//! Parsing is separate from I/O and never trusts lengths from the kernel.

use rustix::net::netlink::{self, SocketAddrNetlink};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use crate::{Error, Result};

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
const HEADER_LEN: usize = 16;
const SEQUENCE: u32 = 1;

pub(crate) enum Family {
    SockDiag,
    Route,
}

/// Sends a dump request of `kind` with `body` and returns the raw replies.
pub(crate) fn dump(family: Family, kind: u16, body: &[u8]) -> Result<Vec<u8>> {
    // NETLINK_ROUTE is protocol 0, the default.
    let protocol = match family {
        Family::SockDiag => Some(netlink::SOCK_DIAG),
        Family::Route => None,
    };
    let socket = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        protocol,
    )?;
    rustix::net::bind(&socket, &SocketAddrNetlink::new(0, 0))?;

    let length =
        u32::try_from(HEADER_LEN + body.len()).map_err(|_| Error::Malformed("request too long"))?;
    let mut request = Vec::with_capacity(HEADER_LEN + body.len());
    request.extend_from_slice(&length.to_ne_bytes());
    request.extend_from_slice(&kind.to_ne_bytes());
    request.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    request.extend_from_slice(&SEQUENCE.to_ne_bytes());
    request.extend_from_slice(&0u32.to_ne_bytes());
    request.extend_from_slice(body);
    rustix::net::send(&socket, &request, SendFlags::empty())?;

    let mut replies = Vec::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let (received, _) = rustix::net::recv(&socket, &mut buffer[..], RecvFlags::empty())?;
        let chunk = buffer
            .get(..received)
            .ok_or(Error::Malformed("reply longer than the buffer"))?;
        let mut done = false;
        for message in messages(chunk)? {
            match message.kind {
                NLMSG_DONE => done = true,
                NLMSG_ERROR => {
                    let errno = read_i32(message.payload, 0)?;
                    if errno != 0 {
                        return Err(Error::Io(std::io::Error::from_raw_os_error(-errno)));
                    }
                    done = true;
                }
                _ => {}
            }
        }
        replies.extend_from_slice(chunk);
        if done {
            return Ok(replies);
        }
    }
}

pub(crate) struct Message<'a> {
    pub kind: u16,
    pub payload: &'a [u8],
}

/// Splits a buffer of netlink replies into messages.
pub(crate) fn messages(raw: &[u8]) -> Result<Vec<Message<'_>>> {
    let mut messages = Vec::new();
    let mut offset = 0;
    while offset < raw.len() {
        let length = read_u32(raw, offset)? as usize;
        let kind = read_u16(raw, offset + 4)?;
        if length < HEADER_LEN {
            return Err(Error::Malformed("netlink message shorter than its header"));
        }
        let payload = raw
            .get(offset + HEADER_LEN..offset + length)
            .ok_or(Error::Malformed("netlink message beyond the buffer"))?;
        messages.push(Message { kind, payload });
        offset += align(length);
    }
    Ok(messages)
}

/// The attributes (`struct nlattr`) after a fixed header.
pub(crate) fn attributes(data: &[u8]) -> Result<Vec<(u16, &[u8])>> {
    let mut attributes = Vec::new();
    let mut offset = 0;
    while offset + 4 <= data.len() {
        let length = read_u16(data, offset)? as usize;
        // Without the NLA_F_NESTED and NLA_F_NET_BYTEORDER flags.
        let kind = read_u16(data, offset + 2)? & 0x3fff;
        if length < 4 {
            return Err(Error::Malformed(
                "netlink attribute shorter than its header",
            ));
        }
        let value = data
            .get(offset + 4..offset + length)
            .ok_or(Error::Malformed("netlink attribute beyond the message"))?;
        attributes.push((kind, value));
        offset += align(length);
    }
    Ok(attributes)
}

fn align(length: usize) -> usize {
    (length + 3) & !3
}

fn bytes<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N]> {
    data.get(offset..offset + N)
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::Malformed("field beyond the message"))
}

pub(crate) fn read_u16(data: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_ne_bytes(bytes(data, offset)?))
}

pub(crate) fn read_u32(data: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_ne_bytes(bytes(data, offset)?))
}

pub(crate) fn read_i32(data: &[u8], offset: usize) -> Result<i32> {
    Ok(i32::from_ne_bytes(bytes(data, offset)?))
}

pub(crate) fn read_u64(data: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_ne_bytes(bytes(data, offset)?))
}

/// A big-endian (network order) port.
pub(crate) fn read_be16(data: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_be_bytes(bytes(data, offset)?))
}

pub(crate) fn read_array<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N]> {
    bytes(data, offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_input_is_an_error_not_a_panic() {
        let raw = include_bytes!("../tests/fixtures/sockdiag-tcp4.bin");
        for cut in 0..raw.len() {
            // Either parses (cut on a message boundary) or reports an error.
            let _ = messages(&raw[..cut]);
        }
        assert!(messages(&[0x05, 0, 0, 0, 0, 0]).is_err());
        let mut short = vec![0u8; 16];
        short[0] = 8;
        assert!(messages(&short).is_err());
    }

    #[test]
    fn attributes_flags_are_masked() {
        let data = [8, 0, 0x15, 0x80, 1, 2, 3, 4];
        let parsed = attributes(&data).expect("attributes");
        assert_eq!(parsed, vec![(0x15, &[1u8, 2, 3, 4][..])]);
        // Fewer than 4 trailing bytes are padding.
        assert!(attributes(&[8, 0, 1, 0, 1, 2, 3, 4, 0, 0]).is_ok());
        assert!(attributes(&[12, 0, 1, 0, 0, 0, 0, 0]).is_err());
    }
}
