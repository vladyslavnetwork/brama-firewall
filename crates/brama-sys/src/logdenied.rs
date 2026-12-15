// SPDX-License-Identifier: GPL-3.0-or-later
//! Kernel messages of firewalld's LogDenied rules: a prefix naming the rule,
//! then the nf_log line (docs/recon.md §4, §9.4).
//!
//! ```text
//! filter_IN_public_REJECT: IN=enp5s0 OUT= MAC=… SRC=10.209.73.1 DST=10.209.73.151 LEN=60 … PROTO=TCP SPT=33478 DPT=2222 … SYN URGP=0
//! ```
//!
//! Messages of other rules are not firewalld's and give `None`; fields the
//! parser does not know are skipped.

use std::net::IpAddr;

use brama_core::{
    Chain, DenyAction, DenyCause, DenyEvent, Icmp, PacketProtocol, ServiceDrop, Usec,
};

/// The rule a prefix names, or `None` when firewalld did not write it.
pub fn cause(prefix: &str) -> Option<DenyCause> {
    match prefix {
        "STATE_INVALID_DROP" => return Some(DenyCause::Service(ServiceDrop::InvalidState)),
        "rpfilter_DROP" => return Some(DenyCause::Service(ServiceDrop::ReversePath)),
        "FINAL_REJECT" => return Some(DenyCause::Service(ServiceDrop::FinalReject)),
        "RFC3964_IPv4_REJECT" => return Some(DenyCause::Service(ServiceDrop::Rfc3964)),
        _ => {}
    }
    // filter_zone_<zone>_<HOST|FWD>_ICMP_BLOCK
    if let Some(rest) = prefix
        .strip_prefix("filter_zone_")
        .and_then(|r| r.strip_suffix("_ICMP_BLOCK"))
    {
        let (zone, chain) = rest.rsplit_once('_')?;
        let chain = match chain {
            "HOST" => Chain::In,
            "FWD" => Chain::Fwd,
            _ => return None,
        };
        return (!zone.is_empty()).then(|| DenyCause::IcmpBlock {
            zone: zone.to_owned(),
            chain,
        });
    }
    // filter_<IN|FWD>_<zone>_<REJECT|DROP>; a zone name may have «_».
    let (chain, rest) = if let Some(rest) = prefix.strip_prefix("filter_IN_") {
        (Chain::In, rest)
    } else {
        (Chain::Fwd, prefix.strip_prefix("filter_FWD_")?)
    };
    let (zone, action) = rest.rsplit_once('_')?;
    let action = match action {
        "REJECT" => DenyAction::Reject,
        "DROP" => DenyAction::Drop,
        _ => return None,
    };
    // Chains of policies carry the policy, not a zone.
    if zone.is_empty() || zone.starts_with("policy_") {
        return None;
    }
    Some(DenyCause::Zone {
        zone: zone.to_owned(),
        chain,
        action,
    })
}

/// A journal message of the kernel at `time`, if it is a LogDenied line.
pub fn parse(message: &str, time: Usec) -> Option<DenyEvent> {
    let (prefix, line) = message.split_once(": ")?;
    let cause = cause(prefix.trim())?;

    let mut fields = Fields::default();
    for token in line.split_ascii_whitespace() {
        // The packet an ICMP error quotes follows in brackets: not ours.
        if token.starts_with('[') {
            break;
        }
        match token.split_once('=') {
            Some((key, value)) => fields.set(key, value),
            None => fields.flags.push(token.to_owned()),
        }
    }

    let src: IpAddr = fields.src?.parse().ok()?;
    let dst: IpAddr = fields.dst?.parse().ok()?;
    let protocol = PacketProtocol::from_log(fields.proto?);
    let icmp = match protocol {
        PacketProtocol::Icmp | PacketProtocol::Icmpv6 => {
            match (number(fields.icmp_type), number(fields.icmp_code)) {
                (Some(kind), Some(code)) => Some(Icmp { kind, code }),
                _ => None,
            }
        }
        _ => None,
    };
    let text = |value: Option<&str>| value.filter(|v| !v.is_empty()).map(str::to_owned);
    Some(DenyEvent {
        time,
        cause,
        in_interface: text(fields.in_interface),
        out_interface: text(fields.out_interface),
        mac: text(fields.mac),
        src,
        dst,
        src_port: number(fields.spt),
        dst_port: number(fields.dpt),
        protocol,
        icmp,
        flags: fields.flags,
        length: number(fields.len),
        ttl: number(fields.ttl),
        raw: message.to_owned(),
    })
}

fn number<T: std::str::FromStr>(value: Option<&str>) -> Option<T> {
    value.and_then(|v| v.parse().ok())
}

/// Fields of the outer packet; the first occurrence wins (`ID=` and `LEN=`
/// come twice: IP and ICMP or UDP).
#[derive(Default)]
struct Fields<'a> {
    in_interface: Option<&'a str>,
    out_interface: Option<&'a str>,
    mac: Option<&'a str>,
    src: Option<&'a str>,
    dst: Option<&'a str>,
    len: Option<&'a str>,
    ttl: Option<&'a str>,
    proto: Option<&'a str>,
    spt: Option<&'a str>,
    dpt: Option<&'a str>,
    icmp_type: Option<&'a str>,
    icmp_code: Option<&'a str>,
    flags: Vec<String>,
}

impl<'a> Fields<'a> {
    fn set(&mut self, key: &str, value: &'a str) {
        let slot = match key {
            "IN" => &mut self.in_interface,
            "OUT" => &mut self.out_interface,
            "MAC" => &mut self.mac,
            "SRC" => &mut self.src,
            "DST" => &mut self.dst,
            "LEN" => &mut self.len,
            "TTL" | "HOPLIMIT" => &mut self.ttl,
            "PROTO" => &mut self.proto,
            "SPT" => &mut self.spt,
            "DPT" => &mut self.dpt,
            "TYPE" => &mut self.icmp_type,
            "CODE" => &mut self.icmp_code,
            _ => return,
        };
        slot.get_or_insert(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECON: &str = include_str!("../tests/fixtures/logdenied-nftables.txt");
    const EXTRA: &str = include_str!("../tests/fixtures/logdenied-extra.txt");

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("address")
    }

    fn all() -> Vec<DenyEvent> {
        RECON
            .lines()
            .chain(EXTRA.lines())
            .map(|line| parse(line, 1).unwrap_or_else(|| panic!("not parsed: {line}")))
            .collect()
    }

    #[test]
    fn every_fixture_parses() {
        let events = all();
        assert_eq!(events.len(), 8 + 12);
        for event in &events {
            assert!(event.in_interface.is_some(), "{}", event.raw);
        }
    }

    #[test]
    fn tcp_over_ipv4() {
        let line = RECON.lines().next().expect("line");
        assert!(line.ends_with(' '));
        let e = parse(line, 42).expect("parsed");
        assert_eq!(e.time, 42);
        assert_eq!(
            e.cause,
            DenyCause::Zone {
                zone: "public".into(),
                chain: Chain::In,
                action: DenyAction::Reject
            }
        );
        assert_eq!(
            (e.src, e.dst, e.protocol.clone()),
            (ip("10.209.73.1"), ip("10.209.73.151"), PacketProtocol::Tcp)
        );
        assert_eq!((e.src_port, e.dst_port), (Some(33478), Some(2222)));
        assert_eq!((e.length, e.ttl), (Some(60), Some(64)));
        assert_eq!(e.in_interface.as_deref(), Some("enp5s0"));
        assert_eq!(e.out_interface, None);
        assert_eq!(
            e.mac.as_deref(),
            Some("00:16:3e:91:bc:62:00:16:3e:29:80:4f:08:00")
        );
        assert_eq!(e.flags, ["DF", "SYN"]);
        assert_eq!(e.raw, line);
    }

    #[test]
    fn full_ipv6_addresses() {
        let e = all()
            .into_iter()
            .find(|e| e.dst_port == Some(4444))
            .expect("ipv6 line");
        assert_eq!(e.src, ip("fd42:7070:c5e0:355a::1"));
        assert_eq!(e.dst, ip("fd42:7070:c5e0:355a:170:7c32:7254:96f5"));
        assert_eq!(e.ttl, Some(64));
    }

    #[test]
    fn drop_zone_and_udp() {
        let e = all()
            .into_iter()
            .find(|e| e.dst_port == Some(161))
            .expect("udp line");
        assert_eq!(
            e.cause,
            DenyCause::Zone {
                zone: "drop".into(),
                chain: Chain::In,
                action: DenyAction::Drop
            }
        );
        assert_eq!(e.protocol, PacketProtocol::Udp);
        // The IP length, not the UDP one that follows.
        assert_eq!(e.length, Some(29));
    }

    #[test]
    fn icmp_and_icmp_blocks() {
        let events = all();
        let blocks: Vec<&DenyEvent> = events
            .iter()
            .filter(|e| matches!(e.cause, DenyCause::IcmpBlock { .. }))
            .collect();
        assert_eq!(blocks.len(), 2);
        assert_eq!(
            blocks[0].cause,
            DenyCause::IcmpBlock {
                zone: "public".into(),
                chain: Chain::In
            }
        );
        assert_eq!(blocks[0].protocol, PacketProtocol::Icmp);
        assert_eq!(blocks[0].icmp, Some(Icmp { kind: 8, code: 0 }));
        assert_eq!(blocks[0].dst_port, None);
        assert_eq!(blocks[1].protocol, PacketProtocol::Icmpv6);
        assert_eq!(blocks[1].icmp, Some(Icmp { kind: 128, code: 0 }));
    }

    #[test]
    fn icmp_error_quotes_another_packet() {
        let e = all()
            .into_iter()
            .find(|e| e.icmp == Some(Icmp { kind: 3, code: 3 }))
            .expect("icmp error");
        assert_eq!(e.cause, DenyCause::Service(ServiceDrop::InvalidState));
        // The outer packet, not the quoted one in brackets.
        assert_eq!((e.src, e.dst), (ip("10.97.0.2"), ip("10.97.0.1")));
        assert_eq!((e.src_port, e.dst_port), (None, None));
        assert_eq!(e.length, Some(56));
    }

    #[test]
    fn firewall_rules_and_forwarding() {
        let events = all();
        let find = |cause: &DenyCause| {
            events
                .iter()
                .find(|e| &e.cause == cause)
                .unwrap_or_else(|| panic!("{cause:?}"))
        };
        let invalid = events
            .iter()
            .find(|e| e.flags.contains(&"FIN".to_owned()))
            .expect("syn fin");
        assert_eq!(invalid.cause, DenyCause::Service(ServiceDrop::InvalidState));
        assert_eq!(invalid.flags, ["DF", "SYN", "FIN"]);

        let spoofed = find(&DenyCause::Service(ServiceDrop::ReversePath));
        assert_eq!(spoofed.src, ip("2001:db8::5"));
        assert_eq!(spoofed.dst_port, Some(7000));

        let forwarded = find(&DenyCause::Zone {
            zone: "drop".into(),
            chain: Chain::Fwd,
            action: DenyAction::Drop,
        });
        assert_eq!(forwarded.out_interface.as_deref(), Some("enp5s0"));
        assert_eq!(forwarded.in_interface.as_deref(), Some("veth-brama.10"));
    }

    #[test]
    fn vlan_and_own_multicast() {
        let events = all();
        let own = events
            .iter()
            .find(|e| e.dst == ip("224.0.0.251"))
            .expect("multicast");
        // Looped back from this computer: no link-layer header.
        assert_eq!(own.mac, None);
        assert_eq!(own.in_interface.as_deref(), Some("veth-brama.10"));
        let fragmented = events
            .iter()
            .find(|e| e.dst_port == Some(9999) && e.dst == ip("10.209.73.151"))
            .expect("reassembled");
        assert_eq!(fragmented.length, Some(4028));
    }

    #[test]
    fn prefixes() {
        assert_eq!(
            cause("filter_IN_my_zone_DROP").and_then(|c| c.zone().map(str::to_owned)),
            Some("my_zone".into())
        );
        for other in [
            "filter_IN_public_ACCEPT",
            "filter_IN__REJECT",
            "filter_IN_policy_allow-host-ipv6_REJECT",
            "filter_zone_public_OUT_ICMP_BLOCK",
            "IPTABLES-DROP",
            "audit",
        ] {
            assert_eq!(cause(other), None, "{other}");
        }
        assert_eq!(parse("audit: type=1400 SRC=1.2.3.4", 0), None);
        assert_eq!(
            parse(
                "filter_IN_public_REJECT: IN=eth0 SRC=bad DST=1.2.3.4 PROTO=TCP",
                0
            ),
            None
        );
        // Unknown fields do not matter.
        let e = parse(
            "filter_IN_public_REJECT: NEWFIELD=1 IN=eth0 SRC=1.2.3.4 DST=5.6.7.8 PROTO=47 WHATEVER ",
            0,
        )
        .expect("parsed");
        assert_eq!(e.protocol, PacketProtocol::Other("47".into()));
        assert_eq!(e.flags, ["WHATEVER"]);
    }
}
