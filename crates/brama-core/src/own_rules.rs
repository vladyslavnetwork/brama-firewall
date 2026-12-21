// SPDX-License-Identifier: GPL-3.0-or-later
//! The rules a user makes in Brama beyond switching services and ports:
//! «allow only from…» and «block this address». In firewalld they are rich
//! rules; Brama writes them in one exact form and recognises only that form,
//! so a rule it shows in words is a rule it understands completely.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::zone_rules::{Port, Protocol};

/// Why an address typed by the user cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceError {
    Empty,
    /// Neither an IPv4 nor an IPv6 address.
    NotAnAddress,
    /// The part after «/» is not a number that fits the address.
    BadPrefix,
    /// The whole Internet (`/0`) or the unspecified address: such a rule
    /// would not limit anything.
    Everyone,
    /// An address of this computer itself or a multicast group: nobody
    /// sends from it.
    NotASender,
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "no address given",
            Self::NotAnAddress => "not an IP address",
            Self::BadPrefix => "bad network prefix",
            Self::Everyone => "covers every address",
            Self::NotASender => "not an address of a sender",
        })
    }
}

impl std::error::Error for SourceError {}

/// One address or a network, with the host bits cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Source {
    address: IpAddr,
    prefix: u8,
}

impl Source {
    /// The network of `prefix` bits that `address` is in.
    pub fn network(address: IpAddr, prefix: u8) -> Result<Self, SourceError> {
        // An IPv4 sender is an IPv4 sender to firewalld, however it is written.
        let (address, prefix) = match address {
            IpAddr::V6(v6) => match (v6.to_ipv4_mapped(), prefix.checked_sub(96)) {
                (Some(v4), Some(prefix)) => (IpAddr::V4(v4), prefix),
                _ => (address, prefix),
            },
            IpAddr::V4(_) => (address, prefix),
        };
        if prefix > width(address) {
            return Err(SourceError::BadPrefix);
        }
        if prefix == 0 {
            return Err(SourceError::Everyone);
        }
        let address = mask(address, prefix);
        if address.is_unspecified() && prefix == width(address) {
            return Err(SourceError::Everyone);
        }
        if address.is_loopback() || address.is_multicast() {
            return Err(SourceError::NotASender);
        }
        Ok(Self { address, prefix })
    }

    pub fn host(address: IpAddr) -> Result<Self, SourceError> {
        Self::network(address, width(address))
    }

    /// «192.168.1.7», «192.168.1.0/24», «fd00::/8», as typed by the user.
    pub fn parse(text: &str) -> Result<Self, SourceError> {
        let text = text.trim();
        if text.is_empty() {
            return Err(SourceError::Empty);
        }
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address.trim_end(), Some(prefix.trim_start())),
            None => (text, None),
        };
        let address: IpAddr = address.parse().map_err(|_| SourceError::NotAnAddress)?;
        match prefix {
            None => Self::host(address),
            Some(prefix) => {
                if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(SourceError::BadPrefix);
                }
                let prefix = prefix.parse().map_err(|_| SourceError::BadPrefix)?;
                Self::network(address, prefix)
            }
        }
    }

    /// Whether it stands for one address, not a network.
    pub fn is_host(&self) -> bool {
        self.prefix == width(self.address)
    }

    /// `169.254.0.0/16` or `fe80::/10`: the same on every network.
    pub fn is_link_local(&self) -> bool {
        match self.address {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => v6.is_unicast_link_local(),
        }
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        let address = match address {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
            IpAddr::V4(_) => address,
        };
        address.is_ipv4() == self.address.is_ipv4() && mask(address, self.prefix) == self.address
    }

    fn family(&self) -> &'static str {
        match self.address {
            IpAddr::V4(_) => "ipv4",
            IpAddr::V6(_) => "ipv6",
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.address)?;
        if self.is_host() {
            Ok(())
        } else {
            write!(f, "/{}", self.prefix)
        }
    }
}

fn width(address: IpAddr) -> u8 {
    match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// `address` with all but the first `prefix` bits cleared.
fn mask(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(v4) => {
            let bits = u32::MAX
                .checked_shl(32 - u32::from(prefix.min(32)))
                .unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & bits))
        }
        IpAddr::V6(v6) => {
            let bits = u128::MAX
                .checked_shl(128 - u32::from(prefix.min(128)))
                .unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & bits))
        }
    }
}

/// What «allow only from…» lets in.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Access {
    Service(ServiceName),
    Port(Port),
}

/// A service name firewalld takes, so it can stand between the quotes of a
/// rich rule: there is no way to escape a quote in one.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceName(String);

impl ServiceName {
    pub fn new(name: &str) -> Option<Self> {
        let ok = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'));
        ok.then(|| Self(name.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A rule the user made in Brama.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OwnRule {
    /// Let `access` in, but only from `source`.
    AllowFrom { source: Source, access: Access },
    /// Drop everything from `source`.
    Block { source: Source },
}

impl OwnRule {
    pub fn source(&self) -> Source {
        match self {
            Self::AllowFrom { source, .. } | Self::Block { source } => *source,
        }
    }

    /// Recognises a rule in the form firewalld lists it. `None` for a rule
    /// that says anything Brama would not have written: it is then shown as
    /// it is, not in words that leave something out.
    pub fn parse(rule: &str) -> Option<Self> {
        let words = words(rule)?;
        let mut words = words.iter();
        let mut next = |key: &str| {
            let (name, value) = words.next()?;
            (name == key).then(|| value.clone())
        };
        next("rule")?;
        next("family")??;
        next("source")?;
        let source = Source::parse(&next("address")??).ok()?;
        let parsed = {
            let (name, _) = words.next()?;
            let mut value = |key: &str| {
                let (name, value) = words.next()?;
                if name == key { value.clone() } else { None }
            };
            match name.as_str() {
                "drop" => Self::Block { source },
                "service" => {
                    let access = Access::Service(ServiceName::new(&value("name")?)?);
                    Self::AllowFrom { source, access }
                }
                "port" => {
                    let port = value("port")?;
                    let protocol = Protocol::from_firewalld(&value("protocol")?)?;
                    let access = Access::Port(Port::parse(&port, protocol).ok()?);
                    Self::AllowFrom { source, access }
                }
                _ => return None,
            }
        };
        // Whatever the walk above let through differs from what Brama writes.
        (parsed.to_string() == rule).then_some(parsed)
    }
}

impl fmt::Display for OwnRule {
    /// The rich rule, spelled as firewalld lists it back.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let source = self.source();
        write!(
            f,
            "rule family=\"{}\" source address=\"{source}\"",
            source.family()
        )?;
        match self {
            Self::AllowFrom {
                access: Access::Service(name),
                ..
            } => write!(f, " service name=\"{}\" accept", name.as_str()),
            Self::AllowFrom {
                access: Access::Port(port),
                ..
            } => write!(
                f,
                " port port=\"{}\" protocol=\"{}\" accept",
                port.port_string(),
                port.protocol.as_str()
            ),
            Self::Block { .. } => f.write_str(" drop"),
        }
    }
}

/// `key` and `key="value"` words; `None` when a quote is not closed.
fn words(rule: &str) -> Option<Vec<(String, Option<String>)>> {
    let mut found = Vec::new();
    let mut rest = rule.trim_start();
    while !rest.is_empty() {
        let end = rest.find([' ', '=']).unwrap_or(rest.len());
        let key = rest[..end].to_owned();
        rest = &rest[end..];
        let value = if let Some(quoted) = rest.strip_prefix("=\"") {
            let (value, after) = quoted.split_once('"')?;
            rest = after;
            Some(value.to_owned())
        } else if rest.starts_with('=') {
            return None;
        } else {
            None
        };
        found.push((key, value));
        rest = rest.trim_start();
    }
    Some(found)
}

/// A service of the user's own, about to be created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewService {
    /// firewalld's name of it, which is a file name.
    pub name: ServiceName,
    /// The name people read.
    pub short: String,
    pub description: String,
    pub ports: Vec<Port>,
}

/// firewalld's name for a service people call `title`, one that none of
/// `taken` has: «SSH на 2222» → `ssh-2222`.
pub fn service_name(title: &str, taken: &[String]) -> ServiceName {
    let mut name = String::new();
    for c in title.chars() {
        if c.is_ascii_alphanumeric() {
            name.push(c.to_ascii_lowercase());
        } else if !name.is_empty() && !name.ends_with('-') {
            name.push('-');
        }
        // firewalld refuses names that do not fit an nftables chain or file.
        if name.len() >= 32 {
            break;
        }
    }
    let name = name.trim_end_matches('-');
    let base = if name.is_empty() { "my-service" } else { name };
    let free = |name: &str| !taken.iter().any(|t| t == name);
    let mut candidate = base.to_owned();
    let mut n = 2u32;
    while !free(&candidate) {
        candidate = format!("{base}-{n}");
        n += 1;
    }
    ServiceName(candidate)
}

/// Why the ports typed for a service cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortsError {
    Empty,
    /// The word that is not a port, and why.
    Bad(String, crate::zone_rules::PortError),
}

/// «2222», «2222/tcp, 6000-6010/udp»: ports separated by commas or spaces;
/// one without a protocol is TCP.
pub fn parse_ports(text: &str) -> Result<Vec<Port>, PortsError> {
    let mut ports = Vec::new();
    for word in text
        .split([',', ' ', ';'])
        .map(str::trim)
        .filter(|w| !w.is_empty())
    {
        let bad = |err| PortsError::Bad(word.to_owned(), err);
        let port = match word.split_once('/') {
            Some((port, protocol)) => {
                Port::from_firewalld(port, &protocol.to_ascii_lowercase()).map_err(bad)?
            }
            None => Port::parse(word, Protocol::Tcp).map_err(bad)?,
        };
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    if ports.is_empty() {
        return Err(PortsError::Empty);
    }
    Ok(ports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zone_rules::PortError;

    fn source(text: &str) -> Source {
        Source::parse(text).expect("a source")
    }

    fn ssh() -> Access {
        Access::Service(ServiceName::new("ssh").expect("a name"))
    }

    fn port(text: &str, protocol: Protocol) -> Access {
        Access::Port(Port::parse(text, protocol).expect("a port"))
    }

    #[test]
    fn sources_typed_by_the_user() {
        for (typed, shown) in [
            ("192.168.1.7", "192.168.1.7"),
            ("  192.168.1.7 ", "192.168.1.7"),
            ("192.168.1.7/32", "192.168.1.7"),
            ("192.168.1.7/24", "192.168.1.0/24"),
            ("10.1.2.3 / 8", "10.0.0.0/8"),
            ("fd00::1", "fd00::1"),
            ("FD00:0:0::1/64", "fd00::/64"),
            ("2001:db8::ff/127", "2001:db8::fe/127"),
            ("::ffff:192.168.1.7", "192.168.1.7"),
            ("::ffff:192.168.1.7/120", "192.168.1.0/24"),
            ("128.0.0.0/1", "128.0.0.0/1"),
        ] {
            assert_eq!(source(typed).to_string(), shown, "{typed}");
        }
    }

    #[test]
    fn sources_refused() {
        for (typed, error) in [
            ("", SourceError::Empty),
            ("   ", SourceError::Empty),
            ("example.org", SourceError::NotAnAddress),
            ("300.1.1.1", SourceError::NotAnAddress),
            ("192.168.1", SourceError::NotAnAddress),
            ("/24", SourceError::NotAnAddress),
            ("fe80::1%eth0", SourceError::NotAnAddress),
            ("10.0.0.1\" accept", SourceError::NotAnAddress),
            ("192.168.1.0/33", SourceError::BadPrefix),
            ("192.168.1.0/", SourceError::BadPrefix),
            ("192.168.1.0/+8", SourceError::BadPrefix),
            ("192.168.1.0/255.255.255.0", SourceError::BadPrefix),
            ("192.168.1.0/999", SourceError::BadPrefix),
            ("fd00::/129", SourceError::BadPrefix),
            ("0.0.0.0/0", SourceError::Everyone),
            ("::/0", SourceError::Everyone),
            ("0.0.0.0", SourceError::Everyone),
            ("127.0.0.1", SourceError::NotASender),
            ("::1", SourceError::NotASender),
            ("239.255.255.250", SourceError::NotASender),
            ("ff02::fb", SourceError::NotASender),
        ] {
            assert_eq!(Source::parse(typed), Err(error), "{typed}");
        }
    }

    #[test]
    fn source_contains() {
        let lan = source("192.168.1.0/24");
        assert!(lan.contains("192.168.1.200".parse().expect("an address")));
        assert!(lan.contains("::ffff:192.168.1.200".parse().expect("an address")));
        assert!(!lan.contains("192.168.2.1".parse().expect("an address")));
        assert!(!lan.contains("fd00::1".parse().expect("an address")));
        assert!(source("fd00::/8").contains("fd12::1".parse().expect("an address")));
    }

    #[test]
    fn rules_as_firewalld_lists_them() {
        // Copied from `firewall-cmd --list-rich-rules` (docs/recon.md §14.5).
        for (rule, text) in [
            (
                OwnRule::AllowFrom {
                    source: source("10.0.0.0/8"),
                    access: ssh(),
                },
                r#"rule family="ipv4" source address="10.0.0.0/8" service name="ssh" accept"#,
            ),
            (
                OwnRule::AllowFrom {
                    source: source("fd00::/8"),
                    access: port("8000", Protocol::Tcp),
                },
                r#"rule family="ipv6" source address="fd00::/8" port port="8000" protocol="tcp" accept"#,
            ),
            (
                OwnRule::AllowFrom {
                    source: source("192.168.1.7"),
                    access: port("6000-6010", Protocol::Udp),
                },
                r#"rule family="ipv4" source address="192.168.1.7" port port="6000-6010" protocol="udp" accept"#,
            ),
            (
                OwnRule::Block {
                    source: source("10.0.0.5"),
                },
                r#"rule family="ipv4" source address="10.0.0.5" drop"#,
            ),
        ] {
            assert_eq!(rule.to_string(), text);
            assert_eq!(OwnRule::parse(text), Some(rule));
        }
    }

    #[test]
    fn other_rules_are_not_taken_for_ours() {
        for rule in [
            "",
            "rule",
            r#"rule family="ipv4" source address="10.0.0.5" reject"#,
            r#"rule family="ipv4" source address="10.0.0.5" log prefix="x" drop"#,
            r#"rule family="ipv4" source address="10.0.0.5" drop limit value="1/m""#,
            r#"rule family="ipv4" source NOT address="10.0.0.5" drop"#,
            r#"rule priority="-1" family="ipv4" source address="10.0.0.5" drop"#,
            r#"rule family="ipv4" destination address="10.0.0.5" drop"#,
            r#"rule family="ipv4" source ipset="bad" drop"#,
            r#"rule family="ipv6" source address="10.0.0.5" drop"#,
            r#"rule family="ipv4" source address="10.0.0.5" service name="ssh" drop"#,
            r#"rule family="ipv4" source address="10.0.0.5" service name="ssh" log accept"#,
            r#"rule family="ipv4" source address="10.0.0.5" port port="99999" protocol="tcp" accept"#,
            r#"rule service name="ssh" accept"#,
            // Host bits set: removing it needs exactly this text.
            r#"rule family="ipv4" source address="10.0.0.5/24" drop"#,
            r#"rule family="ipv4" source address="10.0.0.5 drop"#,
            "rule family=ipv4 source address=10.0.0.5 drop",
        ] {
            assert_eq!(OwnRule::parse(rule), None, "{rule}");
        }
    }

    #[test]
    fn service_names_cannot_leave_their_quotes() {
        assert!(ServiceName::new("samba-client").is_some());
        assert!(ServiceName::new("my_service.2+").is_some());
        for name in ["", "a b", "x\" accept", "a/b", "ім'я", "a\nb"] {
            assert_eq!(ServiceName::new(name), None, "{name}");
        }
    }

    #[test]
    fn names_of_new_services() {
        let none: [String; 0] = [];
        assert_eq!(service_name("SSH on 2222", &none).as_str(), "ssh-on-2222");
        assert_eq!(service_name("SSH на 2222", &none).as_str(), "ssh-2222");
        assert_eq!(service_name("Мій сервер", &none).as_str(), "my-service");
        assert_eq!(service_name("  --!", &none).as_str(), "my-service");
        let taken = ["ssh".to_owned(), "ssh-2".to_owned()];
        assert_eq!(service_name("SSH", &taken).as_str(), "ssh-3");
        assert!(service_name(&"long name ".repeat(20), &none).as_str().len() <= 32);
    }

    #[test]
    fn ports_of_a_service() {
        let ports = parse_ports("2222, 6000-6010/udp 53/TCP;2222/tcp").expect("ports");
        let shown: Vec<String> = ports.iter().map(ToString::to_string).collect();
        assert_eq!(shown, ["2222/tcp", "6000-6010/udp", "53/tcp"]);
        assert_eq!(parse_ports(" , "), Err(PortsError::Empty));
        assert_eq!(
            parse_ports("22, x"),
            Err(PortsError::Bad("x".into(), PortError::NotANumber))
        );
        assert_eq!(
            parse_ports("22/icmp"),
            Err(PortsError::Bad(
                "22/icmp".into(),
                PortError::UnknownProtocol
            ))
        );
    }
}
