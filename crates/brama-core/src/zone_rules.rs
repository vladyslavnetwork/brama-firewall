// SPDX-License-Identifier: GPL-3.0-or-later
//! Rules of one firewalld zone, their comparison between the runtime and the
//! permanent configuration, and the changes a user action makes.

use std::fmt;

use crate::layered::{LayerState, Layered};
use crate::own_rules::{Access, OwnRule};

/// What happens to incoming traffic that no rule of the zone allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ZoneTarget {
    /// firewalld's default: rejected, except ICMP.
    #[default]
    Default,
    /// Everything is accepted.
    Accept,
    /// Dropped without an answer.
    Drop,
    /// Rejected with an answer.
    Reject,
}

impl ZoneTarget {
    /// The `target` value of firewalld's zone settings.
    pub fn from_firewalld(target: &str) -> Option<Self> {
        match target {
            "default" | "" => Some(Self::Default),
            "ACCEPT" => Some(Self::Accept),
            "DROP" => Some(Self::Drop),
            "%%REJECT%%" | "REJECT" => Some(Self::Reject),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
    Sctp,
    Dccp,
}

impl Protocol {
    pub fn from_firewalld(protocol: &str) -> Option<Self> {
        match protocol {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            "sctp" => Some(Self::Sctp),
            "dccp" => Some(Self::Dccp),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Sctp => "sctp",
            Self::Dccp => "dccp",
        }
    }
}

/// Why a port typed by the user is not valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortError {
    Empty,
    /// Not a number nor a range of two numbers.
    NotANumber,
    /// Outside 1–65535.
    OutOfRange,
    /// A range whose start is above its end.
    ReversedRange,
    UnknownProtocol,
}

impl fmt::Display for PortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "no port given",
            Self::NotANumber => "not a port number or range",
            Self::OutOfRange => "port outside 1-65535",
            Self::ReversedRange => "range start above its end",
            Self::UnknownProtocol => "unknown protocol",
        })
    }
}

impl std::error::Error for PortError {}

/// A port or a range of ports of one protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Port {
    pub start: u16,
    pub end: u16,
    pub protocol: Protocol,
}

impl Port {
    /// Parses «8080» or «6000-6010», as typed by the user or sent by firewalld.
    pub fn parse(port: &str, protocol: Protocol) -> Result<Self, PortError> {
        let port = port.trim();
        if port.is_empty() {
            return Err(PortError::Empty);
        }
        let (start, end) = match port.split_once('-') {
            Some((start, end)) => (number(start)?, number(end)?),
            None => {
                let single = number(port)?;
                (single, single)
            }
        };
        if start > end {
            return Err(PortError::ReversedRange);
        }
        Ok(Self {
            start,
            end,
            protocol,
        })
    }

    /// A `(port, protocol)` pair of firewalld's settings.
    pub fn from_firewalld(port: &str, protocol: &str) -> Result<Self, PortError> {
        let protocol = Protocol::from_firewalld(protocol).ok_or(PortError::UnknownProtocol)?;
        Self::parse(port, protocol)
    }

    /// The port as firewalld expects it: «8080» or «6000-6010».
    pub fn port_string(&self) -> String {
        if self.start == self.end {
            self.start.to_string()
        } else {
            format!("{}-{}", self.start, self.end)
        }
    }
}

fn number(text: &str) -> Result<u16, PortError> {
    let text = text.trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PortError::NotANumber);
    }
    match text.parse::<u32>() {
        Ok(n @ 1..=65535) => u16::try_from(n).map_err(|_| PortError::OutOfRange),
        // All digits, so the only failure is a number too large for u32.
        Ok(_) | Err(_) => Err(PortError::OutOfRange),
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.port_string(), self.protocol.as_str())
    }
}

/// A forwarded port, shown as is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardPort {
    pub port: String,
    pub protocol: String,
    pub to_port: String,
    pub to_address: String,
}

/// One configuration (runtime or permanent) of a zone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZoneRules {
    pub short: String,
    pub description: String,
    pub target: ZoneTarget,
    pub services: Vec<String>,
    pub ports: Vec<Port>,
    /// Whole protocols allowed (`tcp`, `udp`, `gre`, …).
    pub protocols: Vec<String>,
    // Shown read-only.
    pub rich_rules: Vec<String>,
    pub forward_ports: Vec<ForwardPort>,
    pub masquerade: bool,
    pub sources: Vec<String>,
    pub icmp_blocks: Vec<String>,
}

impl ZoneRules {
    /// Whether the zone has this service or port (or range) itself.
    pub fn contains(&self, item: &ZoneItem) -> bool {
        match item {
            ZoneItem::Service(service) => self.services.contains(service),
            ZoneItem::Port(port) => self.ports.contains(port),
            ZoneItem::Rule(rule) => {
                let rule = rule.to_string();
                self.rich_rules.contains(&rule)
            }
        }
    }

    /// What the overview says is allowed in this zone.
    pub fn allowed(&self) -> Allowed {
        match self.target {
            ZoneTarget::Accept => Allowed::Everything,
            ZoneTarget::Default | ZoneTarget::Drop | ZoneTarget::Reject => {
                Allowed::Services(self.services.len())
            }
        }
    }

    /// The rules made in Brama, in words the user knows.
    pub fn own_rules(&self) -> Vec<OwnRule> {
        self.rich_rules
            .iter()
            .filter_map(|rule| OwnRule::parse(rule))
            .collect()
    }

    /// Every service a rule of the zone names, whoever it lets in.
    pub fn named_services(&self) -> Vec<String> {
        let limited = self.own_rules().into_iter().filter_map(|rule| match rule {
            OwnRule::AllowFrom {
                access: Access::Service(name),
                ..
            } => Some(name.as_str().to_owned()),
            _ => None,
        });
        self.services.iter().cloned().chain(limited).collect()
    }

    /// Rich rules Brama does not interpret.
    pub fn foreign_rules(&self) -> impl Iterator<Item = &String> {
        self.rich_rules
            .iter()
            .filter(|rule| OwnRule::parse(rule).is_none())
    }

    /// Whether anything of the read-only part is set.
    pub fn has_advanced(&self) -> bool {
        self.foreign_rules().next().is_some()
            || !self.forward_ports.is_empty()
            || self.masquerade
            || !self.protocols.is_empty()
            || !self.sources.is_empty()
            || !self.icmp_blocks.is_empty()
    }
}

/// Incoming traffic a zone lets in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Allowed {
    /// The zone accepts everything (target `ACCEPT`).
    Everything,
    /// The number of allowed services.
    Services(usize),
}

/// Where an element of the zone is present, as far as it can be known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    Known(LayerState),
    /// Active now; whether it is saved cannot be read at this access level.
    Unknown,
}

impl Presence {
    /// Whether it applies now.
    pub fn is_active(self) -> bool {
        matches!(
            self,
            Self::Known(LayerState::Both | LayerState::RuntimeOnly) | Self::Unknown
        )
    }
}

/// A zone as the «Zones» screen shows it. `permanent` is `None` when the
/// access level does not allow reading it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneView {
    pub runtime: ZoneRules,
    pub permanent: Option<ZoneRules>,
}

impl ZoneView {
    pub fn services(&self) -> Vec<(String, Presence)> {
        compare(
            &self.runtime.services,
            self.permanent.as_ref().map(|p| p.services.as_slice()),
        )
    }

    pub fn ports(&self) -> Vec<(Port, Presence)> {
        compare(
            &self.runtime.ports,
            self.permanent.as_ref().map(|p| p.ports.as_slice()),
        )
    }

    pub fn own_rules(&self) -> Vec<(OwnRule, Presence)> {
        let permanent = self.permanent.as_ref().map(ZoneRules::own_rules);
        compare(&self.runtime.own_rules(), permanent.as_deref())
    }

    pub fn service(&self, name: &str) -> Option<Presence> {
        self.services()
            .into_iter()
            .find(|(s, _)| s == name)
            .map(|(_, presence)| presence)
    }
}

/// Elements of either layer, runtime order first, then those only in the
/// permanent configuration.
fn compare<T: PartialEq + Clone>(runtime: &[T], permanent: Option<&[T]>) -> Vec<(T, Presence)> {
    let Some(permanent) = permanent else {
        return runtime
            .iter()
            .map(|item| (item.clone(), Presence::Unknown))
            .collect();
    };
    let presence = |item: &T| Layered {
        runtime: runtime.contains(item),
        permanent: permanent.contains(item),
    };
    runtime
        .iter()
        .chain(permanent.iter().filter(|item| !runtime.contains(item)))
        .filter_map(|item| {
            presence(item)
                .state()
                .map(|state| (item.clone(), Presence::Known(state)))
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    Runtime,
    Permanent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneItem {
    Service(String),
    Port(Port),
    /// «Allow only from…» or a blocked address.
    Rule(OwnRule),
}

/// One firewalld call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneChange {
    pub layer: Layer,
    pub item: ZoneItem,
    pub enable: bool,
    /// Seconds until firewalld removes it again (runtime only).
    pub timeout: Option<u32>,
}

/// What the user asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneAction {
    /// Allow now and after a reboot.
    Enable(ZoneItem),
    /// Stop allowing, now and after a reboot.
    Disable(ZoneItem),
    /// Allow now for this many seconds, not saved.
    OpenFor(ZoneItem, u32),
    /// Runtime-only element: save it.
    Save(ZoneItem),
    /// Runtime-only element: remove it.
    RemoveRuntime(ZoneItem),
    /// Permanent-only element: apply it now.
    Apply(ZoneItem),
    /// Permanent-only element: delete it.
    RemovePermanent(ZoneItem),
}

impl ZoneAction {
    /// The firewalld calls, runtime before permanent.
    pub fn changes(&self) -> Vec<ZoneChange> {
        let change = |layer, item: &ZoneItem, enable, timeout| ZoneChange {
            layer,
            item: item.clone(),
            enable,
            timeout,
        };
        match self {
            Self::Enable(item) => vec![
                change(Layer::Runtime, item, true, None),
                change(Layer::Permanent, item, true, None),
            ],
            Self::Disable(item) => vec![
                change(Layer::Runtime, item, false, None),
                change(Layer::Permanent, item, false, None),
            ],
            Self::OpenFor(item, seconds) => {
                vec![change(Layer::Runtime, item, true, Some(*seconds))]
            }
            Self::Save(item) => vec![change(Layer::Permanent, item, true, None)],
            Self::RemoveRuntime(item) => vec![change(Layer::Runtime, item, false, None)],
            Self::Apply(item) => vec![change(Layer::Runtime, item, true, None)],
            Self::RemovePermanent(item) => vec![change(Layer::Permanent, item, false, None)],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp(port: u16) -> Port {
        Port {
            start: port,
            end: port,
            protocol: Protocol::Tcp,
        }
    }

    fn rules(services: &[&str], ports: &[Port]) -> ZoneRules {
        ZoneRules {
            services: services.iter().map(|s| (*s).to_owned()).collect(),
            ports: ports.to_vec(),
            ..ZoneRules::default()
        }
    }

    #[test]
    fn contains_items() {
        let zone = rules(&["ssh"], &[tcp(8080)]);
        assert!(zone.contains(&ZoneItem::Service("ssh".into())));
        assert!(!zone.contains(&ZoneItem::Service("mdns".into())));
        assert!(zone.contains(&ZoneItem::Port(tcp(8080))));
        assert!(!zone.contains(&ZoneItem::Port(tcp(8081))));
    }

    #[test]
    fn targets() {
        assert_eq!(
            ZoneTarget::from_firewalld("default"),
            Some(ZoneTarget::Default)
        );
        assert_eq!(
            ZoneTarget::from_firewalld("ACCEPT"),
            Some(ZoneTarget::Accept)
        );
        assert_eq!(ZoneTarget::from_firewalld("DROP"), Some(ZoneTarget::Drop));
        assert_eq!(
            ZoneTarget::from_firewalld("%%REJECT%%"),
            Some(ZoneTarget::Reject)
        );
        assert_eq!(ZoneTarget::from_firewalld("MAYBE"), None);
    }

    #[test]
    fn accept_allows_everything() {
        let mut zone = rules(&["ssh"], &[]);
        assert_eq!(zone.allowed(), Allowed::Services(1));
        zone.target = ZoneTarget::Drop;
        assert_eq!(zone.allowed(), Allowed::Services(1));
        zone.target = ZoneTarget::Reject;
        assert_eq!(zone.allowed(), Allowed::Services(1));
        zone.target = ZoneTarget::Accept;
        assert_eq!(zone.allowed(), Allowed::Everything);
    }

    #[test]
    fn port_input() {
        assert_eq!(Port::parse("8080", Protocol::Tcp), Ok(tcp(8080)));
        assert_eq!(Port::parse(" 22 ", Protocol::Tcp), Ok(tcp(22)));
        let range = Port::parse("6000-6010", Protocol::Udp).expect("range");
        assert_eq!((range.start, range.end), (6000, 6010));
        assert_eq!(range.port_string(), "6000-6010");
        assert_eq!(range.to_string(), "6000-6010/udp");
        assert_eq!(tcp(80).to_string(), "80/tcp");
        assert_eq!(Port::parse("", Protocol::Tcp), Err(PortError::Empty));
        assert_eq!(
            Port::parse("http", Protocol::Tcp),
            Err(PortError::NotANumber)
        );
        assert_eq!(Port::parse("-5", Protocol::Tcp), Err(PortError::NotANumber));
        assert_eq!(Port::parse("1-", Protocol::Tcp), Err(PortError::NotANumber));
        assert_eq!(
            Port::parse("+80", Protocol::Tcp),
            Err(PortError::NotANumber)
        );
        assert_eq!(Port::parse("0", Protocol::Tcp), Err(PortError::OutOfRange));
        assert_eq!(
            Port::parse("65536", Protocol::Tcp),
            Err(PortError::OutOfRange)
        );
        assert_eq!(
            Port::parse("99999999999", Protocol::Tcp),
            Err(PortError::OutOfRange)
        );
        assert_eq!(
            Port::parse("10-5", Protocol::Tcp),
            Err(PortError::ReversedRange)
        );
        assert_eq!(
            Port::from_firewalld("53", "udp").map(|p| p.protocol),
            Ok(Protocol::Udp)
        );
        assert_eq!(
            Port::from_firewalld("53", "icmp"),
            Err(PortError::UnknownProtocol)
        );
    }

    #[test]
    fn layers_compared_when_permanent_is_known() {
        let view = ZoneView {
            runtime: rules(&["ssh", "http"], &[tcp(22), tcp(9090)]),
            permanent: Some(rules(&["ssh", "mdns"], &[tcp(22), tcp(8080)])),
        };
        assert_eq!(
            view.services(),
            vec![
                ("ssh".to_owned(), Presence::Known(LayerState::Both)),
                ("http".to_owned(), Presence::Known(LayerState::RuntimeOnly)),
                (
                    "mdns".to_owned(),
                    Presence::Known(LayerState::PermanentOnly)
                ),
            ]
        );
        assert_eq!(
            view.ports(),
            vec![
                (tcp(22), Presence::Known(LayerState::Both)),
                (tcp(9090), Presence::Known(LayerState::RuntimeOnly)),
                (tcp(8080), Presence::Known(LayerState::PermanentOnly)),
            ]
        );
        assert_eq!(
            view.service("mdns"),
            Some(Presence::Known(LayerState::PermanentOnly))
        );
        assert_eq!(view.service("samba"), None);
    }

    #[test]
    fn unknown_permanent_is_not_runtime_only() {
        let view = ZoneView {
            runtime: rules(&["ssh"], &[tcp(22)]),
            permanent: None,
        };
        assert_eq!(view.services(), vec![("ssh".to_owned(), Presence::Unknown)]);
        assert_eq!(view.ports(), vec![(tcp(22), Presence::Unknown)]);
        assert!(Presence::Unknown.is_active());
        assert!(!Presence::Known(LayerState::PermanentOnly).is_active());
    }

    #[test]
    fn actions_to_changes() {
        let ssh = ZoneItem::Service("ssh".into());
        let both = ZoneAction::Enable(ssh.clone()).changes();
        assert_eq!(
            both.iter().map(|c| (c.layer, c.enable)).collect::<Vec<_>>(),
            vec![(Layer::Runtime, true), (Layer::Permanent, true)]
        );
        let off = ZoneAction::Disable(ssh.clone()).changes();
        assert!(off.iter().all(|c| !c.enable));
        assert_eq!(off.len(), 2);

        let open = ZoneAction::OpenFor(ssh.clone(), 3600).changes();
        assert_eq!(
            open,
            vec![ZoneChange {
                layer: Layer::Runtime,
                item: ssh.clone(),
                enable: true,
                timeout: Some(3600),
            }]
        );
        let one = |a: ZoneAction| {
            let c = a.changes();
            assert_eq!(c.len(), 1);
            (c[0].layer, c[0].enable)
        };
        assert_eq!(one(ZoneAction::Save(ssh.clone())), (Layer::Permanent, true));
        assert_eq!(
            one(ZoneAction::RemoveRuntime(ssh.clone())),
            (Layer::Runtime, false)
        );
        assert_eq!(one(ZoneAction::Apply(ssh.clone())), (Layer::Runtime, true));
        assert_eq!(
            one(ZoneAction::RemovePermanent(ssh)),
            (Layer::Permanent, false)
        );
    }
}
