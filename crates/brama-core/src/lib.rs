// SPDX-License-Identifier: GPL-3.0-or-later
//! Domain model of Brama Firewall: pure types and logic, without GTK and
//! without I/O. Everything here is covered by unit tests.

pub mod access;
pub mod guard;
pub mod journal;
pub mod keep;
pub mod language;
pub mod layered;
pub mod listeners;
pub mod network;
pub mod overview;
pub mod own_rules;
pub mod programs;
pub mod runtime_only;
pub mod timed;
pub mod ufw;
pub mod zone_alerts;
pub mod zone_choice;
pub mod zone_rules;
pub mod zones;

pub use access::{AccessLevel, AuthorizationChecks};
pub use guard::{Concern, Guard};
pub use journal::{
    Chain, DenyAction, DenyCause, DenyEvent, DenyLog, Group, GroupCause, GroupKey, Icmp,
    PacketProtocol, Period, ServiceDrop, Target, Usec, is_broadcast,
};
pub use layered::{LayerState, Layered};
pub use listeners::{
    Exposure, FirewallState, Interface, InterfaceVerdict, Listener, ListenerFix, ListenerGroup,
    ListenerKey, Owner, Path, Process, Reason, ServicePorts, Socket, Visibility, also_closed,
    group_listeners, is_neighbour, visibility,
};
pub use network::{ConnectionKind, NetConnection, TRUSTED_ZONE, ZoneOrigin};
pub use overview::{Banner, Overview, Warning};
pub use own_rules::{
    Access, NewService, OwnRule, PortsError, ServiceName, Source, SourceError, parse_ports,
    service_name,
};
pub use programs::{Program, ProgramKey, close_access, programs, unit_stem};
pub use runtime_only::{
    RuleOwner, RuntimeOnly, SettingValue, Settings, lost_interfaces, runtime_only,
};
pub use timed::TimedRule;
pub use zone_alerts::{
    Alert, AlertSource, NetworkWatch, OWN_CHANGE_TTL, OwnChanges, WatchEvent, classify_zone_change,
    should_ask,
};
pub use zone_choice::{SwitcherState, ZoneChoice};
pub use zone_rules::{
    Allowed, ForwardPort, Layer, Port, PortError, Presence, Protocol, ZoneAction, ZoneChange,
    ZoneItem, ZoneRules, ZoneTarget, ZoneView,
};
pub use zones::{COMMON_SERVICES, ZoneSelection, ZoneUser, other_zones, zone_users};
