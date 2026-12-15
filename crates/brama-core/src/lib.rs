// SPDX-License-Identifier: GPL-3.0-or-later
//! Domain model of Brama Firewall: pure types and logic, without GTK and
//! without I/O. Everything here is covered by unit tests.

pub mod access;
pub mod layered;
pub mod listeners;
pub mod network;
pub mod overview;
pub mod zone_choice;
pub mod zone_rules;
pub mod zones;

pub use access::{AccessLevel, AuthorizationChecks};
pub use layered::{LayerState, Layered};
pub use listeners::{
    Exposure, FirewallState, Interface, InterfaceVerdict, Listener, ListenerFix, Owner, Path,
    Process, Reason, ServicePorts, Socket, Visibility, also_closed, visibility,
};
pub use network::{ConnectionKind, NetConnection};
pub use overview::{Banner, Overview, Warning};
pub use zone_choice::{SwitcherState, ZoneChoice};
pub use zone_rules::{
    Allowed, ForwardPort, Layer, Port, PortError, Presence, Protocol, ZoneAction, ZoneChange,
    ZoneItem, ZoneRules, ZoneTarget, ZoneView,
};
pub use zones::{COMMON_SERVICES, ZoneSelection, ZoneUser, other_zones, zone_users};
