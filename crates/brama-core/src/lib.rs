// SPDX-License-Identifier: GPL-3.0-or-later
//! Domain model of Brama Firewall: pure types and logic, without GTK and
//! without I/O. Everything here is covered by unit tests.

pub mod access;
pub mod layered;
pub mod network;
pub mod overview;
pub mod zone_choice;

pub use access::{AccessLevel, AuthorizationChecks};
pub use layered::{LayerState, Layered};
pub use network::{ConnectionKind, NetConnection};
pub use overview::{Banner, Overview, Warning};
pub use zone_choice::{SwitcherState, ZoneChoice};
