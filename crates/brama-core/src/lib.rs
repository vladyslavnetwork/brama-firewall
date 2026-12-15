// SPDX-License-Identifier: GPL-3.0-or-later
//! Domain model of Brama Firewall: pure types and logic, without GTK and
//! without I/O. Everything here is covered by unit tests.

pub mod layered;

pub use layered::{LayerState, Layered};
