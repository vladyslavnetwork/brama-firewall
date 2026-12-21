// SPDX-License-Identifier: GPL-3.0-or-later
//! D-Bus layer of Brama Firewall: typed zbus proxies for firewalld,
//! NetworkManager, polkit and systemd, generated with `zbus-xmlgen` from the
//! introspection XML kept in `dbus/`, and the backends built on them.
//!
//! The backends are traits so that the application logic can be tested with
//! the in-memory implementations of [`mock`] (feature `mock`).

pub mod authority;
pub mod error;
pub mod firewall;
pub mod listeners;
pub mod log_denied;
pub mod network;
pub mod overview;
pub mod portal;
pub mod proxies;
pub mod services;
mod signals;
pub mod systemd;
pub mod tray;
pub mod zones;

#[cfg(any(test, feature = "mock"))]
pub mod mock;

pub use authority::{AuthorityBackend, Check, FirewallAction, PolkitAuthority};
pub use error::{Error, Result};
pub use firewall::{
    ChangeFailure, FirewallBackend, FirewallD, FirewallEvent, ServiceInfo, apply_action,
    available_services,
};
pub use listeners::{ServiceCache, load_firewall_state};
pub use log_denied::{LOG_DENIED_VALUES, runtime_only_rules};
pub use network::{NetworkBackend, NetworkEvent, NetworkManager};
pub use overview::{ActiveNetworks, BridgePorts, load_connections, load_overview};
pub use portal::request_background;
pub use services::{create_service, delete_service, own_services, zones_using};
pub use systemd::{Systemd, SystemdBackend};
pub use tray::{Tray, TrayEvent, TrayItem, TrayState, panel_changes};
pub use zones::{ZoneData, load_zone};

/// Stream of change notifications from a backend.
pub type EventStream<T> = futures_util::stream::BoxStream<'static, T>;

/// Connects to the system bus. All backends of one process share this
/// connection, so firewalld sees the same sender that polkit is asked about.
pub async fn system_bus() -> Result<zbus::Connection> {
    Ok(zbus::Connection::system().await?)
}
