// SPDX-License-Identifier: GPL-3.0-or-later

use brama_dbus::{FirewallD, NetworkManager, PolkitAuthority};

/// The D-Bus backends of the application, sharing one system bus connection
/// (firewalld checks the same sender polkit is asked about).
#[derive(Debug, Clone)]
pub struct Backends {
    pub firewall: FirewallD,
    pub network: NetworkManager,
    pub authority: PolkitAuthority,
}

impl Backends {
    pub async fn connect() -> brama_dbus::Result<Self> {
        let bus = brama_dbus::system_bus().await?;
        Ok(Self {
            firewall: FirewallD::new(bus.clone()),
            network: NetworkManager::new(bus.clone()),
            authority: PolkitAuthority::new(bus),
        })
    }
}
