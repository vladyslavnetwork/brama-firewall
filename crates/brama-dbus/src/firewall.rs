// SPDX-License-Identifier: GPL-3.0-or-later
//! firewalld backend.
//!
//! Methods are grouped by the polkit action firewalld requires
//! (docs/recon.md §2.2). Only `info` methods may be called automatically;
//! [`FirewallBackend::zone_services`] needs `config.info` and must be called
//! only after a non-interactive check allowed it. The rest are user actions:
//! firewalld always asks polkit interactively, so they may show the system
//! password dialog.

use std::collections::HashMap;
use std::future::Future;

use futures_util::StreamExt;

use crate::proxies::firewalld::{FirewallD1Proxy, zoneProxy as ZoneProxy};
use crate::signals::service_signals;
use crate::{Error, EventStream, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallEvent {
    PanicChanged,
    Reloaded,
    /// Zones, their interfaces or contents, or the default zone changed.
    ZonesChanged,
    /// firewalld started or stopped.
    ServiceRestarted,
}

impl FirewallEvent {
    fn from_member(member: &str) -> Self {
        match member {
            "PanicModeEnabled" | "PanicModeDisabled" => Self::PanicChanged,
            "Reloaded" => Self::Reloaded,
            "NameOwnerChanged" => Self::ServiceRestarted,
            _ => Self::ZonesChanged,
        }
    }
}

/// Interfaces and sources of an active zone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ActiveZone {
    pub interfaces: Vec<String>,
    pub sources: Vec<String>,
}

pub trait FirewallBackend {
    // `info`: never asks for a password.
    fn default_zone(&self) -> impl Future<Output = Result<String>>;
    fn active_zones(&self) -> impl Future<Output = Result<HashMap<String, ActiveZone>>>;
    /// `None` when the interface is in no zone.
    fn zone_of_interface(&self, interface: &str) -> impl Future<Output = Result<Option<String>>>;
    fn query_panic(&self) -> impl Future<Output = Result<bool>>;

    // `config.info`: only after a non-interactive check allowed it.
    fn zone_services(&self, zone: &str) -> impl Future<Output = Result<Vec<String>>>;

    // User actions; may show the password dialog.
    fn authorize_all(&self) -> impl Future<Output = Result<()>>;
    fn enable_panic(&self) -> impl Future<Output = Result<()>>;
    fn disable_panic(&self) -> impl Future<Output = Result<()>>;

    fn events(&self) -> impl Future<Output = Result<EventStream<FirewallEvent>>>;
}

const FIREWALLD: &str = "org.fedoraproject.FirewallD1";
const FIREWALLD_PATH: &str = "/org/fedoraproject/FirewallD1";

#[derive(Debug, Clone)]
pub struct FirewallD {
    connection: zbus::Connection,
}

impl FirewallD {
    pub fn new(connection: zbus::Connection) -> Self {
        Self { connection }
    }

    // The generated proxies assume a service named after the interface, so
    // the destination and path are always given explicitly.
    async fn main(&self) -> Result<FirewallD1Proxy<'static>> {
        Ok(FirewallD1Proxy::builder(&self.connection)
            .destination(FIREWALLD)
            .path(FIREWALLD_PATH)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await?)
    }

    async fn zone(&self) -> Result<ZoneProxy<'static>> {
        Ok(ZoneProxy::builder(&self.connection)
            .destination(FIREWALLD)
            .path(FIREWALLD_PATH)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await?)
    }

    /// A method the user asked for: marked as allowed to interact, so the
    /// polkit agent may ask for the password.
    async fn interactive(&self, method: &'static str) -> Result<()> {
        let proxy = self.main().await?;
        proxy
            .inner()
            .call_with_flags::<_, _, ()>(
                method,
                zbus::proxy::MethodFlags::ALLOW_INTERACTIVE_AUTH,
                &(),
            )
            .await
            .map_err(Error::from_call)?;
        Ok(())
    }
}

impl FirewallBackend for FirewallD {
    async fn default_zone(&self) -> Result<String> {
        self.main()
            .await?
            .get_default_zone()
            .await
            .map_err(Error::from_call)
    }

    async fn active_zones(&self) -> Result<HashMap<String, ActiveZone>> {
        let zones = self
            .zone()
            .await?
            .get_active_zones()
            .await
            .map_err(Error::from_call)?;
        Ok(zones
            .into_iter()
            .map(|(name, mut details)| {
                let zone = ActiveZone {
                    interfaces: details.remove("interfaces").unwrap_or_default(),
                    sources: details.remove("sources").unwrap_or_default(),
                };
                (name, zone)
            })
            .collect())
    }

    async fn zone_of_interface(&self, interface: &str) -> Result<Option<String>> {
        let zone = self
            .zone()
            .await?
            .get_zone_of_interface(interface)
            .await
            .map_err(Error::from_call)?;
        Ok(Some(zone).filter(|z| !z.is_empty()))
    }

    async fn query_panic(&self) -> Result<bool> {
        self.main()
            .await?
            .query_panic_mode()
            .await
            .map_err(Error::from_call)
    }

    async fn zone_services(&self, zone: &str) -> Result<Vec<String>> {
        self.zone()
            .await?
            .get_services(zone)
            .await
            .map_err(Error::from_call)
    }

    async fn authorize_all(&self) -> Result<()> {
        self.interactive("authorizeAll").await
    }

    async fn enable_panic(&self) -> Result<()> {
        self.interactive("enablePanicMode").await
    }

    async fn disable_panic(&self) -> Result<()> {
        self.interactive("disablePanicMode").await
    }

    async fn events(&self) -> Result<EventStream<FirewallEvent>> {
        let signals = service_signals(&self.connection, FIREWALLD).await?;
        Ok(signals
            .map(|member| FirewallEvent::from_member(&member))
            .boxed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_from_signals() {
        assert_eq!(
            FirewallEvent::from_member("PanicModeEnabled"),
            FirewallEvent::PanicChanged
        );
        assert_eq!(
            FirewallEvent::from_member("PanicModeDisabled"),
            FirewallEvent::PanicChanged
        );
        assert_eq!(
            FirewallEvent::from_member("Reloaded"),
            FirewallEvent::Reloaded
        );
        assert_eq!(
            FirewallEvent::from_member("NameOwnerChanged"),
            FirewallEvent::ServiceRestarted
        );
        assert_eq!(
            FirewallEvent::from_member("ZoneOfInterfaceChanged"),
            FirewallEvent::ZonesChanged
        );
        assert_eq!(
            FirewallEvent::from_member("ServiceAdded"),
            FirewallEvent::ZonesChanged
        );
    }
}
