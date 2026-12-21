// SPDX-License-Identifier: GPL-3.0-or-later
//! systemd: whether a unit is active. Reading unit states needs no
//! privileges and never asks for a password.

use std::future::Future;

use crate::Result;
use crate::proxies::systemd_manager::ManagerProxy;

const SYSTEMD: &str = "org.freedesktop.systemd1";
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const UNIT_INTERFACE: &str = "org.freedesktop.systemd1.Unit";
const NO_SUCH_UNIT: &str = "org.freedesktop.systemd1.NoSuchUnit";

pub trait SystemdBackend {
    /// Whether `unit` is active. A unit systemd has not loaded (not
    /// installed, or disabled and never started) is not active.
    fn unit_active(&self, unit: &str) -> impl Future<Output = Result<bool>>;

    /// What the unit says it is, in English; `None` when it says nothing or
    /// is not loaded.
    fn unit_description(&self, unit: &str) -> impl Future<Output = Result<Option<String>>>;
}

/// systemd on the system bus.
#[derive(Debug, Clone)]
pub struct Systemd {
    connection: zbus::Connection,
}

impl Systemd {
    pub fn new(connection: zbus::Connection) -> Self {
        Self { connection }
    }

    /// `None` when the unit is not loaded.
    async fn unit(&self, unit: &str) -> Result<Option<zbus::Proxy<'static>>> {
        // The generated proxy assumes a service named after the interface,
        // so the destination and path are given explicitly.
        let manager = ManagerProxy::builder(&self.connection)
            .destination(SYSTEMD)
            .path(SYSTEMD_PATH)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await?;
        let path = match manager.get_unit(unit).await {
            Ok(path) => path,
            Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == NO_SUCH_UNIT => {
                return Ok(None);
            }
            Err(err) => return Err(err.into()),
        };
        let unit = zbus::proxy::Builder::<zbus::Proxy<'_>>::new(&self.connection)
            .destination(SYSTEMD)
            .path(path)
            .interface(UNIT_INTERFACE)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await?;
        Ok(Some(unit))
    }
}

impl SystemdBackend for Systemd {
    async fn unit_active(&self, unit: &str) -> Result<bool> {
        let Some(unit) = self.unit(unit).await? else {
            return Ok(false);
        };
        let state: String = unit.get_property("ActiveState").await?;
        Ok(state == "active")
    }

    async fn unit_description(&self, unit: &str) -> Result<Option<String>> {
        let Some(proxy) = self.unit(unit).await? else {
            return Ok(None);
        };
        let description: String = proxy.get_property("Description").await?;
        // systemd repeats the name of a unit without a description.
        Ok(Some(description).filter(|d| !d.is_empty() && d != unit))
    }
}
