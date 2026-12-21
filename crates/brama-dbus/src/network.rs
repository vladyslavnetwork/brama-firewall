// SPDX-License-Identifier: GPL-3.0-or-later
//! NetworkManager backend. NetworkManager is the source of truth for the zone
//! of a network (`connection.zone`); connections are identified by UUID only,
//! because object paths change after a reboot (docs/recon.md §3).

use std::collections::HashMap;
use std::future::Future;

use brama_core::{ConnectionKind, NetConnection};
use futures_util::StreamExt;

use crate::proxies::nm::NetworkManagerProxy;
use crate::proxies::nm_connection_active::ActiveProxy;
use crate::proxies::nm_device_wired::DeviceProxy;
use crate::proxies::nm_settings::SettingsProxy;
use crate::proxies::nm_settings_connection::ConnectionProxy;
use crate::signals::service_signals;
use crate::{Error, EventStream, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkEvent {
    /// Active connections, the primary connection or connection settings
    /// changed.
    Changed,
    /// NetworkManager started or stopped.
    ServiceRestarted,
}

pub trait NetworkBackend {
    /// NetworkManager's `PrimaryConnection`, without the effective zone
    /// (that comes from firewalld).
    fn primary_connection(&self) -> impl Future<Output = Result<Option<NetConnection>>>;
    /// All active connections, including the primary one.
    fn active_connections(&self) -> impl Future<Output = Result<Vec<NetConnection>>>;
    /// Writes `connection.zone` (empty = not chosen) to disk and applies it.
    fn set_zone(&self, uuid: &str, zone: &str) -> impl Future<Output = Result<()>>;
    fn events(&self) -> impl Future<Output = Result<EventStream<NetworkEvent>>>;
}

const NM: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const SETTINGS_PATH: &str = "/org/freedesktop/NetworkManager/Settings";
/// `NM_SETTINGS_UPDATE2_FLAG_TO_DISK`
const UPDATE2_TO_DISK: u32 = 0x1;
/// `NM_ACTIVATION_STATE_FLAG_EXTERNAL`: set up by someone else, NetworkManager
/// only shows it (docs/recon.md §10.2).
const ACTIVATION_STATE_FLAG_EXTERNAL: u32 = 0x80;
/// `NM_SETTINGS_CONNECTION_FLAG_EXTERNAL`
const SETTINGS_CONNECTION_FLAG_EXTERNAL: u32 = 0x8;
/// `NM_ACTIVE_CONNECTION_STATE_ACTIVATED`
const ACTIVE_CONNECTION_STATE_ACTIVATED: u32 = 2;

#[derive(Debug, Clone)]
pub struct NetworkManager {
    connection: zbus::Connection,
}

macro_rules! nm_proxy {
    ($self:expr, $proxy:ty, $path:expr) => {
        <$proxy>::builder(&$self.connection)
            .destination(NM)
            .path($path)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await
    };
}

impl NetworkManager {
    pub fn new(connection: zbus::Connection) -> Self {
        Self { connection }
    }

    async fn read_active(&self, path: zbus::OwnedObjectPath) -> Result<NetConnection> {
        let active: ActiveProxy<'_> = nm_proxy!(self, ActiveProxy<'_>, path)?;
        let uuid = active.uuid().await?;
        let name = active.id().await?;
        let kind = ConnectionKind::from_nm_type(&active.type_().await?);

        // The zone of a connection applies to the IP interface of its device.
        let mut interface = None;
        if let Some(device) = active.devices().await?.into_iter().next() {
            let device: DeviceProxy<'_> = nm_proxy!(self, DeviceProxy<'_>, device)?;
            let ip_interface = device.ip_interface().await?;
            interface = Some(if ip_interface.is_empty() {
                device.interface().await?
            } else {
                ip_interface
            })
            .filter(|i| !i.is_empty());
        }

        let settings: ConnectionProxy<'_> =
            nm_proxy!(self, ConnectionProxy<'_>, active.connection().await?)?;
        let values = settings.get_settings().await?;
        let configured_zone = zone_from_settings(&values)?;
        let external = active.state_flags().await? & ACTIVATION_STATE_FLAG_EXTERNAL != 0
            || settings.flags().await? & SETTINGS_CONNECTION_FLAG_EXTERNAL != 0;

        Ok(NetConnection {
            uuid,
            name,
            kind,
            interface,
            bridge: None,
            configured_zone,
            effective_zone: None,
            external,
            shared: is_shared(&values),
            activated: active.state().await? == ACTIVE_CONNECTION_STATE_ACTIVATED,
        })
    }

    async fn root(&self) -> Result<NetworkManagerProxy<'static>> {
        Ok(nm_proxy!(self, NetworkManagerProxy<'static>, NM_PATH)?)
    }
}

/// `connection.zone` from `GetSettings`; empty or missing = `None`.
fn zone_from_settings(
    settings: &HashMap<String, HashMap<String, zbus::OwnedVariant>>,
) -> Result<Option<String>> {
    let Some(zone) = settings.get("connection").and_then(|c| c.get("zone")) else {
        return Ok(None);
    };
    let zone: &str = zone.downcast_ref().map_err(|err| Error::InvalidData {
        service: "NetworkManager",
        detail: format!("connection.zone: {err}"),
    })?;
    Ok(Some(zone.to_owned()).filter(|z| !z.is_empty()))
}

/// `ipv4.method` or `ipv6.method` is `shared`: the connection shares this
/// computer's network out. A value of another type is not «shared».
fn is_shared(settings: &HashMap<String, HashMap<String, zbus::OwnedVariant>>) -> bool {
    ["ipv4", "ipv6"].iter().any(|group| {
        settings
            .get(*group)
            .and_then(|g| g.get("method"))
            .and_then(|method| <&str>::try_from(&**method).ok())
            == Some("shared")
    })
}

impl NetworkBackend for NetworkManager {
    async fn primary_connection(&self) -> Result<Option<NetConnection>> {
        let path = self.root().await?.primary_connection().await?;
        if path.as_str() == "/" {
            return Ok(None);
        }
        Ok(Some(self.read_active(path).await?))
    }

    async fn active_connections(&self) -> Result<Vec<NetConnection>> {
        let paths = self.root().await?.active_connections().await?;
        let mut connections = Vec::with_capacity(paths.len());
        for path in paths {
            // A connection may go away while we read it; skip it, the
            // resulting signal triggers another read.
            match self.read_active(path).await {
                Ok(connection) => connections.push(connection),
                Err(Error::DBus(zbus::Error::MethodError(..)))
                | Err(Error::Fdo(zbus::fdo::Error::UnknownObject(_))) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(connections)
    }

    async fn set_zone(&self, uuid: &str, zone: &str) -> Result<()> {
        let settings_root: SettingsProxy<'_> = nm_proxy!(self, SettingsProxy<'_>, SETTINGS_PATH)?;
        let path = settings_root
            .get_connection_by_uuid(uuid)
            .await
            .map_err(|_| Error::UnknownConnection(uuid.to_owned()))?;
        let connection: ConnectionProxy<'_> = nm_proxy!(self, ConnectionProxy<'_>, path)?;

        // Update2 replaces all settings: send back everything as read, with
        // only connection.zone changed.
        let current = connection.get_settings().await.map_err(Error::from_call)?;
        let zone = zbus::Variant::from(zone);
        let mut settings: HashMap<&str, HashMap<&str, &zbus::Variant<'_>>> = current
            .iter()
            .map(|(group, props)| {
                let props = props
                    .iter()
                    .map(|(key, value)| (key.as_str(), &**value))
                    .collect();
                (group.as_str(), props)
            })
            .collect();
        settings
            .entry("connection")
            .or_default()
            .insert("zone", &zone);

        connection
            .update2(settings, UPDATE2_TO_DISK, HashMap::new())
            .await
            .map_err(Error::from_call)?;
        Ok(())
    }

    async fn events(&self) -> Result<EventStream<NetworkEvent>> {
        let signals = service_signals(&self.connection, NM).await?;
        Ok(signals
            .filter_map(|member| async move {
                match member.as_str() {
                    "NameOwnerChanged" => Some(NetworkEvent::ServiceRestarted),
                    // Settings.Connection.Updated, connection added/removed,
                    // and property changes (primary/active connections,
                    // device and active connection state).
                    "Updated" | "NewConnection" | "ConnectionRemoved" | "PropertiesChanged"
                    | "StateChanged" => Some(NetworkEvent::Changed),
                    _ => None,
                }
            })
            .boxed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(
        zone: Option<zbus::Variant<'static>>,
    ) -> HashMap<String, HashMap<String, zbus::OwnedVariant>> {
        let mut connection = HashMap::new();
        connection.insert(
            "id".to_owned(),
            zbus::OwnedVariant::try_from(zbus::Variant::from("Wired connection 1"))
                .expect("plain string converts"),
        );
        if let Some(zone) = zone {
            connection.insert(
                "zone".to_owned(),
                zbus::OwnedVariant::try_from(zone).expect("plain value converts"),
            );
        }
        HashMap::from([("connection".to_owned(), connection)])
    }

    #[test]
    fn zone_from_connection_settings() {
        assert_eq!(zone_from_settings(&settings(None)).ok(), Some(None));
        assert_eq!(
            zone_from_settings(&settings(Some(zbus::Variant::from("")))).ok(),
            Some(None)
        );
        assert_eq!(
            zone_from_settings(&settings(Some(zbus::Variant::from("home")))).ok(),
            Some(Some("home".to_owned()))
        );
        assert!(zone_from_settings(&settings(Some(zbus::Variant::from(7u32)))).is_err());
        assert_eq!(zone_from_settings(&HashMap::new()).ok(), Some(None));
    }

    #[test]
    fn shared_connections() {
        let method = |group: &str, value: &str| {
            let mut settings = settings(None);
            settings.insert(
                group.to_owned(),
                HashMap::from([(
                    "method".to_owned(),
                    zbus::OwnedVariant::try_from(zbus::Variant::from(value))
                        .expect("plain string converts"),
                )]),
            );
            settings
        };
        assert!(is_shared(&method("ipv4", "shared")));
        assert!(is_shared(&method("ipv6", "shared")));
        assert!(!is_shared(&method("ipv4", "auto")));
        assert!(!is_shared(&settings(None)));
    }
}
