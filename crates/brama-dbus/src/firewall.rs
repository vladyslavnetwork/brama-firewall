// SPDX-License-Identifier: GPL-3.0-or-later
//! firewalld backend.
//!
//! Methods are grouped by the polkit action firewalld requires
//! (docs/recon.md §2.2). Only `info` methods may be called automatically;
//! `config.info` and `config` reads only after a non-interactive check
//! allowed them. Changes are user actions: firewalld always asks polkit
//! interactively, so they may show the system password dialog.

use std::collections::HashMap;
use std::future::Future;

use brama_core::{
    ForwardPort, Layer, NewService, Port, SettingValue, Settings, ZoneAction, ZoneChange, ZoneItem,
    ZoneRules, ZoneTarget,
};
use futures_util::StreamExt;
use zbus::{OwnedVariant, Variant};

use crate::proxies::firewalld::{
    FirewallD1Proxy, policyProxy as PolicyProxy, zoneProxy as ZoneProxy,
};
use crate::proxies::firewalld_config::configProxy as ConfigProxy;
use crate::proxies::firewalld_config_policy::policyProxy as ConfigPolicyProxy;
use crate::proxies::firewalld_config_service::serviceProxy as ConfigServiceProxy;
use crate::proxies::firewalld_config_zone::zoneProxy as ConfigZoneProxy;
use crate::signals::service_signals;
use crate::{Error, EventStream, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallEvent {
    PanicChanged,
    Reloaded,
    LogDeniedChanged,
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
            "LogDeniedChanged" => Self::LogDeniedChanged,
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

    /// Names of all zones.
    fn zones(&self) -> impl Future<Output = Result<Vec<String>>>;
    /// Names of all services firewalld knows.
    fn service_names(&self) -> impl Future<Output = Result<Vec<String>>>;

    // `config.info`: only after a non-interactive check allowed it.
    fn zone_rules_runtime(&self, zone: &str) -> impl Future<Output = Result<ZoneRules>>;
    fn service_info(&self, service: &str) -> impl Future<Output = Result<ServiceInfo>>;

    /// LogDenied: `off`, `unicast`, `broadcast`, `multicast` or `all`.
    fn log_denied(&self) -> impl Future<Output = Result<String>>;

    // `config`: reading only at the Unlocked level.
    fn zone_rules_permanent(&self, zone: &str) -> impl Future<Output = Result<ZoneRules>>;
    /// A zone's settings as text, for comparing the layers.
    fn zone_settings(&self, zone: &str, layer: Layer) -> impl Future<Output = Result<Settings>>;
    fn policies(&self) -> impl Future<Output = Result<Vec<String>>>;
    fn policy_settings(&self, policy: &str, layer: Layer)
    -> impl Future<Output = Result<Settings>>;

    // User actions; may show the password dialog.
    fn authorize_all(&self) -> impl Future<Output = Result<()>>;
    fn enable_panic(&self) -> impl Future<Output = Result<()>>;
    fn disable_panic(&self) -> impl Future<Output = Result<()>>;
    /// Sets LogDenied. firewalld reloads: runtime-only rules are lost
    /// (docs/recon.md §9.1).
    fn set_log_denied(&self, value: &str) -> impl Future<Output = Result<()>>;
    /// One change of a zone's runtime or permanent configuration.
    fn apply_change(&self, zone: &str, change: &ZoneChange) -> impl Future<Output = Result<()>>;

    /// Adds a service to the permanent configuration only; firewalld lets a
    /// zone use it after a reload (docs/recon.md §14.6).
    fn add_service(&self, service: &NewService) -> impl Future<Output = Result<()>>;
    /// Deletes a service from the permanent configuration.
    fn remove_service(&self, name: &str) -> impl Future<Output = Result<()>>;
    /// Services that do not come with firewalld. Reads `config`: only at
    /// the Unlocked level.
    fn own_service_names(&self) -> impl Future<Output = Result<Vec<String>>>;
    /// Loads the permanent configuration; runtime-only rules are lost.
    fn reload(&self) -> impl Future<Output = Result<()>>;

    fn events(&self) -> impl Future<Output = Result<EventStream<FirewallEvent>>>;
}

/// A service as offered in «Add Service».
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInfo {
    pub name: String,
    /// firewalld's short description; `None` when not read.
    pub short: Option<String>,
    pub description: Option<String>,
    pub ports: Vec<Port>,
    /// Whole protocols the service allows.
    pub protocols: Vec<String>,
}

impl ServiceInfo {
    fn name_only(name: String) -> Self {
        Self {
            name,
            short: None,
            description: None,
            ports: Vec::new(),
            protocols: Vec::new(),
        }
    }
}

/// All services, with their descriptions and ports only when `details`
/// (`config.info`) is allowed; the names alone need no password.
pub async fn available_services<F: FirewallBackend>(
    firewall: &F,
    details: bool,
) -> Result<Vec<ServiceInfo>> {
    let mut names = firewall.service_names().await?;
    names.sort();
    if !details {
        return Ok(names.into_iter().map(ServiceInfo::name_only).collect());
    }
    let infos =
        futures_util::future::join_all(names.iter().map(|n| firewall.service_info(n))).await;
    names
        .into_iter()
        .zip(infos)
        .map(|(name, info)| match info {
            Ok(info) => Ok(info),
            // A service removed meanwhile.
            Err(Error::Firewall { code, .. }) if code == "INVALID_SERVICE" => {
                Ok(ServiceInfo::name_only(name))
            }
            Err(err) => Err(err),
        })
        .collect()
}

/// A part of a user action that firewalld refused.
#[derive(Debug)]
pub struct ChangeFailure {
    pub layer: Layer,
    pub error: Error,
}

/// Carries out a user action, runtime before permanent. Both parts are
/// tried even when one fails, so the two layers are never rolled back by
/// guess; the caller re-reads and shows the real state. A part already in
/// the wanted state counts as done. After a refused or cancelled password
/// nothing more is tried.
pub async fn apply_action<F: FirewallBackend>(
    firewall: &F,
    zone: &str,
    action: &ZoneAction,
) -> Vec<ChangeFailure> {
    let mut failures = Vec::new();
    for change in action.changes() {
        match firewall.apply_change(zone, &change).await {
            Ok(()) => {}
            Err(Error::Firewall { code, .. })
                if code == "ALREADY_ENABLED" || code == "NOT_ENABLED" => {}
            Err(error) => {
                let stop = matches!(error, Error::Cancelled | Error::NotAuthorized(_));
                failures.push(ChangeFailure {
                    layer: change.layer,
                    error,
                });
                if stop {
                    break;
                }
            }
        }
    }
    failures
}

const FIREWALLD: &str = "org.fedoraproject.FirewallD1";
const FIREWALLD_PATH: &str = "/org/fedoraproject/FirewallD1";
const CONFIG_PATH: &str = "/org/fedoraproject/FirewallD1/config";
const ZONE: &str = "org.fedoraproject.FirewallD1.zone";
const CONFIG: &str = "org.fedoraproject.FirewallD1.config";
const CONFIG_SERVICE: &str = "org.fedoraproject.FirewallD1.config.service";
const CONFIG_ZONE: &str = "org.fedoraproject.FirewallD1.config.zone";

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
        self.call_interactive::<_, ()>(FIREWALLD_PATH, FIREWALLD, method, &())
            .await
            .map(drop)
    }

    async fn call_interactive<B, R>(
        &self,
        path: &str,
        interface: &'static str,
        method: &'static str,
        body: &B,
    ) -> Result<Option<R>>
    where
        B: zbus::export::serde::ser::Serialize + zbus::DynamicType,
        R: for<'d> zbus::wire::DynamicDeserialize<'d>,
    {
        let proxy =
            zbus::Proxy::new(&self.connection, FIREWALLD, path.to_owned(), interface).await?;
        proxy
            .call_with_flags(
                method,
                zbus::proxy::MethodFlags::ALLOW_INTERACTIVE_AUTH,
                body,
            )
            .await
            .map_err(Error::from_call)
    }

    async fn policy(&self) -> Result<PolicyProxy<'static>> {
        Ok(PolicyProxy::builder(&self.connection)
            .destination(FIREWALLD)
            .path(FIREWALLD_PATH)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await?)
    }

    async fn config(&self) -> Result<ConfigProxy<'static>> {
        Ok(ConfigProxy::builder(&self.connection)
            .destination(FIREWALLD)
            .path(CONFIG_PATH)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await?)
    }

    /// Path of the permanent zone object; a `config` method.
    async fn config_zone_path(&self, zone: &str, interactive: bool) -> Result<String> {
        let path: zbus::OwnedObjectPath = if interactive {
            self.call_interactive(CONFIG_PATH, CONFIG, "getZoneByName", &(zone,))
                .await?
                .ok_or_else(|| invalid("getZoneByName returned nothing"))?
        } else {
            self.config()
                .await?
                .get_zone_by_name(zone)
                .await
                .map_err(Error::from_call)?
        };
        Ok(path.as_str().to_owned())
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

    async fn zones(&self) -> Result<Vec<String>> {
        self.zone()
            .await?
            .get_zones()
            .await
            .map_err(Error::from_call)
    }

    async fn service_names(&self) -> Result<Vec<String>> {
        self.main()
            .await?
            .list_services()
            .await
            .map_err(Error::from_call)
    }

    async fn zone_rules_runtime(&self, zone: &str) -> Result<ZoneRules> {
        let settings = self
            .zone()
            .await?
            .get_zone_settings2(zone)
            .await
            .map_err(Error::from_call)?;
        rules_from_settings(settings)
    }

    async fn service_info(&self, service: &str) -> Result<ServiceInfo> {
        let settings = self
            .main()
            .await?
            .get_service_settings2(service)
            .await
            .map_err(Error::from_call)?;
        service_from_settings(service, settings)
    }

    async fn zone_rules_permanent(&self, zone: &str) -> Result<ZoneRules> {
        let path = self.config_zone_path(zone, false).await?;
        let settings = ConfigZoneProxy::builder(&self.connection)
            .destination(FIREWALLD)
            .path(path)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await?
            .get_settings2()
            .await
            .map_err(Error::from_call)?;
        rules_from_settings(settings)
    }

    async fn apply_change(&self, zone: &str, change: &ZoneChange) -> Result<()> {
        let timeout =
            i32::try_from(change.timeout.unwrap_or(0)).map_err(|_| invalid("timeout too large"))?;
        match change.layer {
            Layer::Runtime => {
                let call = match (&change.item, change.enable) {
                    (ZoneItem::Service(service), true) => {
                        self.call_interactive::<_, String>(
                            FIREWALLD_PATH,
                            ZONE,
                            "addService",
                            &(zone, service.as_str(), timeout),
                        )
                        .await
                    }
                    (ZoneItem::Service(service), false) => {
                        self.call_interactive::<_, String>(
                            FIREWALLD_PATH,
                            ZONE,
                            "removeService",
                            &(zone, service.as_str()),
                        )
                        .await
                    }
                    (ZoneItem::Port(port), true) => {
                        self.call_interactive::<_, String>(
                            FIREWALLD_PATH,
                            ZONE,
                            "addPort",
                            &(zone, port.port_string(), port.protocol.as_str(), timeout),
                        )
                        .await
                    }
                    (ZoneItem::Port(port), false) => {
                        self.call_interactive::<_, String>(
                            FIREWALLD_PATH,
                            ZONE,
                            "removePort",
                            &(zone, port.port_string(), port.protocol.as_str()),
                        )
                        .await
                    }
                    (ZoneItem::Rule(rule), true) => {
                        self.call_interactive::<_, String>(
                            FIREWALLD_PATH,
                            ZONE,
                            "addRichRule",
                            &(zone, rule.to_string(), timeout),
                        )
                        .await
                    }
                    (ZoneItem::Rule(rule), false) => {
                        self.call_interactive::<_, String>(
                            FIREWALLD_PATH,
                            ZONE,
                            "removeRichRule",
                            &(zone, rule.to_string()),
                        )
                        .await
                    }
                };
                call.map(drop)
            }
            Layer::Permanent => {
                let path = self.config_zone_path(zone, true).await?;
                let call = match (&change.item, change.enable) {
                    (ZoneItem::Service(service), enable) => {
                        let method = if enable {
                            "addService"
                        } else {
                            "removeService"
                        };
                        self.call_interactive::<_, ()>(
                            &path,
                            CONFIG_ZONE,
                            method,
                            &(service.as_str(),),
                        )
                        .await
                    }
                    (ZoneItem::Port(port), enable) => {
                        let method = if enable { "addPort" } else { "removePort" };
                        self.call_interactive::<_, ()>(
                            &path,
                            CONFIG_ZONE,
                            method,
                            &(port.port_string(), port.protocol.as_str()),
                        )
                        .await
                    }
                    (ZoneItem::Rule(rule), enable) => {
                        let method = if enable {
                            "addRichRule"
                        } else {
                            "removeRichRule"
                        };
                        self.call_interactive::<_, ()>(
                            &path,
                            CONFIG_ZONE,
                            method,
                            &(rule.to_string(),),
                        )
                        .await
                    }
                };
                call.map(drop)
            }
        }
    }

    async fn log_denied(&self) -> Result<String> {
        self.main()
            .await?
            .get_log_denied()
            .await
            .map_err(Error::from_call)
    }

    async fn zone_settings(&self, zone: &str, layer: Layer) -> Result<Settings> {
        let settings = match layer {
            Layer::Runtime => self
                .zone()
                .await?
                .get_zone_settings2(zone)
                .await
                .map_err(Error::from_call)?,
            Layer::Permanent => {
                let path = self.config_zone_path(zone, false).await?;
                ConfigZoneProxy::builder(&self.connection)
                    .destination(FIREWALLD)
                    .path(path)
                    .cache_properties(zbus::proxy::CacheProperties::No)
                    .build()
                    .await?
                    .get_settings2()
                    .await
                    .map_err(Error::from_call)?
            }
        };
        Ok(settings_text(&settings))
    }

    async fn policies(&self) -> Result<Vec<String>> {
        self.policy()
            .await?
            .get_policies()
            .await
            .map_err(Error::from_call)
    }

    async fn policy_settings(&self, policy: &str, layer: Layer) -> Result<Settings> {
        let settings = match layer {
            Layer::Runtime => self
                .policy()
                .await?
                .get_policy_settings(policy)
                .await
                .map_err(Error::from_call)?,
            Layer::Permanent => {
                let path: zbus::OwnedObjectPath = self
                    .config()
                    .await?
                    .get_policy_by_name(policy)
                    .await
                    .map_err(Error::from_call)?;
                ConfigPolicyProxy::builder(&self.connection)
                    .destination(FIREWALLD)
                    .path(path)
                    .cache_properties(zbus::proxy::CacheProperties::No)
                    .build()
                    .await?
                    .get_settings()
                    .await
                    .map_err(Error::from_call)?
            }
        };
        Ok(settings_text(&settings))
    }

    async fn set_log_denied(&self, value: &str) -> Result<()> {
        self.call_interactive::<_, ()>(FIREWALLD_PATH, FIREWALLD, "setLogDenied", &(value,))
            .await
            .map(drop)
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

    async fn add_service(&self, service: &NewService) -> Result<()> {
        let ports: Vec<(String, &str)> = service
            .ports
            .iter()
            .map(|p| (p.port_string(), p.protocol.as_str()))
            .collect();
        let settings: HashMap<&str, Variant<'_>> = HashMap::from([
            ("short", service.short.as_str().into()),
            ("description", service.description.as_str().into()),
            ("ports", ports.into()),
        ]);
        self.call_interactive::<_, zbus::OwnedObjectPath>(
            CONFIG_PATH,
            CONFIG,
            "addService2",
            &(service.name.as_str(), settings),
        )
        .await
        .map(drop)
    }

    async fn remove_service(&self, name: &str) -> Result<()> {
        let path: zbus::OwnedObjectPath = self
            .call_interactive(CONFIG_PATH, CONFIG, "getServiceByName", &(name,))
            .await?
            .ok_or_else(|| invalid("getServiceByName returned nothing"))?;
        self.call_interactive::<_, ()>(path.as_str(), CONFIG_SERVICE, "remove", &())
            .await
            .map(drop)
    }

    async fn own_service_names(&self) -> Result<Vec<String>> {
        let paths = self
            .config()
            .await?
            .list_services()
            .await
            .map_err(Error::from_call)?;
        let own = futures_util::future::try_join_all(paths.into_iter().map(|path| async move {
            let service = ConfigServiceProxy::builder(&self.connection)
                .destination(FIREWALLD)
                .path(path)
                .cache_properties(zbus::proxy::CacheProperties::No)
                .build()
                .await?;
            if service.builtin().await.map_err(Error::from_call)? {
                return Ok(None);
            }
            let name = service.name().await.map_err(Error::from_call)?;
            Ok::<_, Error>(Some(name))
        }))
        .await?;
        Ok(own.into_iter().flatten().collect())
    }

    async fn reload(&self) -> Result<()> {
        self.interactive("reload").await
    }

    async fn events(&self) -> Result<EventStream<FirewallEvent>> {
        let signals = service_signals(&self.connection, FIREWALLD).await?;
        Ok(signals
            .map(|member| FirewallEvent::from_member(&member))
            .boxed())
    }
}

fn invalid(detail: impl Into<String>) -> Error {
    Error::InvalidData {
        service: FIREWALLD,
        detail: detail.into(),
    }
}

/// Zone or policy settings as text: lists item by item, the rest as one
/// value. Forward ports read «80/tcp → 10.0.0.2:8080».
fn settings_text(settings: &HashMap<String, OwnedVariant>) -> Settings {
    settings
        .iter()
        .map(|(key, value)| {
            let value = match &**value {
                Variant::Array(array) => SettingValue::Items(
                    array
                        .inner()
                        .iter()
                        .map(|item| match key.as_str() {
                            "forward_ports" => forward_port_text(item),
                            _ => text(item),
                        })
                        .collect(),
                ),
                other => SettingValue::Value(text(other)),
            };
            (key.clone(), value)
        })
        .collect()
}

fn text(value: &Variant<'_>) -> String {
    match value {
        Variant::Str(s) => s.as_str().to_owned(),
        Variant::Bool(b) => b.to_string(),
        Variant::U8(n) => n.to_string(),
        Variant::I16(n) => n.to_string(),
        Variant::U16(n) => n.to_string(),
        Variant::I32(n) => n.to_string(),
        Variant::U32(n) => n.to_string(),
        Variant::I64(n) => n.to_string(),
        Variant::U64(n) => n.to_string(),
        Variant::F64(n) => n.to_string(),
        Variant::ObjectPath(path) => path.as_str().to_owned(),
        Variant::Variant(inner) => text(inner),
        // («8080», «tcp») → «8080/tcp»
        Variant::Structure(structure) => structure
            .fields()
            .iter()
            .map(text)
            .filter(|t| !t.is_empty())
            .collect::<Vec<_>>()
            .join("/"),
        Variant::Array(array) => array
            .inner()
            .iter()
            .map(text)
            .collect::<Vec<_>>()
            .join(", "),
        _ => String::new(),
    }
}

fn forward_port_text(item: &Variant<'_>) -> String {
    let Variant::Structure(structure) = item else {
        return text(item);
    };
    match structure.fields() {
        [port, protocol, to_port, to_address] => {
            let to_port = text(to_port);
            let to_address = text(to_address);
            let to = match (to_address.is_empty(), to_port.is_empty()) {
                (true, _) => to_port,
                (false, true) => to_address,
                (false, false) => format!("{to_address}:{to_port}"),
            };
            format!("{}/{} → {to}", text(port), text(protocol))
        }
        _ => text(item),
    }
}

/// Removes `key` from firewalld's settings; firewalld leaves out keys whose
/// value is empty or the default.
fn take<T>(settings: &mut HashMap<String, OwnedVariant>, key: &str) -> Result<Option<T>>
where
    T: TryFrom<OwnedVariant, Error = zbus::Error>,
{
    settings
        .remove(key)
        .map(|value| T::try_from(value).map_err(|err| invalid(format!("{key}: {err}"))))
        .transpose()
}

fn ports(list: Vec<(String, String)>) -> Result<Vec<Port>> {
    list.iter()
        .map(|(port, protocol)| {
            Port::from_firewalld(port, protocol)
                .map_err(|err| invalid(format!("port {port}/{protocol}: {err}")))
        })
        .collect()
}

/// Zone settings of `getZoneSettings2` and `config.zone.getSettings2`.
fn rules_from_settings(mut settings: HashMap<String, OwnedVariant>) -> Result<ZoneRules> {
    let target: Option<String> = take(&mut settings, "target")?;
    let target = match target {
        Some(target) => ZoneTarget::from_firewalld(&target)
            .ok_or_else(|| invalid(format!("unknown zone target {target}")))?,
        None => ZoneTarget::Default,
    };
    let forward_ports: Vec<(String, String, String, String)> =
        take(&mut settings, "forward_ports")?.unwrap_or_default();
    Ok(ZoneRules {
        short: take(&mut settings, "short")?.unwrap_or_default(),
        description: take(&mut settings, "description")?.unwrap_or_default(),
        target,
        services: take(&mut settings, "services")?.unwrap_or_default(),
        ports: ports(take(&mut settings, "ports")?.unwrap_or_default())?,
        protocols: take(&mut settings, "protocols")?.unwrap_or_default(),
        rich_rules: take(&mut settings, "rules_str")?.unwrap_or_default(),
        forward_ports: forward_ports
            .into_iter()
            .map(|(port, protocol, to_port, to_address)| ForwardPort {
                port,
                protocol,
                to_port,
                to_address,
            })
            .collect(),
        masquerade: take(&mut settings, "masquerade")?.unwrap_or_default(),
        sources: take(&mut settings, "sources")?.unwrap_or_default(),
        icmp_blocks: take(&mut settings, "icmp_blocks")?.unwrap_or_default(),
    })
}

fn service_from_settings(
    name: &str,
    mut settings: HashMap<String, OwnedVariant>,
) -> Result<ServiceInfo> {
    Ok(ServiceInfo {
        name: name.to_owned(),
        short: take(&mut settings, "short")?,
        description: take(&mut settings, "description")?,
        ports: ports(take(&mut settings, "ports")?.unwrap_or_default())?,
        protocols: take(&mut settings, "protocols")?.unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use brama_core::Protocol;
    use zbus::Variant;

    fn settings(entries: Vec<(&str, Variant<'static>)>) -> HashMap<String, OwnedVariant> {
        entries
            .into_iter()
            .map(|(key, value)| {
                (
                    key.to_owned(),
                    OwnedVariant::try_from(value).expect("plain value converts"),
                )
            })
            .collect()
    }

    #[test]
    fn zone_settings() {
        let public = rules_from_settings(settings(vec![
            ("short", Variant::from("Public")),
            ("target", Variant::from("default")),
            ("services", Variant::from(vec!["ssh", "dhcpv6-client"])),
            (
                "ports",
                Variant::from(vec![("8080", "tcp"), ("6000-6010", "udp")]),
            ),
            ("masquerade", Variant::from(false)),
            ("forward", Variant::from(true)),
            ("ingress_priority", Variant::from(0i32)),
        ]))
        .expect("parses");
        assert_eq!(public.short, "Public");
        assert_eq!(public.target, ZoneTarget::Default);
        assert_eq!(public.services, vec!["ssh", "dhcpv6-client"]);
        assert_eq!(public.ports.len(), 2);
        assert_eq!(public.ports[1].protocol, Protocol::Udp);
        assert_eq!(public.ports[1].port_string(), "6000-6010");
        assert!(!public.has_advanced());

        let trusted = rules_from_settings(settings(vec![("target", Variant::from("ACCEPT"))]))
            .expect("parses");
        assert_eq!(trusted.target, ZoneTarget::Accept);
        assert!(trusted.services.is_empty());

        let block = rules_from_settings(settings(vec![
            ("target", Variant::from("%%REJECT%%")),
            ("rules_str", Variant::from(vec!["rule family=ipv4 drop"])),
        ]))
        .expect("parses");
        assert_eq!(block.target, ZoneTarget::Reject);
        assert!(block.has_advanced());

        assert!(rules_from_settings(settings(vec![("target", Variant::from("WHAT"))])).is_err());
        assert!(rules_from_settings(settings(vec![("services", Variant::from(7u32))])).is_err());
        assert!(
            rules_from_settings(settings(vec![("ports", Variant::from(vec![("0", "tcp")]))]))
                .is_err()
        );
    }

    #[test]
    fn service_settings() {
        let samba = service_from_settings(
            "samba-client",
            settings(vec![
                ("short", Variant::from("Samba Client")),
                ("ports", Variant::from(vec![("138", "udp")])),
                ("includes", Variant::from(vec!["netbios-ns"])),
            ]),
        )
        .expect("parses");
        assert_eq!(samba.short.as_deref(), Some("Samba Client"));
        assert_eq!(samba.description, None);
        assert_eq!(samba.ports[0].to_string(), "138/udp");
    }

    mod actions {
        use super::*;
        use crate::mock::MockFirewall;
        use brama_core::{LayerState, Presence, ZoneView};
        use futures_executor::block_on;

        fn firewall() -> MockFirewall {
            let firewall = MockFirewall::default();
            firewall.set_services("public", &["ssh", "dhcpv6-client"]);
            firewall
        }

        fn view(firewall: &MockFirewall) -> ZoneView {
            let layers = firewall.zone_layers("public");
            ZoneView {
                runtime: layers.runtime,
                permanent: Some(layers.permanent),
            }
        }

        fn service(name: &str) -> ZoneItem {
            ZoneItem::Service(name.into())
        }

        #[test]
        fn disable_touches_both_layers() {
            let fw = firewall();
            let failures = block_on(apply_action(
                &fw,
                "public",
                &ZoneAction::Disable(service("dhcpv6-client")),
            ));
            assert!(failures.is_empty());
            assert_eq!(view(&fw).service("dhcpv6-client"), None);
            assert_eq!(fw.changes().len(), 2);
        }

        #[test]
        fn a_part_already_done_counts_as_done() {
            let fw = firewall();
            // Saved but not active: enabling adds it to runtime only.
            let mut layers = fw.zone_layers("public");
            layers.permanent.services.push("mdns".into());
            fw.set_zone("public", layers);
            let failures = block_on(apply_action(
                &fw,
                "public",
                &ZoneAction::Enable(service("mdns")),
            ));
            assert!(failures.is_empty(), "{failures:?}");
            assert_eq!(
                view(&fw).service("mdns"),
                Some(Presence::Known(LayerState::Both))
            );
        }

        #[test]
        fn failed_part_is_reported_and_not_rolled_back() {
            let fw = firewall();
            fw.fail_layer(Some(Layer::Permanent));
            let failures = block_on(apply_action(
                &fw,
                "public",
                &ZoneAction::Enable(service("http")),
            ));
            assert_eq!(failures.len(), 1);
            assert_eq!(failures[0].layer, Layer::Permanent);
            assert_eq!(
                view(&fw).service("http"),
                Some(Presence::Known(LayerState::RuntimeOnly)),
                "runtime part stays; the divergence is shown"
            );
        }

        #[test]
        fn cancelled_password_stops() {
            let fw = firewall();
            fw.cancel_password(true);
            let failures = block_on(apply_action(
                &fw,
                "public",
                &ZoneAction::Disable(service("ssh")),
            ));
            assert_eq!(failures.len(), 1, "permanent part is not tried");
            assert!(matches!(failures[0].error, Error::Cancelled));
            assert!(fw.changes().is_empty());
        }

        #[test]
        fn open_for_an_hour_is_runtime_only() {
            let fw = firewall();
            let port =
                ZoneItem::Port(Port::parse("8080", brama_core::Protocol::Tcp).expect("port"));
            let failures = block_on(apply_action(
                &fw,
                "public",
                &ZoneAction::OpenFor(port, 3600),
            ));
            assert!(failures.is_empty());
            let changes = fw.changes();
            assert_eq!(changes.len(), 1);
            assert_eq!(changes[0].1.layer, Layer::Runtime);
            assert_eq!(changes[0].1.timeout, Some(3600));
        }

        #[test]
        fn services_with_and_without_details() {
            let fw = firewall();
            fw.set_service_catalog(vec![
                ServiceInfo {
                    name: "ssh".into(),
                    short: Some("SSH".into()),
                    description: None,
                    ports: vec![Port::parse("22", brama_core::Protocol::Tcp).expect("port")],
                    protocols: Vec::new(),
                },
                ServiceInfo::name_only("http".into()),
            ]);
            let names = block_on(available_services(&fw, false)).expect("lists");
            assert_eq!(
                names.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
                ["http", "ssh"]
            );
            assert!(names.iter().all(|s| s.short.is_none()));
            assert_eq!(fw.config_info_calls(), 0, "names alone need no config.info");

            let details = block_on(available_services(&fw, true)).expect("lists");
            assert_eq!(details[1].short.as_deref(), Some("SSH"));
        }
    }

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
