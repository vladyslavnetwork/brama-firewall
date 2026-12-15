// SPDX-License-Identifier: GPL-3.0-or-later
//! What a reload of firewalld takes away: everything in the runtime
//! configuration that the permanent one does not have (docs/recon.md §9.1).
//! Changing LogDenied reloads firewalld, so these are listed first.
//!
//! Settings are compared key by key without knowing them, so a key
//! firewalld adds later is not missed.

use std::collections::{BTreeMap, HashMap};

/// A value of zone or policy settings, as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingValue {
    /// Lists: services, ports («8080/tcp»), sources, rich rules …
    Items(Vec<String>),
    /// Everything else: «true», «default», «-15000».
    Value(String),
}

pub type Settings = BTreeMap<String, SettingValue>;

/// Keys that cannot change at runtime or say nothing about traffic.
const IGNORED: &[&str] = &["short", "description", "version", "interfaces"];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleOwner {
    Zone(String),
    Policy(String),
}

/// One thing a reload removes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RuntimeOnly {
    pub owner: RuleOwner,
    /// firewalld's key: `services`, `ports`, `rules_str`, `masquerade` …
    pub key: String,
    /// The item, or for a single value, the runtime value.
    pub item: String,
    /// For a single value: what the permanent configuration has instead.
    pub permanent: Option<String>,
}

/// Items and values of `runtime` that `permanent` lacks.
pub fn runtime_only(
    owner: &RuleOwner,
    runtime: &Settings,
    permanent: &Settings,
) -> Vec<RuntimeOnly> {
    let mut lost = Vec::new();
    for (key, value) in runtime {
        if IGNORED.contains(&key.as_str()) {
            continue;
        }
        let entry = |item: &str, permanent: Option<String>| RuntimeOnly {
            owner: owner.clone(),
            key: key.clone(),
            item: item.to_owned(),
            permanent,
        };
        match (value, permanent.get(key)) {
            (SettingValue::Items(items), Some(SettingValue::Items(kept))) => lost.extend(
                items
                    .iter()
                    .filter(|item| !kept.contains(item))
                    .map(|item| entry(item, None)),
            ),
            (SettingValue::Items(items), _) => {
                lost.extend(items.iter().map(|item| entry(item, None)));
            }
            (SettingValue::Value(value), Some(SettingValue::Value(kept))) if value == kept => {}
            (SettingValue::Value(value), kept) => {
                let kept = match kept {
                    Some(SettingValue::Value(kept)) => Some(kept.clone()),
                    Some(SettingValue::Items(items)) => Some(items.join(", ")),
                    None => None,
                };
                // A default that firewalld leaves out of one layer only.
                if kept.is_none() && is_default(value) {
                    continue;
                }
                lost.push(entry(value, kept));
            }
        }
    }
    lost
}

fn is_default(value: &str) -> bool {
    matches!(value, "false" | "0" | "" | "default")
}

/// Interfaces that leave `zone` on a reload. An interface stays when the
/// permanent zone has it, or when NetworkManager puts it there: its
/// connection's zone, or the default zone when that is empty
/// (`nm_zones`: interface → the zone NetworkManager sets).
pub fn lost_interfaces(
    zone: &str,
    runtime: &[String],
    permanent: &[String],
    nm_zones: &HashMap<String, String>,
) -> Vec<RuntimeOnly> {
    runtime
        .iter()
        .filter(|interface| !permanent.contains(interface))
        .filter(|interface| nm_zones.get(*interface).is_none_or(|z| z != zone))
        .map(|interface| RuntimeOnly {
            owner: RuleOwner::Zone(zone.to_owned()),
            key: "interfaces".to_owned(),
            item: interface.clone(),
            permanent: nm_zones.get(interface).cloned(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn items(list: &[&str]) -> SettingValue {
        SettingValue::Items(list.iter().map(|s| s.to_string()).collect())
    }

    fn value(v: &str) -> SettingValue {
        SettingValue::Value(v.to_owned())
    }

    fn public() -> RuleOwner {
        RuleOwner::Zone("public".into())
    }

    #[test]
    fn nothing_when_the_layers_agree() {
        let settings = Settings::from([
            ("services".into(), items(&["ssh", "dhcpv6-client"])),
            ("target".into(), value("default")),
            ("forward".into(), value("true")),
        ]);
        assert!(runtime_only(&public(), &settings, &settings).is_empty());
    }

    #[test]
    fn runtime_items_and_values() {
        let permanent = Settings::from([
            ("services".into(), items(&["ssh"])),
            ("masquerade".into(), value("false")),
            ("short".into(), value("Public")),
        ]);
        let runtime = Settings::from([
            ("services".into(), items(&["ssh", "http"])),
            ("ports".into(), items(&["7777/tcp"])),
            ("masquerade".into(), value("true")),
            ("short".into(), value("Public!")),
            ("icmp_block_inversion".into(), value("false")),
            ("interfaces".into(), items(&["enp5s0"])),
        ]);
        let lost = runtime_only(&public(), &runtime, &permanent);
        let seen: Vec<(&str, &str, Option<&str>)> = lost
            .iter()
            .map(|l| (l.key.as_str(), l.item.as_str(), l.permanent.as_deref()))
            .collect();
        assert_eq!(
            seen,
            [
                ("masquerade", "true", Some("false")),
                ("ports", "7777/tcp", None),
                ("services", "http", None),
            ]
        );
    }

    #[test]
    fn policies_too() {
        let owner = RuleOwner::Policy("allow-host-ipv6".into());
        let runtime = Settings::from([("rich_rules".into(), items(&["rule a", "rule b"]))]);
        let permanent = Settings::from([("rich_rules".into(), items(&["rule a"]))]);
        let lost = runtime_only(&owner, &runtime, &permanent);
        assert_eq!(lost.len(), 1);
        assert_eq!(
            (lost[0].owner.clone(), lost[0].item.as_str()),
            (owner, "rule b")
        );
    }

    #[test]
    fn interfaces() {
        let nm = HashMap::from([
            ("enp5s0".to_owned(), "public".to_owned()),
            ("wlan0".to_owned(), "home".to_owned()),
        ]);
        let runtime: Vec<String> = ["enp5s0", "wlan0", "dummy7", "lxdbr0"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let permanent = vec!["lxdbr0".to_owned()];
        let lost = lost_interfaces("public", &runtime, &permanent, &nm);
        let names: Vec<(&str, Option<&str>)> = lost
            .iter()
            .map(|l| (l.item.as_str(), l.permanent.as_deref()))
            .collect();
        // enp5s0 comes back through NetworkManager, lxdbr0 from the
        // permanent zone; wlan0 goes back to «home», dummy7 to nothing.
        assert_eq!(names, [("wlan0", Some("home")), ("dummy7", None)]);
    }
}
