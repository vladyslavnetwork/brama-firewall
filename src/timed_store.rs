// SPDX-License-Identifier: GPL-3.0-or-later
//! The rules Brama opened «for 1 hour», kept in
//! `$XDG_STATE_HOME/brama-firewall/timed.json`, so the time they close is
//! known after a restart of Brama too. What firewalld applies decides; see
//! `brama_core::timed`.

use std::path::PathBuf;

use brama_core::{OwnRule, Port, Protocol, TimedRule, ZoneItem};
use gtk::glib;
use serde::{Deserialize, Serialize};

const FORMAT: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct File {
    version: u32,
    rules: Vec<Entry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    zone: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protocol: Option<String>,
    /// The rich rule of «allow only from…» or of a blocked address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rule: Option<String>,
    until: i64,
}

impl Entry {
    fn from_rule(rule: &TimedRule) -> Self {
        let mut entry = Self {
            zone: rule.zone.clone(),
            service: None,
            port: None,
            protocol: None,
            rule: None,
            until: rule.until,
        };
        match &rule.item {
            ZoneItem::Service(service) => entry.service = Some(service.clone()),
            ZoneItem::Port(port) => {
                entry.port = Some(port.port_string());
                entry.protocol = Some(port.protocol.as_str().to_owned());
            }
            ZoneItem::Rule(rule) => entry.rule = Some(rule.to_string()),
        }
        entry
    }

    /// `None` for an entry this version does not understand.
    fn to_rule(&self) -> Option<TimedRule> {
        let item = match (&self.service, &self.port, &self.protocol, &self.rule) {
            (Some(service), None, None, None) => ZoneItem::Service(service.clone()),
            (None, Some(port), Some(protocol), None) => {
                ZoneItem::Port(Port::parse(port, Protocol::from_firewalld(protocol)?).ok()?)
            }
            (None, None, None, Some(rule)) => ZoneItem::Rule(OwnRule::parse(rule)?),
            _ => return None,
        };
        Some(TimedRule {
            zone: self.zone.clone(),
            item,
            until: self.until,
        })
    }
}

fn path() -> PathBuf {
    glib::user_state_dir()
        .join("brama-firewall")
        .join("timed.json")
}

/// The saved rules; none when there is no file or it cannot be read.
pub fn load() -> Vec<TimedRule> {
    let path = path();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(err) => {
            eprintln!("brama-firewall: cannot read {}: {err}", path.display());
            return Vec::new();
        }
    };
    match serde_json::from_str::<File>(&text) {
        Ok(file) if file.version == FORMAT => {
            file.rules.iter().filter_map(Entry::to_rule).collect()
        }
        Ok(file) => {
            eprintln!(
                "brama-firewall: {} has format {}, not {FORMAT}",
                path.display(),
                file.version
            );
            Vec::new()
        }
        Err(err) => {
            eprintln!("brama-firewall: cannot read {}: {err}", path.display());
            Vec::new()
        }
    }
}

/// Writes the rules, replacing the file at once (no half-written file).
pub fn save(rules: &[TimedRule]) -> Result<(), String> {
    let path = path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    }
    let file = File {
        version: FORMAT,
        rules: rules.iter().map(Entry::from_rule).collect(),
    };
    let text = serde_json::to_string_pretty(&file).map_err(|err| err.to_string())?;
    glib::file_set_contents(&path, text.as_bytes())
        .map_err(|err| format!("{}: {err}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_round_trip() {
        let rules = vec![
            TimedRule {
                zone: "home".into(),
                item: ZoneItem::Service("ssh".into()),
                until: 1_800_000_000,
            },
            TimedRule {
                zone: "work".into(),
                item: ZoneItem::Port(Port {
                    start: 6000,
                    end: 6010,
                    protocol: Protocol::Udp,
                }),
                until: 1_800_000_100,
            },
            TimedRule {
                zone: "public".into(),
                item: ZoneItem::Rule(OwnRule::Block {
                    source: brama_core::Source::parse("10.0.0.5").expect("a source"),
                }),
                until: 1_800_000_200,
            },
        ];
        let file = File {
            version: FORMAT,
            rules: rules.iter().map(Entry::from_rule).collect(),
        };
        let text = serde_json::to_string(&file).expect("serializes");
        let back: File = serde_json::from_str(&text).expect("parses");
        let back: Vec<TimedRule> = back.rules.iter().filter_map(Entry::to_rule).collect();
        assert_eq!(back, rules);
    }

    #[test]
    fn strange_entries_are_skipped() {
        let text = r#"{"version":1,"rules":[
            {"zone":"home","until":5},
            {"zone":"home","port":"80","protocol":"icmp","until":5},
            {"zone":"home","service":"ssh","port":"22","protocol":"tcp","until":5},
            {"zone":"home","rule":"rule family=\"ipv4\" log","until":5},
            {"zone":"home","service":"ssh","until":5}
        ]}"#;
        let file: File = serde_json::from_str(text).expect("parses");
        let rules: Vec<TimedRule> = file.rules.iter().filter_map(Entry::to_rule).collect();
        assert_eq!(rules.len(), 1);
    }
}
