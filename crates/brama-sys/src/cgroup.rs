// SPDX-License-Identifier: GPL-3.0-or-later
//! The systemd unit of a socket, from its cgroup.
//!
//! In cgroup v2 the cgroup id that sock_diag reports is the inode number of
//! the cgroup's directory under `/sys/fs/cgroup` (docs/recon.md §5.1). The
//! tree is readable without privileges; it is walked once and walked again
//! only when an id is not found.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use brama_core::Owner;

const ROOT: &str = "/sys/fs/cgroup";

/// Cache of cgroup id → path relative to the cgroup root.
#[derive(Debug, Default)]
pub struct CgroupPaths {
    root: PathBuf,
    paths: HashMap<u64, String>,
}

impl CgroupPaths {
    pub fn new() -> Self {
        Self {
            root: PathBuf::from(ROOT),
            paths: HashMap::new(),
        }
    }

    /// A cgroup tree mounted elsewhere.
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            paths: HashMap::new(),
        }
    }

    /// Makes sure all `ids` are looked up; walks the tree again if one is
    /// not in the cache.
    pub fn resolve(&mut self, ids: impl IntoIterator<Item = u64>) {
        if ids.into_iter().any(|id| !self.paths.contains_key(&id)) {
            self.paths = walk(&self.root);
        }
    }

    /// `system.slice/ssh.socket`, or `None` for an id not in the tree.
    pub fn path(&self, id: u64) -> Option<&str> {
        self.paths.get(&id).map(String::as_str)
    }
}

fn walk(root: &Path) -> HashMap<u64, String> {
    let mut paths = HashMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        // Directories that vanish or cannot be read are skipped.
        let Ok(metadata) = fs::symlink_metadata(&dir) else {
            continue;
        };
        let relative = dir
            .strip_prefix(root)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        paths.insert(metadata.ino(), relative);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                pending.push(entry.path());
            }
        }
    }
    paths
}

const UNIT_SUFFIXES: [&str; 5] = [".service", ".scope", ".socket", ".mount", ".swap"];

/// The unit a cgroup path belongs to and, for application units, the
/// application ID:
/// `system.slice/ssh.socket` → `ssh.socket`;
/// `…/app.slice/app-gnome-org.gnome.Nautilus-1234.scope` → `org.gnome.Nautilus`.
pub fn owner(path: &str) -> Owner {
    let unit = path
        .split('/')
        .rev()
        .find(|part| UNIT_SUFFIXES.iter().any(|suffix| part.ends_with(suffix)));
    Owner {
        unit: unit.map(str::to_owned),
        app_id: unit.and_then(app_id),
    }
}

/// The application ID by the systemd/XDG convention:
/// `app[-<launcher>]-<ApplicationID>-<RANDOM>.scope` and
/// `app[-<launcher>]-<ApplicationID>[@<RANDOM>].service`, where dashes
/// inside the ID are escaped as `\x2d`.
fn app_id(unit: &str) -> Option<String> {
    let (name, scope) = if let Some(name) = unit.strip_suffix(".scope") {
        (name, true)
    } else {
        let name = unit.strip_suffix(".service")?;
        (name.split_once('@').map_or(name, |(name, _)| name), false)
    };
    let mut parts: Vec<&str> = name.split('-').collect();
    if parts.first() != Some(&"app") {
        return None;
    }
    parts.remove(0);
    if scope {
        let random = parts.pop()?;
        if random.is_empty() || !random.chars().all(|c| c.is_ascii_alphanumeric()) {
            return None;
        }
    }
    let id = match parts.as_slice() {
        [id] | [_, id] => *id,
        _ => return None,
    };
    let id = unescape(id)?;
    (!id.is_empty()).then_some(id)
}

/// Undoes systemd's `\xNN` escaping.
fn unescape(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        if first == b'\\' && tail.first() == Some(&b'x') {
            let hex = tail.get(1..3)?;
            let hex = std::str::from_utf8(hex).ok()?;
            bytes.push(u8::from_str_radix(hex, 16).ok()?);
            rest = &tail[3..];
        } else {
            bytes.push(first);
            rest = tail;
        }
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit_and_app(path: &str) -> (Option<String>, Option<String>) {
        let owner = owner(path);
        (owner.unit, owner.app_id)
    }

    #[test]
    fn system_units() {
        assert_eq!(
            unit_and_app("system.slice/ssh.socket").0.as_deref(),
            Some("ssh.socket")
        );
        assert_eq!(
            unit_and_app("system.slice/system-cups.slice/cups.service"),
            (Some("cups.service".into()), None)
        );
        assert_eq!(unit_and_app("init.scope").0.as_deref(), Some("init.scope"));
        assert_eq!(unit_and_app("system.slice"), (None, None));
        assert_eq!(unit_and_app(""), (None, None));
    }

    #[test]
    fn application_ids() {
        let user = "user.slice/user-1000.slice/user@1000.service/app.slice";
        let cases = [
            (
                "app-gnome-org.gnome.Nautilus-1234.scope",
                Some("org.gnome.Nautilus"),
            ),
            (
                "app-org.gnome.Terminal-5f3a9c.scope",
                Some("org.gnome.Terminal"),
            ),
            (
                "app-flatpak-org.mozilla.firefox-98765.scope",
                Some("org.mozilla.firefox"),
            ),
            (
                "app-gnome-org.gnome.Nautilus@4c8b2e.service",
                Some("org.gnome.Nautilus"),
            ),
            ("app-org.gnome.Software.service", Some("org.gnome.Software")),
            ("dconf.service", None),
            ("app-a-b-c-1.scope", None),
            ("app-gnome-x-.scope", None),
        ];
        for (unit, app) in cases {
            let (found_unit, found_app) = unit_and_app(&format!("{user}/{unit}"));
            assert_eq!(found_unit.as_deref(), Some(unit));
            assert_eq!(found_app.as_deref(), app, "{unit}");
        }
    }

    /// Every path recorded in the test VM gives the unit at its end.
    #[test]
    fn vm_paths() {
        let fixture = include_str!("../tests/fixtures/cgroup-paths.txt");
        let mut apps = Vec::new();
        for path in fixture.lines().filter(|l| !l.is_empty()) {
            let owner = owner(path);
            let last = path.rsplit('/').next().unwrap_or_default();
            assert_eq!(owner.unit.as_deref(), Some(last), "{path}");
            apps.extend(owner.app_id);
        }
        assert_eq!(
            apps,
            [
                "org.gnome.Evolution-alarm-notify",
                "org.gnome.SettingsDaemon.DiskUtilityNotify",
                "update-notifier",
            ]
        );
        // Under a slice with an escaped name the service is the unit.
        let (unit, app) = unit_and_app(
            "user.slice/user-1000.slice/user@1000.service/app.slice/\
             app-gnome\\x2dsession\\x2dmanager.slice/gnome-session-manager@ubuntu.service",
        );
        assert_eq!(
            (unit.as_deref(), app),
            (Some("gnome-session-manager@ubuntu.service"), None)
        );
    }

    #[test]
    fn escapes() {
        assert_eq!(unescape("a\\x2db").as_deref(), Some("a-b"));
        assert_eq!(unescape("plain").as_deref(), Some("plain"));
        assert_eq!(unescape("bad\\x2"), None);
        assert_eq!(unescape("bad\\xzz"), None);
    }
}
