// SPDX-License-Identifier: GPL-3.0-or-later
//! Processes holding sockets, and account names.
//!
//! Only processes of the user's own uid are looked at: `/proc/<pid>/fd` of
//! other users is not readable without privileges, and other people's
//! processes are none of the application's business.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;

use brama_core::Process;

/// For each of `inodes`, the process of the current user that holds it
/// (the lowest PID when several share it).
pub fn own_processes(inodes: &HashSet<u32>) -> HashMap<u32, Process> {
    let mut found = HashMap::new();
    if inodes.is_empty() {
        return found;
    }
    let uid = rustix::process::getuid().as_raw();
    let Ok(entries) = fs::read_dir("/proc") else {
        return found;
    };
    let mut pids: Vec<u32> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    pids.sort_unstable();
    for pid in pids {
        let proc = format!("/proc/{pid}");
        // Processes exit at any time: every read may fail and is skipped.
        if !fs::metadata(&proc).is_ok_and(|m| m.uid() == uid) {
            continue;
        }
        let Ok(fds) = fs::read_dir(format!("{proc}/fd")) else {
            continue;
        };
        let mut name = None;
        for fd in fds.flatten() {
            let Some(inode) = fs::read_link(fd.path())
                .ok()
                .and_then(|target| socket_inode(target.to_str()?))
            else {
                continue;
            };
            if !inodes.contains(&inode) || found.contains_key(&inode) {
                continue;
            }
            let name = name.get_or_insert_with(|| {
                fs::read_to_string(format!("{proc}/comm"))
                    .map(|comm| comm.trim_end().to_owned())
                    .unwrap_or_default()
            });
            found.insert(
                inode,
                Process {
                    pid,
                    name: name.clone(),
                },
            );
        }
    }
    found
}

/// The inode of a `/proc/<pid>/fd` link to a socket: `socket:[16468]`.
fn socket_inode(target: &str) -> Option<u32> {
    target
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// Account names by uid from `/etc/passwd`.
pub fn user_names() -> HashMap<u32, String> {
    fs::read_to_string("/etc/passwd")
        .map(|passwd| parse_passwd(&passwd))
        .unwrap_or_default()
}

fn parse_passwd(passwd: &str) -> HashMap<u32, String> {
    let mut names = HashMap::new();
    for line in passwd.lines() {
        let mut fields = line.split(':');
        let (Some(name), Some(_), Some(uid)) = (fields.next(), fields.next(), fields.next()) else {
            continue;
        };
        if let Ok(uid) = uid.parse() {
            names.entry(uid).or_insert_with(|| name.to_owned());
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_links() {
        assert_eq!(socket_inode("socket:[16468]"), Some(16468));
        assert_eq!(socket_inode("pipe:[16468]"), None);
        assert_eq!(socket_inode("/dev/null"), None);
        assert_eq!(socket_inode("socket:[x]"), None);
    }

    #[test]
    fn passwd() {
        let names = parse_passwd(
            "root:x:0:0:root:/root:/bin/bash\n\
             systemd-resolve:x:989:989:systemd Resolver:/:/usr/sbin/nologin\n\
             broken line\n\
             avahi:x:104:110::/run/avahi-daemon:/usr/sbin/nologin\n\
             root2:x:0:0::/:/bin/sh\n",
        );
        assert_eq!(names.get(&0).map(String::as_str), Some("root"));
        assert_eq!(names.get(&989).map(String::as_str), Some("systemd-resolve"));
        assert_eq!(names.get(&104).map(String::as_str), Some("avahi"));
        assert_eq!(names.len(), 3);
    }

    /// A socket of this test process is found, with its name.
    #[test]
    fn finds_own_socket() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let sockets = crate::sockets::listening_sockets().expect("sock_diag");
        let port = listener.local_addr().expect("address").port();
        let inode = sockets
            .iter()
            .find(|s| s.port == port)
            .map(|s| s.inode)
            .expect("own socket listed");
        let found = own_processes(&HashSet::from([inode]));
        assert_eq!(found.get(&inode).map(|p| p.pid), Some(std::process::id()));
    }
}
