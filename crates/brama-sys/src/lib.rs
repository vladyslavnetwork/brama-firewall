// SPDX-License-Identifier: GPL-3.0-or-later
//! System readers of Brama Firewall: listening sockets via `sock_diag`,
//! interfaces via `NETLINK_ROUTE`, processes from `/proc`, units from the
//! cgroup tree, LogDenied lines of the kernel journal, port names of
//! `/etc/services` and ufw's switch.
//!
//! Everything here works without privileges (the journal for members of
//! `adm`); parsers are tested on fixtures recorded in the test VM (see
//! `docs/recon.md` §4, §5, §9).

mod cgroup;
mod interfaces;
pub mod journal;
pub mod logdenied;
mod netlink;
mod polkit;
mod processes;
mod services;
mod sockets;
mod ufw;

use std::collections::{HashMap, HashSet};

use brama_core::{Interface, Listener, Socket, Source};

pub use cgroup::{CgroupPaths, owner};
pub use interfaces::{RawInterface, bridge_ports, interfaces};
pub use polkit::read_polkitd_conf;
pub use processes::{own_processes, user_names};
pub use services::PortNames;
pub use sockets::{RawSocket, listening_sockets};
pub use ufw::read_ufw_conf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("malformed kernel reply: {0}")]
    Malformed(&'static str),
    /// Not in the groups that may read the system journal.
    #[error("the system journal is not readable")]
    JournalDenied,
}

impl From<rustix::io::Errno> for Error {
    fn from(errno: rustix::io::Errno) -> Self {
        Self::Io(errno.into())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// The uid of this process: its sockets are «own», and only for those the
/// process is looked up.
pub fn current_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// Listening sockets and interfaces at one moment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Snapshot {
    /// Sorted by port, protocol and address.
    pub listeners: Vec<Listener>,
    pub interfaces: Vec<Interface>,
}

/// Reads snapshots, keeping the cgroup cache between them.
#[derive(Debug, Default)]
pub struct Reader {
    cgroups: CgroupPaths,
}

impl Reader {
    pub fn new() -> Self {
        Self {
            cgroups: CgroupPaths::new(),
        }
    }

    pub fn read(&mut self) -> Result<Snapshot> {
        let raw_interfaces = interfaces()?;
        let sockets = listening_sockets()?;
        Ok(self.combine(raw_interfaces, sockets))
    }

    fn combine(&mut self, raw_interfaces: Vec<RawInterface>, sockets: Vec<RawSocket>) -> Snapshot {
        let names: HashMap<u32, String> = raw_interfaces
            .iter()
            .map(|i| (i.index, i.name.clone()))
            .collect();
        let mut bridges = interfaces::ports(&raw_interfaces);
        let uid = current_uid();
        let own: HashSet<u32> = sockets
            .iter()
            .filter(|s| s.uid == uid)
            .map(|s| s.inode)
            .collect();
        let processes = own_processes(&own);
        let users = user_names();
        self.cgroups
            .resolve(sockets.iter().filter_map(|s| s.cgroup));

        let mut listeners: Vec<Listener> = sockets
            .into_iter()
            .map(|raw| Listener {
                socket: Socket {
                    protocol: raw.protocol,
                    address: raw.address,
                    port: raw.port,
                    v6only: raw.v6only,
                    device: (raw.device != 0)
                        .then(|| names.get(&raw.device).cloned())
                        .flatten()
                        // A device that is gone keeps a name nobody has.
                        .or_else(|| (raw.device != 0).then(|| format!("#{}", raw.device))),
                },
                uid: raw.uid,
                user: users.get(&raw.uid).cloned(),
                inode: raw.inode,
                owner: raw
                    .cgroup
                    .and_then(|id| self.cgroups.path(id))
                    .map(owner)
                    .unwrap_or_default(),
                // Only the user's own sockets: never a PID of someone else.
                process: if raw.uid == uid {
                    processes.get(&raw.inode).cloned()
                } else {
                    None
                },
            })
            .collect();
        listeners.sort_by(|a, b| {
            (a.socket.port, a.socket.protocol, a.socket.address).cmp(&(
                b.socket.port,
                b.socket.protocol,
                b.socket.address,
            ))
        });
        Snapshot {
            listeners,
            interfaces: raw_interfaces
                .into_iter()
                .map(|i| Interface {
                    bridge: bridges.remove(&i.name),
                    name: i.name,
                    loopback: i.loopback,
                    up: i.up,
                    ipv6_disabled: i.ipv6_disabled,
                    route_localnet: i.route_localnet,
                    addresses: i.addresses,
                    networks: i
                        .prefixes
                        .into_iter()
                        .filter_map(|(address, prefix)| Source::network(address, prefix).ok())
                        .collect(),
                    broadcasts: i.broadcasts,
                })
                .collect(),
        }
    }
}
