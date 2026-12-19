// SPDX-License-Identifier: GPL-3.0-or-later
//! ufw's switch, `/etc/ufw/ufw.conf` (readable by every user).

use std::io::ErrorKind;

use brama_core::ufw::UFW_CONF;

/// The content of `ufw.conf`; `Ok(None)` when ufw is not installed.
pub fn read_ufw_conf() -> crate::Result<Option<String>> {
    match std::fs::read_to_string(UFW_CONF) {
        Ok(conf) => Ok(Some(conf)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}
