// SPDX-License-Identifier: GPL-3.0-or-later
//! polkitd's configuration file, readable by every user.

use std::io::ErrorKind;

use brama_core::keep::POLKITD_CONFS;

/// The content of the `polkitd.conf` in use; `Ok(None)` when there is none.
pub fn read_polkitd_conf() -> crate::Result<Option<String>> {
    for path in POLKITD_CONFS {
        match std::fs::read_to_string(path) {
            Ok(conf) => return Ok(Some(conf)),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(None)
}
