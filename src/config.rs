// SPDX-License-Identifier: GPL-3.0-or-later
//! Build-time configuration.
//!
//! Meson passes the install paths to Cargo as environment variables (see
//! `src/meson.build`). A plain `cargo build` / `cargo test` / `cargo clippy`
//! has no install location, so the paths fall back to the system ones that a
//! packaged build uses.

pub const APP_ID: &str = "io.github.vladyslavnetwork.BramaFirewall";
pub const RESOURCE_BASE_PATH: &str = "/io/github/vladyslavnetwork/BramaFirewall";
pub const GETTEXT_PACKAGE: &str = "brama-firewall";

pub const LOCALEDIR: &str = match option_env!("BRAMA_LOCALEDIR") {
    Some(dir) => dir,
    None => "/usr/share/locale",
};

pub const RESOURCES_FILE: &str = match option_env!("BRAMA_RESOURCES_FILE") {
    Some(file) => file,
    None => "/usr/share/brama-firewall/resources.gresource",
};

/// The installed binary, for autostart.
pub const BIN_PATH: &str = match option_env!("BRAMA_BIN_PATH") {
    Some(path) => path,
    None => "/usr/bin/brama-firewall",
};

/// Where the settings schemas are installed and compiled.
pub const SCHEMA_DIR: &str = match option_env!("BRAMA_SCHEMA_DIR") {
    Some(dir) => dir,
    None => "/usr/share/glib-2.0/schemas",
};

/// The version Meson builds; Cargo's for a plain `cargo build`.
pub const VERSION: &str = match option_env!("BRAMA_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
