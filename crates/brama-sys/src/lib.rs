// SPDX-License-Identifier: GPL-3.0-or-later
//! System readers of Brama Firewall: listening sockets via `sock_diag`,
//! process information from `/proc` and firewall events from the journal.
//!
//! Everything here works without privileges; parsers are tested on fixtures
//! recorded in the test VM (see `docs/recon.md`).
