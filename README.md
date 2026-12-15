# Brama Firewall

A GTK 4 + libadwaita interface for [firewalld](https://firewalld.org/) on
Ubuntu 26.04 (GNOME 50). It answers one question: *what on this computer can
be reached from the network right now, who is knocking, and why?*

Status: early development, nothing usable yet.

- App ID: `io.github.vladyslavnetwork.BramaFirewall`
- Language: Rust (MSRV 1.93, the default `rustc` in the Ubuntu 26.04 archive)
- Licence: GPL-3.0-or-later

## Principles

- firewalld is used only through its D-Bus API; network zones only through
  NetworkManager's D-Bus API.
- The application never runs as root; polkit decides what is allowed.
- Runtime and permanent configuration are always told apart.
- The interface shows only state received from D-Bus signals.

## Repository layout

| Path | Contents |
| --- | --- |
| `crates/brama-core` | Domain model, no GTK, no I/O |
| `crates/brama-dbus` | firewalld / NetworkManager / systemd proxies and backends |
| `crates/brama-sys` | Listening sockets (sock_diag), `/proc`, journal |
| `src/` | The GTK application |
| `data/` | Desktop file, metainfo, GSettings schema, icons, Blueprint UI |
| `dbus/` | Introspection XML of the D-Bus services used |
| `po/` | Translations |
| `tests/vm/` | LXD test VM |
| `docs/` | Concept, architecture, tasks, research notes (Ukrainian) |

## Building

Dependencies on Ubuntu 26.04:

```sh
sudo apt install cargo rustc meson ninja-build pkg-config \
    libgtk-4-dev libadwaita-1-dev libsystemd-dev blueprint-compiler gettext \
    desktop-file-utils appstream libxml2-utils
```

```sh
meson setup build
meson compile -C build
meson test -C build
```

`cargo test` and `cargo clippy` work on their own as well.

## Testing

The application changes firewall rules, so it is only run inside the test VM,
never on a working system. See [`tests/vm/README.md`](tests/vm/README.md).

## Licence

GPL-3.0-or-later, see [`LICENSE`](LICENSE).
