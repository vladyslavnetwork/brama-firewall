# Brama Firewall

A GNOME app for [firewalld](https://firewalld.org/). It answers one question:
*what on this computer can be reached from the network right now, who is
knocking, and why?*

**Status: 0.1.0, a beta for testers.** It works on the author's laptop and in
the test VMs; expect rough edges, and please [report them](#reporting).

| | |
| --- | --- |
| ![Overview: the current network, its zone and what it exposes](data/screenshots/overview.png) | ![Zones: services and ports allowed in a zone](data/screenshots/zones.png) |
| ![Listeners: programs that listen, and whether the network reaches them](data/screenshots/listeners.png) | ![Log: connection attempts the firewall refused](data/screenshots/log.png) |

- **Overview:** the current network and its zone, with a Home / Work / Public
  switch; how many services the zone allows, how many programs are visible
  from the network, how many packets were refused; panic mode.
- **Zones:** services and ports of each zone, including rules opened for an
  hour only; what is lost on reboot is told apart from what is saved.
- **Listeners:** every program waiting for connections, with a verdict for
  each network interface: reachable from outside, blocked by the zone, or
  bound to this computer only.
- **Log:** who knocked, grouped by sender and port, and a switch for logging
  refused packets.
- **In the background:** asks what a new network is (home, work, public) and
  tells when something else moves a network to another zone, especially to
  `trusted`.

## How it differs from firewall-config and Gufw

- **firewall-config** is the full editor of firewalld: zones, policies,
  ipsets, direct rules, runtime and permanent configuration. It is the right
  tool when you know firewalld. Brama shows much less, but starts from the
  computer instead of the configuration: which programs listen, whether the
  current network reaches them, and who was refused.
- **Gufw** is a front end for ufw, not for firewalld, and runs as root.
  Brama never runs as root: it talks to firewalld and NetworkManager over
  D-Bus, and polkit asks for the administrator password only after you press
  a button that needs it.
- Zones follow networks through NetworkManager, so «Home» for your Wi-Fi at
  home and «Public» in a café are remembered per connection.

## Install

Ubuntu 26.04 or later:

```sh
sudo add-apt-repository ppa:vatchen/brama-firewall
sudo apt install brama-firewall
```

The package pulls in firewalld, NetworkManager and polkit. Installing
firewalld starts it at once with the zone `public` for every network.

### Requirements

- Ubuntu 26.04 or later (GTK 4.22, libadwaita 1.9)
- GNOME 50 or later
- firewalld
- NetworkManager managing the network connections

### Switching from ufw to firewalld

Ubuntu ships ufw, usually turned off. If you turned it on, keep only one
firewall: with both active a connection must pass both, and Brama warns that
what it shows may be wrong. ufw rules are not converted; note them first with
`sudo ufw status numbered`.

```sh
sudo ufw disable
sudo apt install brama-firewall
```

Then open the ports you need in Brama, in the zone of your network.

**Containers and virtual machines.** ufw and firewalld treat bridges
differently. LXD, libvirt and Docker may lose network access until their
bridge is in a zone that lets their traffic through, for example for LXD:

```sh
sudo firewall-cmd --permanent --zone=trusted --change-interface=lxdbr0
sudo firewall-cmd --reload
```

Docker creates its own `docker` zone in firewalld; restart Docker after
firewalld starts (`sudo systemctl restart docker`). Brama does not ask about
bridges as new networks.

### Back to ufw

```sh
sudo apt remove brama-firewall
sudo systemctl disable --now firewalld
sudo ufw enable
```

`apt purge firewalld` removes its configuration too (`apt autoremove` offers
it once nothing depends on it). Two things stay in your home folder, because
packages never touch it: the settings you changed, in dconf, and the autostart
entry that the background portal wrote when Brama first started. After the
package is gone GNOME skips that entry with a line in the journal. To remove
both:

```sh
dconf reset -f /io/github/vladyslavnetwork/BramaFirewall/
rm ~/.config/autostart/io.github.vladyslavnetwork.BramaFirewall.desktop
```

## Translations

English, Ukrainian, German, French, Spanish, Italian, Polish and Portuguese.
Only the Ukrainian translation has been read by a native speaker; the others
were made with AI and **are not reviewed yet**. A wrong word in a firewall is
worse than English, so corrections are very welcome: open an issue with the
«Translation» form or a pull request against `po/`.

## AI disclosure

The code, tests and translations of Brama Firewall were written with AI
assistance (Claude Code) under the direction and review of the author. The
architecture, the security requirements and the decisions are the author's.
Every «reachable from outside» verdict was checked with real connections from
another machine in a test VM. Translations other than Ukrainian have not been
reviewed by native speakers.

## Reporting

- **Bugs:** [GitHub Issues](https://github.com/vladyslavnetwork/brama-firewall/issues).
  A wrong «reachable from outside» verdict has its own form: it is the most
  important kind of bug.
- **Vulnerabilities:** privately, see [`SECURITY.md`](SECURITY.md).
- **Translations:** Issues with the «Translation» form (label `translation`).

## Building

Dependencies on Ubuntu 26.04:

```sh
sudo apt install cargo rustc meson pkgconf \
    libgtk-4-dev libadwaita-1-dev libsystemd-dev blueprint-compiler gettext \
    desktop-file-utils appstream
```

```sh
meson setup build
meson compile -C build
meson test -C build
```

Rust 1.93 or later (MSRV, the default `rustc` of Ubuntu 26.04). `cargo test`
and `cargo clippy` work on their own as well. Release tarballs and the Debian
package are described in [`docs/release.md`](docs/release.md) (Ukrainian).

### Repository layout

| Path | Contents |
| --- | --- |
| `crates/brama-core` | Domain model, no GTK, no I/O |
| `crates/brama-dbus` | firewalld / NetworkManager / polkit / systemd proxies and backends |
| `crates/brama-sys` | Listening sockets (sock_diag), `/proc`, journal |
| `src/` | The GTK application |
| `data/` | Desktop file, metainfo, GSettings schema, icons, Blueprint UI, screenshots |
| `dbus/` | Introspection XML of the D-Bus services used |
| `po/` | Translations |
| `debian/` | Packaging for the PPA |
| `scripts/` | Release tarballs, `debian/copyright` generator |
| `tests/vm/` | LXD test VMs |
| `docs/` | Concept, architecture, tasks, research notes (Ukrainian) |

### Testing

The application changes firewall rules, so during development it is run only
inside the test VM, never on a working system. See
[`tests/vm/README.md`](tests/vm/README.md).

## Українською

Brama Firewall — застосунок GNOME для firewalld: показує, що на цьому
комп'ютері зараз доступно з мережі, хто стукає і чому. Версія 0.1.0 — бета
для тестувальників на Ubuntu 26.04+, встановлення:
`sudo add-apt-repository ppa:vatchen/brama-firewall && sudo apt install brama-firewall`.
Працює без root, лише через D-Bus і polkit, інтерфейс повністю українською.
Код, тести й переклади зроблено за допомогою ШІ (Claude Code) під керуванням
і з перевіркою автора. Про помилки — у
[GitHub Issues](https://github.com/vladyslavnetwork/brama-firewall/issues),
про вразливості — приватно (див. [`SECURITY.md`](SECURITY.md)).

## Licence

GPL-3.0-or-later, see [`LICENSE`](LICENSE).
