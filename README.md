# Brama Firewall

A GNOME app for [firewalld](https://firewalld.org/). It answers one question:
*what on this computer can be reached from the network right now, who is
knocking, and why?*

**Status: 0.2.0, a beta for testers.** It works on the author's laptop and in
the test VMs; expect rough edges, and please [report them](#reporting).

| | |
| --- | --- |
| ![Overview: whether the computer is protected, the current network and what is open](data/screenshots/overview.png) | ![Networks & Protection: what each type of network lets in](data/screenshots/zones.png) |
| ![Apps on the Network: programs other devices can reach, and why](data/screenshots/listeners.png) | ![Connection Attempts: who tried to connect and was refused](data/screenshots/log.png) |

- **Overview:** whether the firewall protects this computer, the current
  network with a Home / Work / Public switch, how much is open, and a button
  that blocks everything.
- **Networks & Protection:** the services and ports each type of network lets
  in. Open one for everybody, for an hour, or only for the devices you name;
  block an address; create a service of your own.
- **Apps on the Network:** every program waiting for connections, one row
  each: visible from the network or not, why, and a button to close the
  access.
- **Connection Attempts:** who tried to connect and was refused, and a button
  to block the address.
- **In the background:** asks what a new network is (home, work, public) and
  tells when something else moves a network to another type, especially to
  the one that lets everything in.

firewalld calls the types of network *zones*. Its own names are shown in the
subtitles and on the details pages.

## Indicator in the top bar

![The icon in the top bar and its menu](data/screenshots/indicator.png)

A shield in the top bar shows whether everything is fine (a check mark),
something needs attention (orange) or everything is blocked (red). Its menu
says the same in words, changes the type of the current network and blocks
everything.

- **Ubuntu:** it works out of the box, with the AppIndicator extension that
  Ubuntu turns on by default.
- **Plain GNOME** shows no such icons. Install the
  [AppIndicator extension](https://extensions.gnome.org/extension/615/appindicator-support/)
  to have it. Without it Brama tells about problems with notifications, and
  the Overview shows whether it is watching. GNOME lets only sandboxed
  (Flatpak) applications write their state under «Background Apps», so Brama
  cannot do that.

The icon can be turned off in Preferences.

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

Then open the ports you need in Brama, for the type of your network.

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
комп'ютері зараз доступно з мережі, хто намагався підключитися і чому. Версія 0.2.0 — бета
для тестувальників на Ubuntu 26.04+, встановлення:
`sudo add-apt-repository ppa:vatchen/brama-firewall && sudo apt install brama-firewall`.
Працює без root, лише через D-Bus і polkit, інтерфейс повністю українською.
Код, тести й переклади зроблено за допомогою ШІ (Claude Code) під керуванням
і з перевіркою автора. Про помилки — у
[GitHub Issues](https://github.com/vladyslavnetwork/brama-firewall/issues),
про вразливості — приватно (див. [`SECURITY.md`](SECURITY.md)).

## Licence

GPL-3.0-or-later, see [`LICENSE`](LICENSE).
