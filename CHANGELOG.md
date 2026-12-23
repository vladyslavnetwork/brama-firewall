# Changelog

All notable changes to Brama Firewall. Versions follow
[Semantic Versioning](https://semver.org/); before 1.0 any minor version may
change behaviour.

## Unreleased

### Fixed

- After an upgrade of the package the old version no longer keeps running in
  the background until the next login: Brama starts the new one by itself
  within seconds, or once its window is closed. This works for upgrades from
  the version with this fix on. To replace a running 0.1.x or 0.2.0 without
  logging out:
  `gapplication action io.github.vladyslavnetwork.BramaFirewall restart`.

## 0.2.0 — 2026-12-22

### Added

- An icon in the top bar (StatusNotifierItem) with three states: protected,
  attention, everything blocked. Its menu tells the state in words, changes
  the type of the current network and blocks everything. It can be turned off
  in Preferences.
- Where nothing shows such icons (GNOME without the AppIndicator extension),
  a notification tells when everything is blocked or a second firewall (ufw)
  is on.
- “Allow Only From…”: open a service or a port for one address, a subnet or
  the devices of the current network only.
- Block an address, from Connection Attempts or by hand, on every network or
  on one type, for good or for an hour; unblock it with one button.
- Services of your own, from scratch or based on an existing one; they can be
  deleted, the ones of firewalld cannot be changed.
- Details pages for programs, services and connection attempts, with a way
  back that keeps the place; Alt+Left works everywhere.
- A short introduction on the first start, “?” on every page and “How It
  Works” in the menu.
- “Turn On Recording” on the empty page of Connection Attempts.

### Changed

- The texts say what a thing does for the user instead of how firewalld calls
  it. Zones are “types of network”, Listeners are “Apps on the Network”, Log
  is “Connection Attempts”. Technical names are in subtitles and details.
- Apps on the Network: one row per program with a readable name, why it is
  visible and a button to close the access. System services that cannot be
  reached are folded away.
- Virtual networks of Docker, LXD and virtual machines are one row on the
  Overview. Programs reached only from them say so.
- Errors of firewalld are explained in words; the original text is under
  “Details”.
- New application icon.

### Fixed

- The password dialog could appear on its own when the authorization of
  “Unlock” ran out while Brama was reading the rules. Brama now stops reading
  a few seconds before that.

## 0.1.1 — 2026-12-21

### Fixed

- Zones: interfaces bound to a zone in firewalld itself (LXD, Docker,
  `firewall-cmd --add-interface`) were listed under the default zone. They are
  now listed in the zone firewalld applies, marked “assigned in firewalld”,
  the same as on the Overview.
- An interface in no zone is described as what it is: filtered by the rules
  of the default zone, without belonging to it.
- Other Connections: a port of a bridge (the network card of a virtual
  machine) is shown as “Port of the bridge …” with the zone of the bridge,
  which is what filters it. Listeners no longer count such ports as a way of
  their own to a program.
- Listeners: sockets of one program with the same protocol, address and port
  are one row that names their interfaces. The verdict of the row is the
  worst of its sockets; the counters still count sockets.

## 0.1.0 — 2026-12-19

First beta for testers, for Ubuntu 26.04 and later.

### Added

- Overview: the current network and its zone with a Home / Work / Public
  switch, allowed services, programs visible from the network, refused
  packets in the last hour, panic mode.
- Unlock: one polkit authorization for a series of changes, never a password
  dialog without a button press.
- Zones: services and ports of each zone, adding services and ports, rules
  opened for an hour, runtime and permanent configuration told apart.
- Listeners: programs that wait for connections with a verdict for every
  network interface, including weak host reachability and routed paths.
- Log: refused connection attempts grouped by sender and port, filters, and
  the logging setting of firewalld.
- Background agent: asks what a new network is, tells when something else
  changes the zone of a network; autostart through the background portal.
- Warning when ufw is active next to firewalld.
- Preferences, About, choice of interface language.
- Translations: Ukrainian, German, French, Spanish, Italian, Polish and
  Portuguese (all but Ukrainian not yet reviewed by native speakers).
- Debian packaging for the PPA, with the crates vendored in a second orig
  tarball.
