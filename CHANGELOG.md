# Changelog

All notable changes to Brama Firewall. Versions follow
[Semantic Versioning](https://semver.org/); before 1.0 any minor version may
change behaviour.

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
