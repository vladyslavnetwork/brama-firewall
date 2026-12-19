# Changelog

All notable changes to Brama Firewall. Versions follow
[Semantic Versioning](https://semver.org/); before 1.0 any minor version may
change behaviour.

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
