#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Recon helper: flags NetworkManager gives each active connection
(docs/recon.md §10.2) — Settings.Connection.Flags (NM_SETTINGS_CONNECTION_FLAG_*),
Connection.Active.StateFlags (NM_ACTIVATION_STATE_FLAG_*), the connection
type, the device and connection.zone, ipv4.method.

usage: nm-flags.py
"""
from gi.repository import Gio, GLib

NM = "org.freedesktop.NetworkManager"
PROPS = "org.freedesktop.DBus.Properties"

SETTINGS_FLAGS = {0x1: "UNSAVED", 0x2: "NM_GENERATED", 0x4: "VOLATILE",
                  0x8: "EXTERNAL"}
STATE_FLAGS = {0x1: "IS_MASTER", 0x2: "IS_SLAVE", 0x4: "LAYER2_READY",
               0x8: "IP4_READY", 0x10: "IP6_READY", 0x20: "MASTER_HAS_SLAVES",
               0x40: "LIFETIME_BOUND_TO_PROFILE_VISIBILITY", 0x80: "EXTERNAL"}


def get(bus, path, iface, prop):
    reply = bus.call_sync(NM, path, PROPS, "Get",
                          GLib.Variant("(ss)", (iface, prop)),
                          GLib.VariantType("(v)"), Gio.DBusCallFlags.NONE, -1,
                          None)
    return reply.unpack()[0]


def names(value, table):
    return "|".join(n for bit, n in table.items() if value & bit) or "0"


def main():
    bus = Gio.bus_get_sync(Gio.BusType.SYSTEM)
    for path in get(bus, "/org/freedesktop/NetworkManager", NM,
                    "ActiveConnections"):
        active = NM + ".Connection.Active"
        uuid = get(bus, path, active, "Uuid")
        conn_id = get(bus, path, active, "Id")
        ctype = get(bus, path, active, "Type")
        state_flags = get(bus, path, active, "StateFlags")
        devices = get(bus, path, active, "Devices")
        iface = get(bus, devices[0], NM + ".Device", "Interface") if devices else "-"
        settings_path = get(bus, path, active, "Connection")
        flags = get(bus, settings_path, NM + ".Settings.Connection", "Flags")
        settings = bus.call_sync(NM, settings_path, NM + ".Settings.Connection",
                                 "GetSettings", None, None,
                                 Gio.DBusCallFlags.NONE, -1, None).unpack()[0]
        zone = settings.get("connection", {}).get("zone", "")
        method = settings.get("ipv4", {}).get("method", "-")
        print(f"{conn_id!r} type={ctype} if={iface} zone={zone!r} "
              f"ipv4.method={method} settings.flags={names(flags, SETTINGS_FLAGS)} "
              f"state_flags={names(state_flags, STATE_FLAGS)} uuid={uuid}")


if __name__ == "__main__":
    main()
