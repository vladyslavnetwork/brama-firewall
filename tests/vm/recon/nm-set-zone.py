#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Recon helper: set connection.zone of a NetworkManager connection through
Settings.Connection.Update2 with the TO_DISK flag, the call Brama Firewall
will use.

usage: nm-set-zone.py CONNECTION-UUID ZONE   ('' clears the zone)
"""
import sys

from gi.repository import Gio, GLib

NM = "org.freedesktop.NetworkManager"
CONNECTION = "org.freedesktop.NetworkManager.Settings.Connection"
UPDATE2_TO_DISK = 0x1


def call(bus, path, iface, method, args, reply):
    return bus.call_sync(NM, path, iface, method, args,
                         GLib.VariantType(reply) if reply else None,
                         Gio.DBusCallFlags.NONE, -1, None)


def main() -> int:
    uuid, zone = sys.argv[1], sys.argv[2]
    bus = Gio.bus_get_sync(Gio.BusType.SYSTEM)
    (path,) = call(bus, "/org/freedesktop/NetworkManager/Settings",
                   "org.freedesktop.NetworkManager.Settings",
                   "GetConnectionByUuid", GLib.Variant("(s)", (uuid,)), "(o)").unpack()

    # Copy every property with its original D-Bus type, change only connection.zone.
    current = call(bus, path, CONNECTION, "GetSettings", None, "(a{sa{sv}})").get_child_value(0)
    settings = {}
    for i in range(current.n_children()):
        entry = current.get_child_value(i)
        group = entry.get_child_value(0).get_string()
        props = entry.get_child_value(1)
        settings[group] = {}
        for j in range(props.n_children()):
            prop = props.get_child_value(j)
            settings[group][prop.get_child_value(0).get_string()] = \
                prop.get_child_value(1).get_variant()
    settings["connection"]["zone"] = GLib.Variant("s", zone)

    try:
        call(bus, path, CONNECTION, "Update2",
             GLib.Variant("(a{sa{sv}}ua{sv})", (settings, UPDATE2_TO_DISK, {})), None)
    except GLib.Error as err:
        print(f"Update2 refused: {err.message}")
        return 1
    print(f"Update2 ok: {path} connection.zone={zone!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
