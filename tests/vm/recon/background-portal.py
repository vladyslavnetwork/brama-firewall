#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Recon helper: what org.freedesktop.portal.Background does for an
application outside a sandbox (docs/recon.md §10.1).

Registers APP-ID with the host registry (as GApplication does for a host
application), calls RequestBackground with autostart and prints the
response; then lists ~/.config/autostart.

usage (inside the session): background-portal.py APP-ID AUTOSTART(true|false)
"""
import os
import sys

from gi.repository import Gio, GLib

PORTAL = "org.freedesktop.portal.Desktop"
PATH = "/org/freedesktop/portal/desktop"


def main() -> int:
    app_id, autostart = sys.argv[1], sys.argv[2] == "true"
    bus = Gio.bus_get_sync(Gio.BusType.SESSION)
    try:
        bus.call_sync(PORTAL, PATH, "org.freedesktop.host.portal.Registry",
                      "Register", GLib.Variant("(sa{sv})", (app_id, {})),
                      None, Gio.DBusCallFlags.NONE, -1, None)
        print("registry: registered", app_id)
    except GLib.Error as err:
        print("registry:", err.message)

    sender = bus.get_unique_name()[1:].replace(".", "_")
    token = "brama_recon"
    handle = f"/org/freedesktop/portal/desktop/request/{sender}/{token}"
    loop = GLib.MainLoop()
    result = {}

    def on_response(_bus, _sender, _path, _iface, _signal, params):
        result["code"], result["results"] = params.unpack()
        loop.quit()

    bus.signal_subscribe(PORTAL, "org.freedesktop.portal.Request", "Response",
                         handle, None, Gio.DBusSignalFlags.NO_MATCH_RULE,
                         on_response)
    options = {
        "handle_token": GLib.Variant("s", token),
        "reason": GLib.Variant("s", "recon"),
        "autostart": GLib.Variant("b", autostart),
        "commandline": GLib.Variant("as", ["brama-firewall", "--background"]),
        "dbus-activatable": GLib.Variant("b", False),
    }
    try:
        reply = bus.call_sync(PORTAL, PATH, "org.freedesktop.portal.Background",
                              "RequestBackground",
                              GLib.Variant("(sa{sv})", ("", options)),
                              GLib.VariantType("(o)"), Gio.DBusCallFlags.NONE,
                              -1, None)
        print("request:", reply.unpack()[0])
    except GLib.Error as err:
        print("RequestBackground:", err.message)
        return 1
    GLib.timeout_add_seconds(20, loop.quit)
    loop.run()
    print("response:", result or "none within 20 s")

    autostart_dir = os.path.expanduser("~/.config/autostart")
    if os.path.isdir(autostart_dir):
        for name in sorted(os.listdir(autostart_dir)):
            print("autostart file:", name)
            with open(os.path.join(autostart_dir, name), encoding="utf-8") as f:
                print(f.read())
    else:
        print("no ~/.config/autostart")
    return 0


if __name__ == "__main__":
    sys.exit(main())
