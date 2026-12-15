#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Real pointer clicks in the test session through Mutter's RemoteDesktop
D-Bus API (no portal, so no dialog). For widgets AT-SPI cannot activate,
such as activatable list rows in GTK 4. Coordinates are logical screen pixels,
as in a screenshot from screenshot.py.

usage (inside the session): input.py click X Y
"""
import sys
import time

from gi.repository import Gio, GLib

BTN_LEFT = 0x110


def call(bus, name, path, iface, method, args=None, reply=None):
    return bus.call_sync(name, path, iface, method, args,
                         GLib.VariantType(reply) if reply else None,
                         Gio.DBusCallFlags.NONE, -1, None)


def main() -> int:
    if len(sys.argv) != 4 or sys.argv[1] != "click":
        sys.exit(__doc__)
    x, y = float(sys.argv[2]), float(sys.argv[3])
    bus = Gio.bus_get_sync(Gio.BusType.SESSION)
    rd_name = "org.gnome.Mutter.RemoteDesktop"
    sc_name = "org.gnome.Mutter.ScreenCast"

    (rd_session,) = call(bus, rd_name, "/org/gnome/Mutter/RemoteDesktop", rd_name,
                         "CreateSession", None, "(o)").unpack()
    session_id = call(bus, rd_name, rd_session, "org.freedesktop.DBus.Properties", "Get",
                      GLib.Variant("(ss)", (rd_name + ".Session", "SessionId")),
                      "(v)").unpack()[0]
    (sc_session,) = call(bus, sc_name, "/org/gnome/Mutter/ScreenCast", sc_name, "CreateSession",
                         GLib.Variant("(a{sv})", ({
                             "remote-desktop-session-id": GLib.Variant("s", session_id),
                         },)), "(o)").unpack()
    # Absolute pointer positions are given relative to a stream; an empty
    # connector records the primary monitor.
    (stream,) = call(bus, sc_name, sc_session, sc_name + ".Session", "RecordMonitor",
                     GLib.Variant("(sa{sv})", ("", {})), "(o)").unpack()
    session = rd_name + ".Session"
    call(bus, rd_name, rd_session, session, "Start")
    try:
        time.sleep(0.3)
        call(bus, rd_name, rd_session, session, "NotifyPointerMotionAbsolute",
             GLib.Variant("(sdd)", (stream, x, y)))
        time.sleep(0.1)
        call(bus, rd_name, rd_session, session, "NotifyPointerButton",
             GLib.Variant("(ib)", (BTN_LEFT, True)))
        time.sleep(0.05)
        call(bus, rd_name, rd_session, session, "NotifyPointerButton",
             GLib.Variant("(ib)", (BTN_LEFT, False)))
        time.sleep(0.2)
    finally:
        call(bus, rd_name, rd_session, session, "Stop")
    print(f"clicked at {x:.0f},{y:.0f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
