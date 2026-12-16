#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Real pointer clicks in the test session through Mutter's RemoteDesktop
D-Bus API (no portal, so no dialog). For widgets AT-SPI cannot activate,
such as activatable list rows in GTK 4. Coordinates are logical screen pixels,
as in a screenshot from screenshot.py.

usage (inside the session): input.py click X Y
                            input.py move X Y    (pointer only, e.g. to expand a notification)
                            input.py scroll X Y STEPS   (wheel steps, negative scrolls up)
                            input.py type TEXT   (ASCII, into the focused widget)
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
    if not ((len(sys.argv) == 4 and sys.argv[1] in ("click", "move"))
            or (len(sys.argv) == 5 and sys.argv[1] == "scroll")
            or (len(sys.argv) == 3 and sys.argv[1] == "type" and sys.argv[2].isascii())):
        sys.exit(__doc__)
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
        if sys.argv[1] in ("click", "move", "scroll"):
            x, y = float(sys.argv[2]), float(sys.argv[3])
            call(bus, rd_name, rd_session, session, "NotifyPointerMotionAbsolute",
                 GLib.Variant("(sdd)", (stream, x, y)))
            time.sleep(0.1)
        if sys.argv[1] == "scroll":
            steps = int(sys.argv[4])
            # Axis 0 is vertical; one call per step, like a wheel.
            for _ in range(abs(steps)):
                call(bus, rd_name, rd_session, session, "NotifyPointerAxisDiscrete",
                     GLib.Variant("(ui)", (0, 1 if steps > 0 else -1)))
                time.sleep(0.05)
            print(f"scrolled {steps} at {x:.0f},{y:.0f}")
        elif sys.argv[1] == "click":
            for pressed in (True, False):
                call(bus, rd_name, rd_session, session, "NotifyPointerButton",
                     GLib.Variant("(ib)", (BTN_LEFT, pressed)))
                time.sleep(0.05)
            print(f"clicked at {x:.0f},{y:.0f}")
        elif sys.argv[1] == "move":
            print(f"moved to {x:.0f},{y:.0f}")
        else:
            # Printable ASCII keysyms equal their code points.
            for char in sys.argv[2]:
                for pressed in (True, False):
                    call(bus, rd_name, rd_session, session, "NotifyKeyboardKeysym",
                         GLib.Variant("(ub)", (ord(char), pressed)))
                    time.sleep(0.02)
            print(f"typed {sys.argv[2]!r}")
        time.sleep(0.2)
    finally:
        call(bus, rd_name, rd_session, session, "Stop")
    return 0


if __name__ == "__main__":
    sys.exit(main())
