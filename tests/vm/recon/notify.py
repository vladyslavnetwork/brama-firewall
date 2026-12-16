#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Recon helper: how GNOME Shell shows a GNotification with buttons whose
action carries a parameter (docs/recon.md §10.3).

Runs as APP-ID (its .desktop file must be installed), sends one notification
with BUTTONS buttons, each calling app.classify with ("uuid", "<zone>"), and
a default action app.open; logs every activated action and stays for
SECONDS seconds (0 = exit right after sending).

usage (inside the session): notify.py APP-ID BUTTONS SECONDS [urgent]
"""
import sys
import time

from gi.repository import Gio, GLib


def main() -> int:
    app_id, buttons, seconds = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
    urgent = len(sys.argv) > 4 and sys.argv[4] == "urgent"
    app = Gio.Application(application_id=app_id,
                          flags=Gio.ApplicationFlags.DEFAULT_FLAGS)

    def log(*args):
        print(time.strftime("%H:%M:%S"), *args, flush=True)

    classify = Gio.SimpleAction.new("classify", GLib.VariantType("(ss)"))
    classify.connect("activate", lambda _a, p: log("app.classify", p.unpack()))
    app.add_action(classify)
    opened = Gio.SimpleAction.new("open", GLib.VariantType("s"))
    opened.connect("activate", lambda _a, p: log("app.open", p.unpack()))
    app.add_action(opened)
    app.connect("activate", lambda _a: log("activate"))

    def startup(_app):
        n = Gio.Notification.new("Network test")
        n.set_body("You connected to a test network. What is it?")
        if urgent:
            n.set_priority(Gio.NotificationPriority.URGENT)
        zones = ["home", "work", "public", "trusted", "drop"]
        for zone in zones[:buttons]:
            n.add_button_with_target(zone.capitalize(), "app.classify",
                                     GLib.Variant("(ss)", ("uuid-1", zone)))
        n.set_default_action_and_target("app.open", GLib.Variant("s", "uuid-1"))
        app.send_notification("question", n)
        log("sent", buttons, "buttons", "urgent" if urgent else "normal")
        app.hold()
        GLib.timeout_add(int(seconds * 1000) or 200, lambda: app.release())

    app.connect("startup", startup)
    return app.run([])


if __name__ == "__main__":
    sys.exit(main())
