#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Takes a non-interactive screenshot of the GNOME session through
xdg-desktop-portal and copies it to OUTPUT.

usage (inside the session): screenshot.py OUTPUT.png

The test VM must allow screenshots without a dialog once:
    gdbus call --session --dest org.freedesktop.impl.portal.PermissionStore \
      --object-path /org/freedesktop/impl/portal/PermissionStore \
      --method org.freedesktop.impl.portal.PermissionStore.SetPermission \
      screenshot true screenshot "" "['yes']"
(provision.sh cannot do it: the permission store lives in the user session.)
"""
import shutil
import sys
from urllib.parse import unquote, urlparse

from gi.repository import Gio, GLib

PORTAL = "org.freedesktop.portal.Desktop"
PATH = "/org/freedesktop/portal/desktop"


def main() -> int:
    output = sys.argv[1]
    bus = Gio.bus_get_sync(Gio.BusType.SESSION)
    loop = GLib.MainLoop()
    result = {}

    sender = bus.get_unique_name()[1:].replace(".", "_")
    token = "brama_screenshot"
    request = f"/org/freedesktop/portal/desktop/request/{sender}/{token}"

    def on_response(_conn, _sender, _path, _iface, _signal, params):
        code, results = params.unpack()
        result["code"] = code
        result["uri"] = results.get("uri")
        loop.quit()

    bus.signal_subscribe(PORTAL, "org.freedesktop.portal.Request", "Response",
                         request, None, Gio.DBusSignalFlags.NO_MATCH_RULE, on_response)
    bus.call_sync(PORTAL, PATH, "org.freedesktop.portal.Screenshot", "Screenshot",
                  GLib.Variant("(sa{sv})", ("", {
                      "handle_token": GLib.Variant("s", token),
                      "interactive": GLib.Variant("b", False),
                  })), None, Gio.DBusCallFlags.NONE, -1, None)
    GLib.timeout_add_seconds(20, loop.quit)
    loop.run()

    if result.get("code") != 0 or not result.get("uri"):
        print(f"screenshot failed: {result}", file=sys.stderr)
        return 1
    shutil.copyfile(unquote(urlparse(result["uri"]).path), output)
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
