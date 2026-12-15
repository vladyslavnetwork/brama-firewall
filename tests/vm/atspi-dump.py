#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Prints the accessibility tree (role and name) of a running application,
so a test can check what the window really shows without a screenshot.

usage: atspi-dump.py APPLICATION-NAME   (run inside the GNOME session)
"""
import sys

import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi  # noqa: E402


def dump(node, depth=0):
    name = node.get_name()
    role = node.get_role_name()
    if name or depth < 2:
        print(f"{'  ' * depth}{role}: {name}")
    for i in range(node.get_child_count()):
        child = node.get_child_at_index(i)
        if child is not None:
            dump(child, depth + 1)


def main() -> int:
    wanted = sys.argv[1]
    desktop = Atspi.get_desktop(0)
    for i in range(desktop.get_child_count()):
        app = desktop.get_child_at_index(i)
        if app is not None and app.get_name() == wanted:
            dump(app)
            return 0
    print(f"application {wanted!r} not found on the accessibility bus", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
