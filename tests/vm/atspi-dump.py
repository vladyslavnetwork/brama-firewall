#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Prints the accessibility tree (role and name) of a running application,
so a test can check what the window really shows without a screenshot, or
activates a widget by its name.

usage: atspi-dump.py APPLICATION-NAME [--click NAME [--last] [--in CONTAINER]]
       (inside the GNOME session)

--last activates the last visible widget of that name instead of the first,
e.g. the button of a dialog named like the button that opened it.
--in looks only inside the first visible element called CONTAINER, e.g. the
«Add» button of one row of a list.
"""
import sys

import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi, GLib  # noqa: E402


def visible(node):
    states = node.get_state_set()
    return states.contains(Atspi.StateType.SHOWING)


def dump(node, depth=0):
    try:
        name = node.get_name()
        role = node.get_role_name()
    except GLib.Error:
        # Removed while the tree was walked (the page re-rendered).
        return
    if depth >= 1 and not visible(node):
        return
    if name or depth < 2:
        extra = ""
        states = node.get_state_set()
        if states.contains(Atspi.StateType.CHECKED) or states.contains(Atspi.StateType.SELECTED) \
                or states.contains(Atspi.StateType.PRESSED):
            extra = " [selected]"
        if not states.contains(Atspi.StateType.SENSITIVE):
            extra += " [insensitive]"
        print(f"{'  ' * depth}{role}: {name}{extra}")
    for i in range(node.get_child_count()):
        child = node.get_child_at_index(i)
        if child is not None:
            dump(child, depth + 1)


def find_all(node, name, found):
    if node.get_name() == name and visible(node) and node.get_role_name() != "label" \
            and node.get_action_iface() is not None:
        found.append(node)
    for i in range(node.get_child_count()):
        child = node.get_child_at_index(i)
        if child is not None:
            find_all(child, name, found)
    return found


def find_containers(node, name, found):
    """Visible elements called NAME; the same name may appear in a page and
    in a dialog over it."""
    if node.get_name() == name and visible(node):
        found.append(node)
    for i in range(node.get_child_count()):
        child = node.get_child_at_index(i)
        if child is not None:
            find_containers(child, name, found)
    return found


def click(node):
    action = node.get_action_iface()
    if action is None or action.get_n_actions() == 0:
        print(f"{node.get_role_name()} has no action", file=sys.stderr)
        return 1
    label = f"{node.get_role_name()}: {node.get_name()}"
    action.do_action(0)
    # The widget may be gone right after (the page re-renders).
    print(f"activated {label}")
    return 0


def main() -> int:
    wanted = sys.argv[1]
    desktop = Atspi.get_desktop(0)
    for i in range(desktop.get_child_count()):
        app = desktop.get_child_at_index(i)
        if app is None or app.get_name() != wanted:
            continue
        if len(sys.argv) > 3 and sys.argv[2] == "--click":
            roots = [app]
            if "--in" in sys.argv[4:]:
                roots = find_containers(app, sys.argv[sys.argv.index("--in") + 1], [])
            found = []
            for root in roots:
                found = find_all(root, sys.argv[3], [])
                if found:
                    break
            if "--last" in sys.argv[4:]:
                found.reverse()
            if not found:
                print(f"no visible widget named {sys.argv[3]!r}", file=sys.stderr)
                return 1
            return click(found[0])
        dump(app)
        return 0
    print(f"application {wanted!r} not found on the accessibility bus", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
