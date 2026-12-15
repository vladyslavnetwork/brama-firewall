#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Recon for docs/recon.md §8: does firewalld's authorizeAll() unlock the
other actions, and can a process see its retained authorization with a
non-interactive CheckAuthorization?

Runs inside the brama-test VM, in the user's session:
    systemd-run --user -M brama@ --wait --pipe python3 /src/tests/vm/recon/unlock-check.py [--poll]

The password prompt is answered by a pkttyagent registered for this process
only (the GNOME Shell dialog cannot be driven from a script). The password is
the test-only one from tests/vm/user-data.yaml. Every prompt the agent sees is
counted, so "no new dialog" is measured, not assumed.
"""
import os
import pty
import re
import select
import sys
import threading
import time

from gi.repository import Gio, GLib

FW = "org.fedoraproject.FirewallD1"
FW_PATH = "/org/fedoraproject/FirewallD1"
ACTIONS = ["info", "config.info", "config", "all"]

T0 = time.monotonic()


def log(msg):
    print(f"[{time.monotonic() - T0:7.1f}s] {msg}", flush=True)


def test_password():
    with open("/src/tests/vm/user-data.yaml", encoding="utf-8") as f:
        m = re.search(r"name: brama\s+password: (\S+)", f.read())
    if not m:
        sys.exit("test password not found in user-data.yaml")
    return m.group(1)


class TtyAgent:
    """pkttyagent for this process, answering every prompt with the password."""

    def __init__(self, password):
        self.prompts = 0
        pid, fd = pty.fork()
        if pid == 0:
            os.execvp("pkttyagent", ["pkttyagent", "--process", str(os.getppid())])
        self.pid, self.fd, self.password = pid, fd, password
        threading.Thread(target=self._run, daemon=True).start()
        time.sleep(1.5)  # let it register with polkitd

    def _run(self):
        buf = b""
        while True:
            r, _, _ = select.select([self.fd], [], [], 0.5)
            if not r:
                continue
            try:
                data = os.read(self.fd, 1024)
            except OSError:
                return
            buf += data
            if b"assword" in buf:
                self.prompts += 1
                log(f"agent: password prompt #{self.prompts}")
                os.write(self.fd, (self.password + "\n").encode())
                buf = b""


def check(bus, action, flags=0):
    subject = ("system-bus-name", {"name": GLib.Variant("s", bus.get_unique_name())})
    t = time.monotonic()
    res = bus.call_sync(
        "org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority",
        "org.freedesktop.PolicyKit1.Authority", "CheckAuthorization",
        GLib.Variant("((sa{sv})sa{ss}us)", (subject, f"{FW}.{action}", {}, flags, "")),
        GLib.VariantType("((bba{ss}))"), Gio.DBusCallFlags.NONE, 10000, None)
    (authorized, challenge, details), = res.unpack()
    return authorized, challenge, details, time.monotonic() - t


def show_checks(bus, label):
    for a in ACTIONS:
        ok, ch, det, dt = check(bus, a)
        log(f"{label} CheckAuthorization(flags=0) {a:12} authorized={ok!s:5} challenge={ch!s:5} "
            f"{dict(det)} ({dt * 1000:.0f} ms)")


def fw_call(bus, path, iface, method, args=None, timeout_ms=90000):
    t = time.monotonic()
    try:
        r = bus.call_sync(FW, path, iface, method, args, None,
                          Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION,
                          timeout_ms, None)
        out = str(r)[:90]
    except GLib.Error as err:
        out = "ERROR " + err.message[:120]
    log(f"{iface.removeprefix(FW) or '.'}{'.' if iface != FW else ''}{method}: {out} "
        f"({time.monotonic() - t:.2f} s)")


def main():
    poll = "--poll" in sys.argv
    bus = Gio.bus_get_sync(Gio.BusType.SYSTEM)
    log(f"unique name {bus.get_unique_name()}, pid {os.getpid()}")

    show_checks(bus, "before")

    agent = TtyAgent(test_password())
    fw_call(bus, FW_PATH, FW, "authorizeAll")
    log(f"prompts so far: {agent.prompts}")

    show_checks(bus, "after ")

    before = agent.prompts
    fw_call(bus, FW_PATH, f"{FW}.zone", "getZoneSettings2", GLib.Variant("(s)", ("public",)))
    fw_call(bus, f"{FW_PATH}/config", f"{FW}.config", "getZoneNames")
    fw_call(bus, FW_PATH, FW, "getLogDenied")
    fw_call(bus, FW_PATH, FW, "enablePanicMode")
    fw_call(bus, FW_PATH, FW, "queryPanicMode")
    fw_call(bus, FW_PATH, FW, "disablePanicMode")
    fw_call(bus, FW_PATH, FW, "queryPanicMode")
    log(f"new prompts during the calls above: {agent.prompts - before}")

    # Same process, second connection: is the retained authorization tied to
    # the bus name or to the process?
    addr = Gio.dbus_address_get_for_bus_sync(Gio.BusType.SYSTEM, None)
    bus2 = Gio.DBusConnection.new_for_address_sync(
        addr, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
        | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)
    show_checks(bus2, "conn2 ")

    if not poll:
        return
    unlocked_at = time.monotonic()
    states = {}
    while time.monotonic() - unlocked_at < 20 * 60:
        for a in ("all", "config", "config.info"):
            ok, _, _, _ = check(bus, a)
            if states.get(a, True) and not ok:
                log(f"{a}: authorization expired after {time.monotonic() - unlocked_at:.0f} s")
            states[a] = ok
        if not any(states.values()):
            break
        time.sleep(5)
    show_checks(bus, "expired")
    log(f"prompts in total: {agent.prompts}")
    # After expiry the protected call must fail at once in the app's design,
    # because the app checks first; here we only confirm the check is silent.


if __name__ == "__main__":
    main()
