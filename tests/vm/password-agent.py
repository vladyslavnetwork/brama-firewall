#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""polkit agent for one process of the test session: answers every password
prompt for PID with the test user's password and logs each prompt, so a
manual scenario can count password dialogs. The GNOME Shell dialog cannot be
driven from a script; an agent registered for a process takes precedence over
the session agent.

usage (inside the session): password-agent.py PID SECONDS
"""
import os
import pty
import re
import select
import sys
import time


def test_password():
    with open("/src/tests/vm/user-data.yaml", encoding="utf-8") as f:
        m = re.search(r"name: brama\s+password: (\S+)", f.read())
    if not m:
        sys.exit("test password not found in user-data.yaml")
    return m.group(1)


def main() -> int:
    target, seconds = sys.argv[1], float(sys.argv[2])
    password = test_password()
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp("pkttyagent", ["pkttyagent", "--process", target])
    print(f"{time.strftime('%T')} agent registered for pid {target}", flush=True)
    prompts, buf, end = 0, b"", time.monotonic() + seconds
    while time.monotonic() < end:
        r, _, _ = select.select([fd], [], [], 0.5)
        if not r:
            continue
        try:
            data = os.read(fd, 1024)
        except OSError:
            break
        buf += data
        if b"assword" in buf:
            prompts += 1
            print(f"{time.strftime('%T')} password prompt #{prompts}", flush=True)
            os.write(fd, (password + "\n").encode())
            buf = b""
    os.kill(pid, 15)
    print(f"{time.strftime('%T')} agent done, prompts: {prompts}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
