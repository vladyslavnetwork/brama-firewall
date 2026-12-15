#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""A listening socket for the «Listeners» scenarios (docs/tests/04-manual.md,
05-manual.md): TCP accepts and closes connections, UDP echoes datagrams back
so an echo exchange from another machine sees an answer.

usage: listen.py tcp|udp ADDRESS PORT [v6only=0|1] [device=IFACE | --device IFACE]
"""
import socket
import sys


def main() -> int:
    if len(sys.argv) < 4 or sys.argv[1] not in ("tcp", "udp"):
        sys.exit(__doc__)
    kind, address, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    rest = sys.argv[4:]
    options = {}
    while rest:
        arg = rest.pop(0)
        if arg == "--device" and rest:
            options["device"] = rest.pop(0)
        elif "=" in arg:
            key, value = arg.split("=", 1)
            options[key] = value
        else:
            sys.exit(__doc__)
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6 and "v6only" in options:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, int(options["v6only"]))
    if "device" in options:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, options["device"].encode())
    sock.bind((address, port))
    print(f"listening on {kind} {address} {port} {options}", flush=True)
    if kind == "tcp":
        sock.listen()
        while True:
            conn, _ = sock.accept()
            conn.close()
    while True:
        data, peer = sock.recvfrom(2048)
        sock.sendto(data, peer)


if __name__ == "__main__":
    sys.exit(main())
