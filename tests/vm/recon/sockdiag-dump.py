#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Recon for task 04: dumps listening sockets through NETLINK_SOCK_DIAG and
interface addresses through NETLINK_ROUTE as an unprivileged user, and checks
that the cgroup id the kernel reports is the inode of the cgroup v2
directory.

usage: sockdiag-dump.py [FIXTURE-DIR]
With FIXTURE-DIR, the raw netlink replies are saved there for the brama-sys
parser tests.
"""
import os
import socket
import struct
import sys

NETLINK_SOCK_DIAG = 4
NETLINK_ROUTE = 0
SOCK_DIAG_BY_FAMILY = 20
RTM_GETADDR, RTM_GETLINK = 22, 18
NLM_F_REQUEST, NLM_F_DUMP = 0x1, 0x300
NLMSG_ERROR, NLMSG_DONE = 2, 3
TCP_LISTEN, TCP_CLOSE = 10, 7
INET_DIAG_SKV6ONLY, INET_DIAG_CGROUP_ID = 11, 21


def dump(protocol, msg_type, body):
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, protocol)
    s.bind((0, 0))
    header = struct.pack("=IHHII", 16 + len(body), msg_type, NLM_F_REQUEST | NLM_F_DUMP, 1, 0)
    s.send(header + body)
    raw = b""
    while True:
        chunk = s.recv(65536)
        raw += chunk
        done = False
        off = 0
        while off < len(chunk):
            length, kind = struct.unpack_from("=IH", chunk, off)
            if kind in (NLMSG_DONE, NLMSG_ERROR):
                done = True
            off += (length + 3) & ~3
        if done:
            return raw


def messages(raw):
    off = 0
    while off < len(raw):
        length, kind = struct.unpack_from("=IH", raw, off)
        yield kind, raw[off + 16:off + length]
        off += (length + 3) & ~3


def attrs(data):
    off = 0
    while off + 4 <= len(data):
        length, kind = struct.unpack_from("=HH", data, off)
        yield kind, data[off + 4:off + length]
        off += (length + 3) & ~3


def cgroup_paths():
    paths = {}
    for root, dirs, _ in os.walk("/sys/fs/cgroup"):
        for d in dirs:
            path = os.path.join(root, d)
            try:
                paths[os.stat(path).st_ino] = path[len("/sys/fs/cgroup"):]
            except OSError:
                pass
    paths[os.stat("/sys/fs/cgroup").st_ino] = "/"
    return paths


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else None
    paths = cgroup_paths()
    found = missing = 0
    for family, fname in ((socket.AF_INET, "4"), (socket.AF_INET6, "6")):
        for proto, pname, states in ((socket.IPPROTO_TCP, "tcp", 1 << TCP_LISTEN),
                                     (socket.IPPROTO_UDP, "udp", 1 << TCP_CLOSE)):
            body = struct.pack("=BBBxI", family, proto, 0, states) + bytes(48)
            raw = dump(NETLINK_SOCK_DIAG, SOCK_DIAG_BY_FAMILY, body)
            if out:
                with open(f"{out}/sockdiag-{pname}{fname}.bin", "wb") as f:
                    f.write(raw)
            for kind, msg in messages(raw):
                if kind != SOCK_DIAG_BY_FAMILY:
                    continue
                fam, state = msg[0], msg[1]
                sport = struct.unpack_from(">H", msg, 4)[0]
                src = msg[8:12] if fam == socket.AF_INET else msg[8:24]
                ifindex, = struct.unpack_from("=I", msg, 40)
                uid, inode = struct.unpack_from("=II", msg, 64)
                v6only = cgroup = None
                for akind, data in attrs(msg[72:]):
                    if akind == INET_DIAG_SKV6ONLY:
                        v6only = data[0]
                    elif akind == INET_DIAG_CGROUP_ID:
                        cgroup, = struct.unpack("=Q", data[:8])
                path = paths.get(cgroup)
                found += path is not None
                missing += path is None
                addr = socket.inet_ntop(fam, src)
                print(f"{pname}{fname} state={state} {addr}:{sport} if={ifindex} uid={uid} "
                      f"ino={inode} v6only={v6only} cgroup={cgroup} -> {path}")
    print(f"cgroup ids resolved by directory inode: {found}, not resolved: {missing}")

    raw = dump(NETLINK_ROUTE, RTM_GETLINK, bytes(16))
    if out:
        with open(f"{out}/rtm-getlink.bin", "wb") as f:
            f.write(raw)
    for kind, msg in messages(raw):
        if kind != 16:
            continue
        index, flags = struct.unpack_from("=iI", msg, 4)
        name = dict(attrs(msg[16:])).get(3, b"").rstrip(b"\0").decode()
        print(f"link if={index} {name} loopback={bool(flags & 0x8)}")

    raw = dump(NETLINK_ROUTE, RTM_GETADDR, struct.pack("=BBBBI", 0, 0, 0, 0, 0))
    if out:
        with open(f"{out}/rtm-getaddr.bin", "wb") as f:
            f.write(raw)
    for kind, msg in messages(raw):
        if kind != 20:
            continue
        fam, plen, _, scope, index = struct.unpack_from("=BBBBI", msg, 0)
        values = dict(attrs(msg[8:]))
        addr = values.get(2) or values.get(1)
        print(f"addr if={index} {socket.inet_ntop(fam, addr)}/{plen} scope={scope}")


if __name__ == "__main__":
    main()
