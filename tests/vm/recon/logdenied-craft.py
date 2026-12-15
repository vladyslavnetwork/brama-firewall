#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Crafted packets for the LogDenied reconnaissance (docs/recon.md §9).

Run as root inside the network namespace `brama-t` of the VLAN stand
(docs/recon.md §9.4): the VM is 10.97.0.1 / fd99::1 on veth-brama.10.

- TCP with SYN and FIN together: conntrack marks it invalid (STATE_INVALID_DROP);
- ICMP port-unreachable about a datagram that was never sent: an error
  related to no connection, also invalid, with the quoted packet in brackets;
- UDP from 2001:db8::5, which the VM routes elsewhere: rpfilter_DROP.
"""
import socket
import struct

VM4, NS4 = "10.97.0.1", "10.97.0.2"
VM6, SPOOF6 = "fd99::1", "2001:db8::5"


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def tcp_syn_fin() -> None:
    src, dst = socket.inet_aton(NS4), socket.inet_aton(VM4)
    header = struct.pack("!HHIIBBHHH", 40000, 5556, 1, 0, 5 << 4, 0x03, 64240, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(header))
    header = header[:16] + struct.pack("!H", checksum(pseudo + header)) + header[18:]
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP) as s:
        s.sendto(header, (VM4, 0))


def icmp_error_about_nothing() -> None:
    # The quoted packet: UDP 10.97.0.1:5353 -> 10.97.0.2:9 that never existed.
    udp = struct.pack("!HHHH", 5353, 9, 8, 0)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 28, 1, 0, 64, socket.IPPROTO_UDP, 0,
        socket.inet_aton(VM4), socket.inet_aton(NS4),
    )
    body = ip + udp
    icmp = struct.pack("!BBHI", 3, 3, 0, 0) + body
    icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as s:
        s.sendto(icmp, (VM4, 0))


def spoofed_ipv6() -> None:
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
        s.bind((SPOOF6, 0))
        s.sendto(b"rpfilter", (VM6, 7000))


def main() -> None:
    for probe in (tcp_syn_fin, icmp_error_about_nothing, spoofed_ipv6):
        try:
            probe()
            print(f"{probe.__name__}: sent")
        except OSError as error:
            print(f"{probe.__name__}: {error}")


if __name__ == "__main__":
    main()
