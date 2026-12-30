"""One-way mDNS relay: lets the LAN discover the chosen kinds of devices on the Wi-Fi.

Only the parts of queries and answers about such devices cross (see discovery.py), so other names from the LAN never reach the Wi-Fi.
"""

from __future__ import annotations

import asyncio
import socket
import struct
from contextlib import suppress
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

    from .discovery import Filter

GROUP, PORT = "224.0.0.251", 5353
# Also joins the group again after the Wi-Fi adapter was away.
REOPEN_SECONDS = 60


def _open(interface: str, *, heard_here: bool) -> socket.socket:
    """Join the mDNS group on one interface. If heard_here, programs on this machine also receive what is sent."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        member = struct.pack("@4s4si", socket.inet_aton(GROUP), b"\0" * 4, socket.if_nametoindex(interface))
        s.setblocking(False)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\0")
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, member)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, member)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, int(heard_here))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        s.bind((GROUP, PORT))
    except OSError:
        s.close()
        raise
    return s


async def relay(lan: str, wifi: str, allowed: Filter, is_on: Callable[[], bool]) -> None:
    """Pass discovery on for as long as the app runs."""
    loop = asyncio.get_running_loop()

    def forward(source: socket.socket, target: socket.socket, choose: Callable[[bytes], bytes | None]) -> None:
        with suppress(OSError):  # a lost packet is normal for mDNS, and a lost interface is joined again below
            packet = choose(source.recv(9000))
            if packet is not None and is_on():
                target.sendto(packet, (GROUP, PORT))

    while True:
        # Home Assistant runs on this machine and usually listens on the LAN only. The relay hears its own answers there
        # too, but passes only queries on from the LAN, so nothing goes round in circles.
        inner = _open(lan, heard_here=True)
        try:
            outer = _open(wifi, heard_here=False)
            try:
                loop.add_reader(inner, forward, inner, outer, allowed.query)
                loop.add_reader(outer, forward, outer, inner, allowed.answer)
                await asyncio.sleep(REOPEN_SECONDS)
            finally:
                loop.remove_reader(inner)
                loop.remove_reader(outer)
                outer.close()
        finally:
            inner.close()
