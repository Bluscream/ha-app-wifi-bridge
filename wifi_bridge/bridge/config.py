"""Reads the app's settings and finds the networks that aren't set by hand."""

from __future__ import annotations

import asyncio
import ipaddress
import json
from pathlib import Path
from typing import TypedDict

from .model import Options
from .system import run


class SettingsError(Exception):
    """Something in the settings has to be corrected by the user."""


class Route(TypedDict, total=False):
    """A default route in the output of "ip -j route"."""

    dev: str
    metric: int


class Address(TypedDict, total=False):
    """An address in the output of "ip -j address"."""

    family: str
    local: str
    prefixlen: int


class Link(TypedDict, total=False):
    """An interface in the output of "ip -j address"."""

    ifname: str
    ifindex: int
    addr_info: list[Address]


def networks(values: object) -> tuple[ipaddress.IPv4Network, ...]:
    """Turn addresses from the settings into networks; a single address counts as one device."""
    return tuple(network(v) for v in values) if isinstance(values, list) else ()


def network(value: object) -> ipaddress.IPv4Network:
    """Read one network, and refuse one that says more than was probably meant."""
    try:
        return ipaddress.IPv4Network(str(value))
    except ValueError as error:
        message = f'"{value}" in the settings is not valid. Use an address like 192.168.1.10 or a network like 192.168.1.0/24.'
        raise SettingsError(message) from error


def choose(settings: dict[str, object], routes: list[Route], links: list[Link], wireless: set[str]) -> Options | str:
    """Return the settings with everything filled in, or what is still missing."""
    subnets = {
        str(link.get("ifname")): ipaddress.IPv4Network(f"{a['local']}/{a['prefixlen']}", strict=False)
        for link in links
        for a in link.get("addr_info", [])
        if a.get("family") == "inet"
    }
    wifi = str(settings.get("wifi_interface") or next((name for name in sorted(subnets) if name in wireless), ""))
    if wifi not in subnets:
        return f"Home Assistant isn't joined to a Wi-Fi network{f' on {wifi}' if wifi else ''}."
    by_metric = sorted(routes, key=lambda route: route.get("metric", 0))
    lan = str(settings.get("lan_interface") or next((r["dev"] for r in by_metric if r.get("dev") and r["dev"] not in wireless), ""))
    if lan not in subnets or lan == wifi:
        return "Home Assistant has no wired network connection."
    own = settings.get("wifi_subnet")
    subnet = network(own) if own else subnets[wifi]
    if subnet.overlaps(subnets[lan]):
        return f"LAN and Wi-Fi are the same network ({subnet}), so there is nothing to bridge."
    details = {str(link.get("ifname")): link for link in links}
    address = next(a["local"] for a in details[lan]["addr_info"] if a.get("family") == "inet")
    return Options(networks(settings.get("allowed_sources")), lan, wifi, subnet, address, details[wifi].get("ifindex", 0), subnets[wifi])


def wireless_interfaces() -> set[str]:
    """Return the names of the Wi-Fi interfaces."""
    return {path.parent.name for path in Path("/sys/class/net").glob("*/phy80211")}


async def detect(settings: dict[str, object]) -> Options | str:
    """Look at the networks as they are now."""
    return choose(
        settings,
        json.loads(await run("ip", "-j", "-4", "route", "show", "default") or "[]"),
        json.loads(await run("ip", "-j", "-4", "address")),
        wireless_interfaces(),
    )


async def wait_for_options(settings: dict[str, object]) -> Options:
    """Wait until both networks are there; at boot the Wi-Fi may need longer than this app."""
    last = ""
    while True:
        found = await detect(settings)
        if isinstance(found, Options):
            return found
        if found != last:
            print(f"Waiting: {found}")
            last = found
        await asyncio.sleep(5)
