"""Tests for finding the two networks."""

import ipaddress

import pytest
from bridge.config import Link, Route, SettingsError, choose
from bridge.model import Options

ROUTES: list[Route] = [{"dev": "wlan0", "metric": 600}, {"dev": "end0", "metric": 100}]
LINKS: list[Link] = [
    {"ifname": "end0", "addr_info": [{"family": "inet", "local": "192.168.1.4", "prefixlen": 24}]},
    {"ifname": "wlan0", "addr_info": [{"family": "inet", "local": "10.9.8.5", "prefixlen": 24}]},
]


def test_both_networks_are_found() -> None:
    found = choose({"allowed_sources": ["192.168.1.11", "192.168.1.32/28"]}, ROUTES, LINKS, {"wlan0"})
    assert isinstance(found, Options)
    assert (found.lan, found.wifi, str(found.subnet)) == ("end0", "wlan0", "10.9.8.0/24")
    assert found.sources == (ipaddress.IPv4Network("192.168.1.11/32"), ipaddress.IPv4Network("192.168.1.32/28"))


def test_nobody_is_allowed_by_default() -> None:
    found = choose({}, ROUTES, LINKS, {"wlan0"})
    assert isinstance(found, Options)
    assert found.sources == ()


def test_missing_networks_are_explained() -> None:
    assert "isn't joined" in str(choose({}, ROUTES, LINKS[:1], {"wlan0"}))
    assert "wired" in str(choose({}, ROUTES[:1], LINKS[1:], {"wlan0"}))
    same: list[Link] = [LINKS[0], {"ifname": "wlan0", "addr_info": [{"family": "inet", "local": "192.168.1.5", "prefixlen": 24}]}]
    assert "same network" in str(choose({}, ROUTES, same, {"wlan0"}))


@pytest.mark.parametrize("source", ["192.168.1.10/24", "999.1.1.1", "192.168.1.0/99"])
def test_a_mistyped_source_is_refused(source: str) -> None:
    with pytest.raises(SettingsError, match="not valid"):
        choose({"allowed_sources": [source]}, ROUTES, LINKS, {"wlan0"})


def test_a_stick_that_was_replugged_is_noticed() -> None:
    before: list[Link] = [LINKS[0], {**LINKS[1], "ifindex": 3}]
    after: list[Link] = [LINKS[0], {**LINKS[1], "ifindex": 9}]
    assert choose({}, ROUTES, before, {"wlan0"}) != choose({}, ROUTES, after, {"wlan0"})
