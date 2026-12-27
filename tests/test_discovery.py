"""Tests for what discovery lets through."""

import ipaddress
import struct

from bridge.discovery import PTR, SRV, TXT, A, Filter, Record, build_answer, build_query, parse

SERVICE = "_esphomelib._tcp.local"
KITCHEN = [
    Record(SERVICE, PTR, 1, 120, b"", f"kitchen.{SERVICE}"),
    Record(f"kitchen.{SERVICE}", SRV, 1, 120, struct.pack(">3H", 0, 0, 6053), "kitchen.local"),
    Record(f"kitchen.{SERVICE}", TXT, 1, 120, b"\x03a=b"),
    Record("kitchen.local", A, 1, 120, bytes([10, 9, 8, 7])),
]


def new() -> Filter:
    return Filter(["esphome"], ipaddress.IPv4Network("10.9.8.0/24"))


def names(packet: bytes | None) -> list[tuple[str, int]]:
    return [(record.name, record.kind) for record in parse(packet)[2]] if packet else []


def test_a_chosen_device_is_found_completely() -> None:
    allowed = new()
    assert allowed.query(build_query([(SERVICE, PTR, 1)])) == build_query([(SERVICE, PTR, 1)])
    assert allowed.answer(build_answer(KITCHEN)) == build_answer(KITCHEN)


def test_its_name_can_be_asked_for_later() -> None:
    allowed = new()
    question = build_query([("Kitchen.local", A, 1)])
    assert allowed.query(question) is None
    allowed.answer(build_answer(KITCHEN))
    assert allowed.query(question) == question


def test_only_the_chosen_part_crosses() -> None:
    other = Record("_http._tcp.local", PTR, 1, 120, b"", "kitchen._http._tcp.local")
    assert len(names(new().answer(build_answer([*KITCHEN, other])))) == len(KITCHEN)
    mixed = build_query([("_ipp._tcp.local", PTR, 1), (SERVICE, PTR, 1)])
    assert new().query(mixed) == build_query([(SERVICE, PTR, 1)])


def test_a_name_cannot_be_pointed_outside_the_wifi() -> None:
    outside = bytes([203, 0, 113, 9])
    by_ptr = [Record(SERVICE, PTR, 1, 120, b"", "server.local"), Record("server.local", A, 1, 120, outside)]
    assert names(new().answer(build_answer(by_ptr))) == [(SERVICE, PTR)]
    by_srv = [Record(f"x.{SERVICE}", SRV, 1, 120, bytes(6), "server.local"), Record("server.local", A, 1, 120, outside)]
    assert names(new().answer(build_answer(by_srv))) == [(f"x.{SERVICE}", SRV)]
    ipv6 = [by_srv[0], Record("server.local", 28, 1, 120, bytes(16))]
    assert names(new().answer(build_answer(ipv6))) == [(f"x.{SERVICE}", SRV)]
    assert new().answer(build_answer([Record("server.local", TXT, 1, 120, b"\x07esphome")])) is None


def test_shortened_names_are_understood() -> None:
    body = b"\x0b_esphomelib\x04_tcp\x05local\0" + struct.pack(">2HIH", PTR, 1, 120, 10) + b"\x07kitchen\xc0\x0c"
    packet = struct.pack(">6H", 0, 0x8400, 0, 1, 0, 0) + body
    crossed = new().answer(packet)
    assert crossed is not None
    assert parse(crossed)[2][0].target == f"kitchen.{SERVICE}"


def test_everybody_gets_the_answer() -> None:
    assert new().query(build_query([(SERVICE, PTR, 0x8001)])) == build_query([(SERVICE, PTR, 1)])


def test_blown_up_packets_are_dropped() -> None:
    assert new().answer(build_answer([Record("a" * 64 + f".{SERVICE}", TXT, 1, 120, b"")])) is None
    long = Record(".".join(["b" * 60] * 3) + f".{SERVICE}", TXT, 1, 120, b"")
    assert new().answer(build_answer([long])) is not None
    assert new().answer(build_answer([long] * 60)) is None


def test_wrong_direction_and_junk_are_dropped() -> None:
    assert new().answer(build_query([(SERVICE, PTR, 1)])) is None
    assert new().query(build_answer(KITCHEN)) is None
    assert new().answer(build_answer(KITCHEN)[:-3]) is None
    assert new().answer(b"esphome") is None
    assert new().answer(struct.pack(">6H", 0, 0x8400, 0, 1, 0, 0) + b"\xc0\x0c") is None
