"""Decides what discovery (mDNS) may cross, and builds new packets with only that in them."""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

A, PTR, TXT, SRV = 1, 12, 16, 33
ANSWER = 0x8400
MAX_HOSTS = 500
MAX_POINTERS = 64
MAX_LABEL, MAX_NAME, MAX_PACKET = 63, 255, 9000
# In a question this bit asks for an answer to the sender only, which would not reach the relay.
DIRECT_ANSWER = 0x8000
POINTER = 0xC0
HEADER, QUESTION, RECORD = struct.Struct(">6H"), struct.Struct(">2H"), struct.Struct(">2HIH")
SRV_FIXED = 6


@dataclass(frozen=True, slots=True)
class Record:
    """One record of an answer. The target is the name a PTR or SRV record leads to."""

    name: str
    kind: int
    group: int
    ttl: int
    data: bytes
    target: str = ""


def _read_name(packet: bytes, position: int) -> tuple[str, int]:
    labels: list[str] = []
    after = -1
    for _ in range(MAX_POINTERS):
        length = packet[position]
        if length >= POINTER:
            after = position + 2 if after < 0 else after
            position = (length & 0x3F) << 8 | packet[position + 1]
        elif length == 0:
            return ".".join(labels), position + 1 if after < 0 else after
        else:
            # A dot inside a label would come out as two labels, so it is refused.
            label = packet[position + 1 : position + 1 + length].decode()
            if "." in label or len(label.encode()) != length:
                message = "unusual name"
                raise ValueError(message)
            labels.append(label)
            if length > MAX_LABEL or sum(map(len, labels)) + len(labels) > MAX_NAME:
                message = "name too long"
                raise ValueError(message)
            position += 1 + length
    message = "endless name"
    raise ValueError(message)


def _write_name(name: str) -> bytes:
    parts = [label.encode() for label in name.split(".") if label]
    return b"".join(bytes([len(part)]) + part for part in parts) + b"\0"


def parse(packet: bytes) -> tuple[bool, list[tuple[str, int, int]], list[Record]]:
    """Return whether it is an answer, the questions as name, type and class, and the records."""
    _, flags, questions, *counts = HEADER.unpack_from(packet)
    position = HEADER.size
    asked = []
    for _ in range(questions):
        name, position = _read_name(packet, position)
        asked.append((name, *QUESTION.unpack_from(packet, position)))
        position += QUESTION.size
    records = []
    for _ in range(sum(counts)):
        name, position = _read_name(packet, position)
        kind, group, ttl, length = RECORD.unpack_from(packet, position)
        position += RECORD.size
        data = packet[position : position + length]
        if len(data) != length:
            message = "cut off"
            raise ValueError(message)
        target = ""
        if kind in (PTR, SRV):
            target, _ = _read_name(packet, position + (SRV_FIXED if kind == SRV else 0))
        position += length
        records.append(Record(name, kind, group, ttl, data, target))
    return bool(flags & 0x8000), asked, records


def build_answer(records: list[Record]) -> bytes:
    """Build a packet. Names are written in full, because the old packet's shortcuts no longer fit."""
    body = b""
    for record in records:
        data = record.data
        if record.kind == PTR:
            data = _write_name(record.target)
        elif record.kind == SRV:
            data = record.data[:SRV_FIXED] + _write_name(record.target)
        body += _write_name(record.name) + RECORD.pack(record.kind, record.group, record.ttl, len(data)) + data
    return HEADER.pack(0, ANSWER, 0, len(records), 0, 0) + body


def build_query(questions: list[tuple[str, int, int]]) -> bytes:
    """Build a query for the given names, types and classes."""
    body = b"".join(_write_name(name) + QUESTION.pack(kind, group) for name, kind, group in questions)
    return HEADER.pack(0, 0, len(questions), 0, 0, 0) + body


class Filter:
    """Knows the chosen kinds of devices, and the names of the devices found so far."""

    def __init__(self, words: list[str], subnet: ipaddress.IPv4Network) -> None:
        self._words = [word.lower() for word in words]
        self._subnet = subnet
        self._hosts: dict[str, None] = {}

    def query(self, packet: bytes) -> bytes | None:
        """Return the part of a query from the LAN that may go to the Wi-Fi."""
        try:
            is_answer, asked, _ = parse(packet)
        except (IndexError, ValueError, struct.error):
            return None
        allowed = [question for question in asked if self._chosen(question[0]) or question[0].lower() in self._hosts]
        return build_query([(name, kind, group & ~DIRECT_ANSWER) for name, kind, group in allowed]) if allowed and not is_answer else None

    def answer(self, packet: bytes) -> bytes | None:
        """Return the part of an answer from the Wi-Fi that may go to the LAN."""
        try:
            is_answer, _, records = parse(packet)
        except (IndexError, ValueError, struct.error):
            return None
        if not is_answer:
            return None
        for record in records:
            if record.kind == SRV and self._chosen(record.name):
                self._hosts.pop(record.target.lower(), None)
                self._hosts[record.target.lower()] = None
        while len(self._hosts) > MAX_HOSTS:
            del self._hosts[next(iter(self._hosts))]
        allowed = [record for record in records if self._may_pass(record)]
        crossing = build_answer(allowed)
        return crossing if allowed and len(crossing) <= MAX_PACKET else None

    def _may_pass(self, record: Record) -> bool:
        if record.kind == A:
            # An address outside the Wi-Fi would let a device there send LAN traffic anywhere.
            known = self._chosen(record.name) or record.name.lower() in self._hosts
            return known and len(record.data) == 4 and ipaddress.IPv4Address(record.data) in self._subnet
        return record.kind in (PTR, SRV, TXT) and self._chosen(record.name)

    def _chosen(self, name: str) -> bool:
        return any(word in name.lower() for word in self._words)
