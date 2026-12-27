"""Reads device names from Home Assistant, and again whenever its device list changes."""

from __future__ import annotations

import asyncio
import os
from typing import TYPE_CHECKING, TypedDict

import aiohttp

from .model import MAC

if TYPE_CHECKING:
    from collections.abc import Callable

URL = "ws://supervisor/core/websocket"


class RegistryDevice(TypedDict, total=False):
    """The parts of a Home Assistant device used here. Some devices come without connections."""

    name: str | None
    name_by_user: str | None
    connections: list[list[str]]


class EntityState(TypedDict):
    """The parts of a Home Assistant state used here."""

    entity_id: str
    attributes: dict[str, object]


def names_from(devices: list[RegistryDevice], states: list[EntityState]) -> dict[str, str]:
    """Map hardware addresses to names. A real device's name wins over the router's name for it."""
    names: dict[str, str] = {}
    for state in states:
        mac = str(state["attributes"].get("mac", state["attributes"].get("mac_address", ""))).lower()
        if state["entity_id"].startswith("device_tracker.") and MAC.match(mac):
            names[mac] = str(state["attributes"].get("friendly_name", ""))
    for device in devices:
        name = device.get("name_by_user") or device.get("name")
        for kind, value in (c for c in device.get("connections", []) if len(c) == 2):
            if kind == "mac" and name:
                names[value.lower()] = name
    return names


async def follow_names(update: Callable[[dict[str, str]], None]) -> None:
    """Keep the names current for as long as the app runs."""
    while True:
        try:
            await _session(update)
        except (aiohttp.ClientError, TimeoutError, KeyError, TypeError, ValueError) as error:
            print(f"No device names from Home Assistant right now: {error!r}")
        await asyncio.sleep(30)


async def _session(update: Callable[[dict[str, str]], None]) -> None:
    async with aiohttp.ClientSession() as session, session.ws_connect(URL, max_msg_size=0, heartbeat=30) as ws:
        await ws.receive_json()
        await ws.send_json({"type": "auth", "access_token": os.environ["SUPERVISOR_TOKEN"]})
        if (await ws.receive_json())["type"] != "auth_ok":
            return
        await ws.send_json({"id": 1, "type": "subscribe_events", "event_type": "device_registry_updated"})
        number = 1
        waiting: dict[int, str] = {}
        devices: list[RegistryDevice] = []

        async def ask() -> None:
            nonlocal number
            for kind in ("config/device_registry/list", "get_states"):
                number += 1
                waiting[number] = kind
                await ws.send_json({"id": number, "type": kind})

        await ask()
        async for message in ws:
            data = message.json()
            if data["type"] == "event" and not waiting:
                await ask()
            kind = waiting.pop(data["id"], "") if data["type"] == "result" else ""
            if kind == "config/device_registry/list":
                devices = data["result"]
            elif kind == "get_states":
                update(names_from(devices, data["result"]))
