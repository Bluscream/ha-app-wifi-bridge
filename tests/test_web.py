"""Tests for who may use the page and the API."""

import asyncio
import ipaddress
from unittest.mock import PropertyMock, patch

from aiohttp.test_utils import TestClient, TestServer
from aiohttp.web import BaseRequest
from bridge.model import State
from bridge.web import INGRESS, Web

MAC = "02:00:00:00:00:16"


async def _status(remote: str, token: str, header: str) -> int:
    async def changed(_: str | None) -> None: ...

    page = Web(State(), token, ipaddress.IPv4Network("10.9.8.0/24"), changed)
    async with TestClient(TestServer(page.app())) as client:
        with patch.object(BaseRequest, "remote", new_callable=PropertyMock, return_value=remote):
            return (await client.get("/api/state", headers={"Authorization": header})).status


def status(remote: str, token: str = "secret", header: str = "") -> int:  # noqa: S107 - a made-up token
    return asyncio.run(_status(remote, token, header))


def test_only_home_assistant_and_the_token_get_in() -> None:
    assert status(INGRESS) == 200
    assert status("192.168.1.11") == 401
    assert status("192.168.1.11", header="Bearer wrong") == 401
    assert status("192.168.1.11", header="Bearer secret") == 200
    assert status("192.168.1.11", token="", header="Bearer ") == 401


def test_the_wifi_never_gets_in() -> None:
    assert status("10.9.8.66", header="Bearer secret") == 403
