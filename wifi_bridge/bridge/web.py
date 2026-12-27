"""The page in Home Assistant's sidebar and the API."""

from __future__ import annotations

import asyncio
import hmac
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import TYPE_CHECKING

from aiohttp import WSMsgType, web

from .model import MAC

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from .model import State

INGRESS = "172.30.32.2"
PAGE = Path(__file__).parent / "static" / "index.html"


class Web:
    """Serves the state and passes changes on. Every change is pushed to all open pages."""

    def __init__(self, state: State, token: str, refused: IPv4Network, changed: Callable[[str | None], Awaitable[None]]) -> None:
        self._state = state
        self._token = token
        self._refused = refused
        self._changed = changed
        self._pages: set[web.WebSocketResponse] = set()
        self._wake = asyncio.Event()

    def app(self) -> web.Application:
        """Build the web application."""
        app = web.Application(middlewares=[self._guard], client_max_size=4096)
        app.add_routes(
            [
                web.get("/", self._page),
                web.get("/api/state", self._get),
                web.get("/api/live", self._live),
                web.put("/api/bridge", self._put_bridge),
                web.put("/api/devices/{mac}", self._put_device),
            ],
        )
        return app

    def notify(self) -> None:
        """Tell the open pages that something changed."""
        self._wake.set()

    async def push(self) -> None:
        """Send changes to the open pages, several quick ones together."""
        while True:
            await self._wake.wait()
            await asyncio.sleep(0.3)
            self._wake.clear()
            for page in list(self._pages):
                try:
                    await asyncio.wait_for(page.send_json(self._state.snapshot()), 5)
                except (ConnectionError, TimeoutError):
                    self._pages.discard(page)

    @web.middleware
    async def _guard(self, request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]) -> web.StreamResponse:
        # Home Assistant has already checked the login of whoever comes through its sidebar.
        if request.remote != INGRESS:
            if not request.remote or IPv4Address(request.remote) in self._refused:
                raise web.HTTPForbidden(text="Not available from the Wi-Fi.")
            given = request.headers.get("Authorization", "")
            if not self._token or not hmac.compare_digest(given.encode(), f"Bearer {self._token}".encode()):
                await asyncio.sleep(1)  # makes guessing slow
                raise web.HTTPUnauthorized
        return await handler(request)

    async def _page(self, _: web.Request) -> web.StreamResponse:
        return web.FileResponse(PAGE, headers={"Cache-Control": "no-cache"})

    async def _get(self, _: web.Request) -> web.Response:
        return web.json_response(self._state.snapshot())

    async def _live(self, request: web.Request) -> web.WebSocketResponse:
        page = web.WebSocketResponse(heartbeat=25)
        await page.prepare(request)
        await page.send_json(self._state.snapshot())
        self._pages.add(page)
        try:
            async for message in page:
                if message.type is WSMsgType.ERROR:
                    break
        finally:
            self._pages.discard(page)
        return page

    async def _put_bridge(self, request: web.Request) -> web.Response:
        self._state.enabled = await self._flag(request, "enabled")
        await self._changed(None)
        return web.json_response(self._state.snapshot())

    async def _put_device(self, request: web.Request) -> web.Response:
        mac = request.match_info["mac"].lower()
        device = self._state.devices.get(mac) if MAC.match(mac) else None
        if device is None:
            raise web.HTTPNotFound(text="No such device.")
        device.blocked = await self._flag(request, "blocked")
        await self._changed(device.ip)
        return web.json_response(self._state.snapshot())

    @staticmethod
    async def _flag(request: web.Request, name: str) -> bool:
        if request.content_type != "application/json":
            raise web.HTTPUnsupportedMediaType
        try:
            data = await request.json()
        except ValueError as error:
            raise web.HTTPBadRequest(text="Not valid JSON.") from error
        value = data.get(name) if isinstance(data, dict) else None
        if not isinstance(value, bool):
            raise web.HTTPBadRequest(text=f'Expected {{"{name}": true or false}}.')
        return value
