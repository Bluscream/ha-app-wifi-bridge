"""Starts the bridge: the rules, the live reports, the discovery relay and the page."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import signal
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import aiohttp
from aiohttp import web

from .config import SettingsError, detect, wait_for_options
from .discovery import Filter
from .model import MAC, Flow, Options, State, parse_flow, parse_neighbour
from .names import follow_names
from .relay import relay
from .system import Firewall, follow, run
from .web import Web

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Coroutine

DATA = Path("/data")
SAVED = DATA / "state.json"
CHECK_SECONDS = 30
RETRY_SECONDS = 10
SUPERVISOR_SIDE = "172.30.32.1"


def load_state() -> State:
    """Read the saved state. If it is damaged the bridge starts switched off, because blocks may be lost."""
    if not SAVED.exists():
        return State()
    try:
        saved = json.loads(SAVED.read_text())
        blocked = {mac: str(ipaddress.IPv4Address(ip)) for mac, ip in saved["blocked"].items() if MAC.match(mac)}
        return State(enabled=saved["enabled"] is True, blocked=blocked)
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"The saved state is damaged ({error!r}). The bridge is switched off. Check your blocks, then switch it on.")
        return State(enabled=False)


def save_state(state: State) -> None:
    """Replace the saved state in one step."""
    temporary = SAVED.with_suffix(".new")
    with temporary.open("w") as file:
        json.dump(state.saved(), file)
        file.flush()
        os.fsync(file.fileno())
    temporary.replace(SAVED)


class Bridge:
    """Connects the parts, for as long as the networks stay the same."""

    def __init__(self, settings: dict[str, object], options: Options) -> None:
        self.settings = settings
        self.options = options
        words = settings.get("discovery")
        self.discovery = [str(word) for word in words] if isinstance(words, list) else []
        self.state = load_state()
        self.state.allowed = [str(s.network_address) if s.num_addresses == 1 else str(s) for s in options.sources]
        self.state.network = str(options.subnet)
        self.firewall = Firewall(self.options, self.state)
        self.api_port = int(str(settings["api_port"]))
        self.token = str(settings.get("api_token") or "")
        self.web = Web(self.state, self.token, options.wifi_network, self.changed)

    async def changed(self, ip: str | None) -> None:
        """Save and apply a change made on the page or through the API."""
        save_state(self.state)
        self.web.notify()
        await self.firewall.apply()
        if ip is not None:
            await self.firewall.end_connections(ip)

    async def watch_flows(self) -> None:
        """Follow the kernel's reports about connections."""
        command = ("conntrack", "-E", "-e", "NEW,UPDATES,DESTROY", "-o", "id", "--buffer-size", "2097152")
        while True:
            async with follow(*command) as reports:
                listed = (await run("conntrack", "-L", "-o", "id")).splitlines()
                self.state.keep_only([flow for line in listed if (flow := self._flow(line))])
                self.web.notify()
                async for line in reports:
                    flow = self._flow(line.decode())
                    if flow is not None:
                        self.state.saw_flow(flow)
                        self.web.notify()
            # It ends when more was reported than it could take; then the list is read again.
            await asyncio.sleep(2)

    def _flow(self, line: str) -> Flow | None:
        return parse_flow(line, self.options)

    async def watch_neighbours(self) -> None:
        """Follow which device has which address."""
        while True:
            async with follow("ip", "-4", "monitor", "neigh", "dev", self.options.wifi) as reports:
                for listed in (await run("ip", "-4", "neigh", "show", "dev", self.options.wifi)).splitlines():
                    await self._neighbour(listed)
                async for line in reports:
                    await self._neighbour(line.decode())
            await asyncio.sleep(2)

    async def _neighbour(self, line: str) -> None:
        found = parse_neighbour(line)
        if found is not None and ipaddress.IPv4Address(found[0]) in self.options.subnet:
            if self.state.saw_neighbour(*found):
                await self.changed(found[0])
            self.web.notify()

    async def relay_discovery(self) -> None:
        """Pass discovery on while the bridge is on and somebody may use it."""
        if self.discovery and self.options.sources:
            allowed = Filter(self.discovery, self.options.subnet)
            await relay(self.options.lan, self.options.wifi, allowed, lambda: self.state.enabled)

    async def guard_rules(self) -> None:
        """Notice when Docker has put its own rules first again."""
        while True:
            await asyncio.sleep(CHECK_SECONDS)
            await self.firewall.ensure()

    async def follow_names(self) -> None:
        """Keep the names current."""
        await follow_names(self._renamed)

    def _renamed(self, names: dict[str, str]) -> None:
        self.state.names = names
        self.web.notify()

    async def serve(self) -> None:
        """Offer the page to Home Assistant, and the API to the LAN if a token is set."""
        runner = web.AppRunner(self.web.app(), shutdown_timeout=2)
        await runner.setup()
        try:
            await web.TCPSite(runner, SUPERVISOR_SIDE, await ingress_port()).start()
            if self.token:
                await web.TCPSite(runner, self.options.lan_address, self.api_port).start()
            await self.web.push()
        finally:
            await runner.cleanup()

    async def until_networks_change(self) -> None:
        """Return once the interfaces or their networks are different ones."""
        while True:
            await asyncio.sleep(CHECK_SECONDS)
            try:
                found = await detect(self.settings)
            except (RuntimeError, OSError, ValueError) as error:
                print(f"The networks could not be checked: {error}")
                continue
            if isinstance(found, Options) and found != self.options:
                print("The networks have changed.")
                return

    async def run(self) -> None:
        """Run until the networks change or this is cancelled."""
        try:
            await self.firewall.apply()
            allowed = ", ".join(self.state.allowed) or "nobody yet"
            print(f"Bridge: {allowed} ({self.options.lan}) -> {self.options.subnet} ({self.options.wifi})")
            parts = (self.watch_flows, self.watch_neighbours, self.relay_discovery, self.guard_rules, self.serve, self.follow_names)
            tasks = [asyncio.create_task(keep_going(part)) for part in parts]
            try:
                await self.until_networks_change()
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            await to_the_end(self.firewall.remove())
            print("The bridge is down.")


async def to_the_end(work: Coroutine[None, None, None]) -> None:
    """Finish the work even if the app is told to stop meanwhile, and stop only then."""
    task = asyncio.create_task(work)
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
    task.result()
    if cancelled:
        raise asyncio.CancelledError


async def keep_going(part: Callable[[], Awaitable[None]]) -> None:
    """Start a part again after a failure. The rules stay in place meanwhile."""
    while True:
        try:
            await part()
        except Exception as error:
            print(f"{getattr(part, '__name__', 'A part')} failed and is started again: {error!r}")
            await asyncio.sleep(RETRY_SECONDS)
        else:
            return


async def ingress_port() -> int:
    """Ask the Supervisor which port it chose for the page."""
    headers = {"Authorization": f"Bearer {os.environ['SUPERVISOR_TOKEN']}"}
    async with aiohttp.ClientSession(headers=headers) as session, session.get("http://supervisor/addons/self/info") as answer:
        return int((await answer.json())["data"]["ingress_port"])


async def bridge_forever(settings: dict[str, object]) -> None:
    """Set the bridge up again whenever the networks change."""
    while True:
        await Bridge(settings, await wait_for_options(settings)).run()


async def main() -> None:
    """Run until the app is stopped."""
    work = asyncio.create_task(bridge_forever(json.loads((DATA / "options.json").read_text())))

    def stop() -> None:
        # Only once, because a second time would interrupt the removal of the rules.
        if not work.cancelling():
            work.cancel()

    for number in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(number, stop)
    try:
        await work
    except asyncio.CancelledError:
        print("Stopped.")
    except SettingsError as error:
        sys.exit(str(error))


asyncio.run(main())
