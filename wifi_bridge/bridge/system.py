"""Talks to the kernel: firewall rules, and the live reports about connections and neighbours."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING

from .model import CHAIN, Options, State, rules

if TYPE_CHECKING:
    from collections.abc import AsyncIterator


async def run(*command: str, stdin: str = "", check: bool = True) -> str:
    """Run a program and return its output."""
    process = await asyncio.create_subprocess_exec(
        *command,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await process.communicate(stdin.encode())
    except asyncio.CancelledError:
        # A half-finished change must not go on after the caller has cleaned up.
        if process.stdin is not None:
            process.stdin.close()
        await process.wait()
        raise
    if check and process.returncode != 0:
        message = f"{command[0]} failed: {err.decode().strip()}"
        raise RuntimeError(message)
    return out.decode()


@asynccontextmanager
async def follow(*command: str) -> AsyncIterator[asyncio.StreamReader]:
    """Start a program that keeps reporting, and give access to its lines."""
    process = await asyncio.create_subprocess_exec(*command, stdout=asyncio.subprocess.PIPE)
    assert process.stdout is not None  # noqa: S101 - narrows the type; PIPE guarantees it
    try:
        # Gives it time to subscribe, so that nothing is missed between a list read now and the reports.
        await asyncio.sleep(0.5)
        yield process.stdout
    finally:
        if process.returncode is None:
            process.kill()
        await process.wait()


class Firewall:
    """Owns the bridge's rules. Docker's own policy for forwarded traffic on this host is DROP."""

    def __init__(self, options: Options, state: State) -> None:
        self._options = options
        self._state = state
        self._lock = asyncio.Lock()
        self._current = False

    async def apply(self) -> None:
        """Bring the rules in line with the state."""
        async with self._lock:
            self._current = False
            await run("iptables-restore", "-w", "--noflush", stdin=rules(self._options, self._state))
            await self._hook()
            self._current = True

    async def ensure(self) -> None:
        """Repair the rules if something else changed them, as Docker does when it restarts."""
        forward = (await run("iptables", "-w", "-S", "FORWARD")).splitlines()
        nat = (await run("iptables", "-w", "-t", "nat", "-S", "POSTROUTING")).splitlines()
        if not self._current or forward[1:2] != [f"-A FORWARD -j {CHAIN}"] or f"-A POSTROUTING -j {CHAIN}" not in nat:
            print("The rules were missing, outdated or not first. Setting them again.")
            await self.apply()

    async def end_connections(self, ip: str) -> None:
        """Forget open connections, so that the next packet is judged by the new rules."""
        await run("conntrack", "-D", "-d", ip, check=False)

    async def remove(self) -> None:
        """Take every rule away again."""
        async with self._lock:
            await self._unhook()
            for table in ("filter", "nat"):
                await run("iptables", "-w", "-t", table, "-F", CHAIN, check=False)
                await run("iptables", "-w", "-t", table, "-X", CHAIN, check=False)

    async def _hook(self) -> None:
        await self._unhook()
        await run("iptables", "-w", "-t", "nat", "-I", "POSTROUTING", "-j", CHAIN)
        await run("iptables", "-w", "-I", "FORWARD", "-j", CHAIN)

    async def _unhook(self) -> None:
        for table, parent in (("filter", "FORWARD"), ("nat", "POSTROUTING")):
            listing = await run("iptables", "-w", "-t", table, "-S", parent)
            for _ in range(listing.splitlines().count(f"-A {parent} -j {CHAIN}")):
                await run("iptables", "-w", "-t", table, "-D", parent, "-j", CHAIN)
