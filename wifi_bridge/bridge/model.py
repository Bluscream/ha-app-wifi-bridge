"""What the bridge knows: settings, devices, and connections. No input or output happens here."""

from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass, field

CHAIN = "WIFI_BRIDGE"
MAX_PORTS = 12
# Phones use a new random address now and then, so the list needs an end.
MAX_DEVICES = 500
# The kernel lists a closed TCP connection for another two minutes in these states.
FINISHED = ("TIME_WAIT", "CLOSE", "LAST_ACK")
_FLOW = re.compile(
    r"^\s*(?:\[(?P<event>NEW|UPDATE|DESTROY)\]\s+)?(?:ipv4\s+\d+\s+)?(?P<protocol>[a-z]+)\s+\d+\s+(?:\d+\s+)?(?P<tcp>[A-Z_]+)?.*?"
    r"src=(?P<src>[\d.]+) dst=(?P<dst>[\d.]+)(?: sport=\d+ dport=(?P<port>\d+))?.*?\bid=(?P<id>\d+)\s*$",
)
_NEIGHBOUR = re.compile(r"^(?:\[NEIGH\])?(?P<ip>[\d.]+) .*?lladdr (?P<mac>[0-9a-f:]{17})\b")
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


@dataclass(frozen=True, slots=True)
class Options:
    """The app's settings from Home Assistant."""

    sources: tuple[ipaddress.IPv4Network, ...]
    lan: str
    wifi: str
    subnet: ipaddress.IPv4Network
    lan_address: str
    # A Wi-Fi stick that was unplugged comes back under the same name with another number.
    wifi_index: int
    # The whole network of the Wi-Fi interface, even if the settings name only a part of it.
    wifi_network: ipaddress.IPv4Network


@dataclass(slots=True)
class Device:
    """One device on the Wi-Fi, by its hardware address, because the router may give it another IP address."""

    mac: str
    ip: str
    blocked: bool = False
    total: int = 0
    last_seen: float = 0.0
    noticed: float = 0.0
    ports: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class Flow:
    """One connection through the bridge."""

    id: str
    event: str
    src: str
    dst: str
    service: str


def parse_flow(line: str, options: Options) -> Flow | None:
    """Read one line of conntrack output; None if it isn't bridge traffic."""
    match = _FLOW.match(line)
    if match is None or not any(ipaddress.IPv4Address(match["src"]) in network for network in options.sources):
        return None
    if ipaddress.IPv4Address(match["dst"]) not in options.subnet:
        return None
    service = f"{match['protocol']} {match['port']}" if match["port"] else match["protocol"]
    event = "DESTROY" if match["tcp"] in FINISHED else match["event"] or "NEW"
    return Flow(match["id"], event, match["src"], match["dst"], service)


def parse_neighbour(line: str) -> tuple[str, str] | None:
    """Read one line of "ip neigh" output as IP address and hardware address."""
    match = _NEIGHBOUR.match(line)
    return (match["ip"], match["mac"]) if match else None


class State:
    """Everything the page shows."""

    def __init__(self, *, enabled: bool = True, blocked: dict[str, str] | None = None) -> None:
        self.enabled = enabled
        self.names: dict[str, str] = {}
        self.allowed: list[str] = []
        self.network = ""
        self.devices = {mac: Device(mac, ip, blocked=True) for mac, ip in (blocked or {}).items()}
        self._flows: dict[str, Flow] = {}
        self._addresses = {device.ip: mac for mac, device in self.devices.items()}
        self._early: dict[str, list[Flow]] = {}

    def saved(self) -> dict[str, object]:
        """Return what has to survive a restart."""
        return {"enabled": self.enabled, "blocked": {d.mac: d.ip for d in self.devices.values() if d.blocked}}

    def blocked_ips(self) -> list[str]:
        """Return the current addresses of the blocked devices."""
        return sorted(d.ip for d in self.devices.values() if d.blocked and self._has_address(d))

    def _has_address(self, device: Device) -> bool:
        """Tell whether the address is still this device's. The router may have given it to another one."""
        return self._addresses.get(device.ip) == device.mac

    def saw_neighbour(self, ip: str, mac: str) -> bool:
        """Remember who has an address. True if a blocked address changed, so the rules must follow."""
        before = self.blocked_ips()
        self._addresses[ip] = mac
        device = self.devices.setdefault(mac, Device(mac, ip))
        device.ip = ip
        device.noticed = time.time()
        for flow in self._early.pop(ip, []):
            self._count(device, flow)
        self._prune()
        return self.blocked_ips() != before

    def _prune(self) -> None:
        if len(self._early) > MAX_DEVICES:
            self._early.clear()
        if len(self.devices) > MAX_DEVICES:
            oldest = min((d for d in self.devices.values() if not d.blocked), key=lambda d: d.noticed, default=None)
            if oldest is not None:
                del self.devices[oldest.mac]
                self._addresses = {ip: mac for ip, mac in self._addresses.items() if mac != oldest.mac}

    def saw_flow(self, flow: Flow) -> None:
        """Count a new connection or forget a finished one."""
        if flow.event == "DESTROY":
            self._flows.pop(flow.id, None)
            return
        if flow.id in self._flows:
            return
        self._flows[flow.id] = flow
        mac = self._addresses.get(flow.dst)
        if mac is None:
            # The connection is reported a moment before the device's hardware address is known.
            self._early.setdefault(flow.dst, [])[:] = [*self._early.get(flow.dst, []), flow][-MAX_PORTS:]
        else:
            self._count(self.devices[mac], flow)

    def keep_only(self, flows: list[Flow]) -> None:
        """Take over a complete list of connections, without counting known ones again."""
        listed = {flow.id for flow in flows}
        self._flows = {key: flow for key, flow in self._flows.items() if key in listed}
        for flow in flows:
            self.saw_flow(flow)

    @staticmethod
    def _count(device: Device, flow: Flow) -> None:
        device.total += 1
        device.last_seen = time.time()
        device.ports = [flow.service, *(p for p in device.ports if p != flow.service)][:MAX_PORTS]

    def snapshot(self) -> dict[str, object]:
        """Return the state as the API and the page get it."""
        open_flows: dict[str, list[Flow]] = {}
        for flow in self._flows.values():
            open_flows.setdefault(flow.dst, []).append(flow)
        rows = [
            {
                "mac": d.mac,
                "ip": d.ip,
                "name": self.names.get(d.mac, ""),
                "blocked": d.blocked,
                "open": [{"from": f.src, "service": f.service} for f in open_flows.get(d.ip, []) if self._has_address(d)],
                "recent": d.ports,
                "total": d.total,
                "last_seen": round(d.last_seen),
            }
            for d in self.devices.values()
        ]
        rows.sort(key=lambda row: ipaddress.IPv4Address(str(row["ip"])))
        return {"enabled": self.enabled, "allowed": self.allowed, "network": self.network, "devices": rows}


def rules(options: Options, state: State) -> str:
    """Return the complete rules for iptables-restore. Each table is replaced in one step."""
    lines = ["*filter", f":{CHAIN} - [0:0]"]
    if state.enabled:
        # Before "established", so that a block also ends connections that are already open.
        for ip in state.blocked_ips():
            lines += [f"-A {CHAIN} -d {ip}/32 -i {options.lan} -o {options.wifi} -j REJECT --reject-with icmp-admin-prohibited"]
            lines += [f"-A {CHAIN} -s {ip}/32 -i {options.wifi} -o {options.lan} -j DROP"]
        lines += [f"-A {CHAIN} -i {options.wifi} -o {options.lan} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"]
        lines += [f"-A {CHAIN} -s {s} -d {options.subnet} -i {options.lan} -o {options.wifi} -j ACCEPT" for s in options.sources]
    lines += [f"-A {CHAIN} -i {options.wifi} -o {options.lan} -j DROP", f"-A {CHAIN} -i {options.lan} -o {options.wifi} -j DROP", "COMMIT"]
    lines += ["*nat", f":{CHAIN} - [0:0]"]
    lines += [f"-A {CHAIN} -s {s} -d {options.subnet} -o {options.wifi} -j MASQUERADE" for s in options.sources]
    return "\n".join([*lines, "COMMIT", ""])
