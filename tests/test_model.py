"""Tests for the parts that decide what is let through."""

import ipaddress

from bridge.model import MAX_DEVICES, Flow, Options, State, parse_flow, parse_neighbour, rules
from bridge.names import names_from

OPTIONS = Options(
    (ipaddress.IPv4Network("192.168.1.11"),),
    "end0",
    "wlan0",
    ipaddress.IPv4Network("10.9.8.0/24"),
    "192.168.1.4",
    3,
    ipaddress.IPv4Network("10.9.8.0/24"),
)
NEW = "    [NEW] ipv4     2 tcp      6 120 SYN_SENT src=192.168.1.11 dst=10.9.8.16 sport=4 dport=6053 [UNREPLIED] src=10.9.8.16 dst=10.9.8.5 sport=6053 dport=4 id=77"
MAC = "02:00:00:00:00:16"


def test_only_bridge_traffic_is_read() -> None:
    assert parse_flow(NEW, OPTIONS) == Flow("77", "NEW", "192.168.1.11", "10.9.8.16", "tcp 6053")
    assert parse_flow(NEW.replace("    [NEW] ipv4     2 ", ""), OPTIONS) is not None
    assert parse_flow(NEW.replace("src=192.168.1.11", "src=10.9.8.5"), OPTIONS) is None
    assert parse_flow(NEW.replace("dst=10.9.8.16 sport", "dst=192.168.1.1 sport"), OPTIONS) is None
    ping = (
        "icmp     1 29 src=192.168.1.11 dst=10.9.8.3 type=8 code=0 id=9 src=10.9.8.3 dst=10.9.8.5 type=0 code=0 id=9 mark=0 use=1 id=1234"
    )
    assert parse_flow(ping, OPTIONS) == Flow("1234", "NEW", "192.168.1.11", "10.9.8.3", "icmp")


def test_a_closed_connection_is_not_open_anymore() -> None:
    closed = NEW.replace("[NEW]", "[UPDATE]").replace("SYN_SENT", "TIME_WAIT")
    flow = parse_flow(closed, OPTIONS)
    assert flow is not None
    assert flow.event == "DESTROY"


def test_neighbours_without_an_address_are_ignored() -> None:
    assert parse_neighbour(f"10.9.8.16 dev wlan0 lladdr {MAC} REACHABLE") == ("10.9.8.16", MAC)
    assert parse_neighbour("10.9.8.99 dev wlan0 FAILED") is None


def test_a_connection_counts_even_if_the_device_is_known_later() -> None:
    state = State()
    flow = parse_flow(NEW, OPTIONS)
    assert flow is not None
    state.saw_flow(flow)
    state.saw_neighbour("10.9.8.16", MAC)
    assert state.devices[MAC].total == 1
    state.saw_flow(Flow("77", "DESTROY", "", "10.9.8.16", ""))
    assert state.snapshot()["devices"][0]["open"] == []  # type: ignore[index]


def test_a_block_follows_the_device_to_its_new_address() -> None:
    state = State(blocked={MAC: "10.9.8.16"})
    assert not state.saw_neighbour("10.9.8.16", MAC)
    assert state.saw_neighbour("10.9.8.20", MAC)
    assert state.blocked_ips() == ["10.9.8.20"]


def test_a_block_does_not_hit_the_next_owner_of_the_address() -> None:
    state = State(blocked={MAC: "10.9.8.16"})
    assert state.saw_neighbour("10.9.8.16", "02:00:00:00:00:99")
    assert state.blocked_ips() == []


def test_a_block_returns_with_the_address() -> None:
    state = State(blocked={MAC: "10.9.8.16"})
    state.saw_neighbour("10.9.8.16", "02:00:00:00:00:99")
    assert state.saw_neighbour("10.9.8.16", MAC)
    assert state.blocked_ips() == ["10.9.8.16"]


def test_known_connections_are_not_counted_twice() -> None:
    state = State()
    state.saw_neighbour("10.9.8.16", MAC)
    flow = Flow("1", "NEW", "192.168.1.11", "10.9.8.16", "tcp 80")
    state.saw_flow(flow)
    state.keep_only([flow])
    assert state.devices[MAC].total == 1


def test_the_list_of_devices_has_an_end() -> None:
    state = State(blocked={MAC: "10.9.8.16"})
    for number in range(MAX_DEVICES + 50):
        state.saw_neighbour(f"10.9.{number // 250}.{number % 250 + 1}", f"02:00:00:01:{number // 256:02x}:{number % 256:02x}")
    assert len(state.devices) == MAX_DEVICES
    assert MAC in state.devices


def test_a_block_comes_before_open_connections() -> None:
    text = rules(OPTIONS, State(blocked={MAC: "10.9.8.16"}))
    assert text.index("10.9.8.16") < text.index("ESTABLISHED")


def test_only_allowed_sources_may_open_connections() -> None:
    accepted = [line for line in rules(OPTIONS, State()).splitlines() if line.endswith("ACCEPT")]
    assert len(accepted) == 2
    assert "ESTABLISHED,RELATED" in accepted[0]
    assert "-s 192.168.1.11/32 -d 10.9.8.0/24 -i end0 -o wlan0" in accepted[1]
    assert "ACCEPT" not in rules(OPTIONS, State(enabled=False))


def test_names_come_from_the_device_before_the_router() -> None:
    devices = [{"name": "esphome-lamp", "name_by_user": "Lamp", "connections": [["mac", MAC.upper()]]}]
    states = [{"entity_id": "device_tracker.x", "attributes": {"mac": MAC, "friendly_name": "router name"}}]
    assert names_from(devices, states)[MAC] == "Lamp"  # type: ignore[arg-type]
    assert names_from([{"name": "no connections"}], states)[MAC] == "router name"  # type: ignore[arg-type]
    assert names_from([], states)[MAC] == "router name"  # type: ignore[arg-type]
