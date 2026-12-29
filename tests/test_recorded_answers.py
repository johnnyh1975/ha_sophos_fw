"""From the answers of real firewalls to the entities.

tests/fixtures/answers_sfos_22_0_3.xml holds what SFOS 22.0.3 sent, sanitised
(its header says how); answers_second_firewall.xml adds the kinds of record that
firewall does not have. The expected values are read off these files.
"""
from __future__ import annotations

import copy
from typing import Any

import pytest
from homeassistant.core import HomeAssistant, State

from .conftest import make_entry, setup_entry
from .fake_sophos import FakeSophosApi, _records_from_capture

P = "hostname_61"  # <HostName> of AdminSettings names the device
CAPTURE = "answers_sfos_22_0_3.xml"
SECOND = "answers_second_firewall.xml"
TYPES = (
    "Interface", "FirewallRule", "NATRule", "WebFilterPolicy", "DHCPServer", "BackupRestore",
    "WirelessNetworks", "AdminSettings",
)
SOURCES = {
    "poll_xml_backup": True, "poll_xml_mac_hosts": True, "poll_xml_nat_rules": True,
    "poll_xml_wireless": True,
}

pytestmark = pytest.mark.usefixtures("entity_registry_enabled_by_default")


@pytest.fixture
def recorded(xml_api: FakeSophosApi) -> FakeSophosApi:
    """The fake with the recorded records instead of its own."""
    for tag in TYPES:
        xml_api.records[tag] = _records_from_capture(CAPTURE, tag)
    # The firewall has no MAC host and says so with the fake's empty marker.
    assert _records_from_capture(CAPTURE, "MACHost") == [{"Status": xml_api.empty_marker}]
    xml_api.records["MACHost"] = []
    return xml_api


def _get(hass: HomeAssistant, entity_id: str) -> State:
    state = hass.states.get(entity_id)
    assert state is not None, entity_id
    return state


def _picked(state: State, *names: str) -> tuple[Any, ...]:
    return (state.state, *(state.attributes[name] for name in names))


async def test_read_only_entities(hass: HomeAssistant, recorded: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(SOURCES, snmp_enabled=False))

    # <InterfaceStatus> is the switch; the other <Status> of the record is a text.
    for port, zone in (("porta", "LAN"), ("portb", "WAN")):
        state = _get(hass, f"binary_sensor.{P}_iface_{port}")
        assert _picked(state, "zone", "ipv4_assignment", "speed", "mtu") == (
            "on", zone, "Static", "Auto Negotiate", "1500"
        )

    rules = {
        n: _picked(
            _get(hass, f"binary_sensor.{P}_fwrule_rule_{n}"), "action", "policy_type", "sources"
        )
        for n in range(1, 6)
    }
    assert rules == {
        1: ("on", "Accept", "Network", []),
        2: ("off", "Accept", "Network", [f"Network_{n}" for n in range(1, 9)]),
        3: ("off", "Reject", "Network", ["Network_7"]),
        4: ("on", "Accept", "User", []),  # the action sits in <UserPolicy>
        # Network_5 is under <Exclusions><SourceNetworks>: no source.
        5: ("on", "Accept", "Network", []),
    }

    # Two rules linked to a firewall rule and one source NAT: nothing is open.
    assert _picked(_get(hass, "sensor.ports_open"), "open") == ("0", [])

    leases = _get(hass, f"sensor.{P}_dhcp_leases_dhcp_1")
    assert _picked(leases, "interface", "default_lease_time", "max_lease_time", "lease_count") == (
        "on", "PortA.10", 1440, 2880, 3
    )
    assert leases.attributes["leases"][0] == {
        "HostName": "HostName_1", "MACAddress": "aa:bb:cc:00:00:01", "IPAddress": "192.0.2.6"
    }
    # A server without static leases has no <StaticLease> at all.
    assert "StaticLease" not in recorded.records["DHCPServer"][1]
    empty = _get(hass, f"sensor.{P}_dhcp_leases_dhcp_2")
    assert _picked(empty, "interface", "lease_count", "leases") == ("on", "PortA.20", 0, [])

    guest = _get(hass, f"binary_sensor.{P}_wlan_guestap")
    assert _picked(guest, "ssid", "interface") == ("on", "SSID_1", "GuestAP")
    assert _get(hass, f"sensor.{P}_sensor_backup_frequency").state.lower() == "monthly"


async def test_web_filter_switches(hass: HomeAssistant, recorded: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(SOURCES, snmp_enabled=False, write_access=True))
    states = [_get(hass, f"switch.{P}_switch_webfilter_policy_{n}").state for n in (1, 2, 3)]
    assert states == ["on", "off", "on"]  # Allow, Deny, Allow


@pytest.mark.parametrize("number", [1, 4])  # with a NetworkPolicy, with a UserPolicy
async def test_switching_a_rule_changes_only_its_status(
    hass: HomeAssistant, recorded: FakeSophosApi, number: int
) -> None:
    """SFOS replaces the whole record, so every field it sent has to go back."""
    before = copy.deepcopy(recorded.records["FirewallRule"])
    await setup_entry(hass, make_entry(SOURCES, snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_rule_{number}"
    await hass.services.async_call("switch", "turn_off", {"entity_id": entity_id}, blocking=True)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _get(hass, entity_id).state == "off"
    before[number - 1]["Status"] = "Disable"
    assert recorded.records["FirewallRule"] == before


@pytest.fixture
def second(recorded: FakeSophosApi) -> FakeSophosApi:
    """The recorded firewall with the records of the second one in their place."""
    for tag in ("DHCPServer", "NATRule", "MACHost"):
        recorded.records[tag] = _records_from_capture(SECOND, tag)
    return recorded


async def test_second_firewall(hass: HomeAssistant, second: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(SOURCES, snmp_enabled=False))

    stopped = _get(hass, f"sensor.{P}_dhcp_leases_dhcp_1")  # <Status>0</Status>
    assert _picked(stopped, "interface", "lease_count") == ("off", "PortA.10", 0)

    # NAT_2 leads to the same server from inside: a loopback rule, not a forward.
    forward = {"name": "NAT_1", "kind": "forward", "enabled": True}
    loopback = {"name": "NAT_2", "kind": "loopback", "enabled": True}
    for number, rules in ((1, [forward, loopback]), (2, [forward])):
        port = _get(hass, f"binary_sensor.ports_server_1_service_{number}")
        assert _picked(port, "server", "inbound_interfaces", "rules") == (
            "on", "Server_1", ["PortB"], rules
        )
    assert _picked(_get(hass, "sensor.ports_open"), "open") == (
        "2", ["Server_1 · Service_1", "Server_1 · Service_2"]
    )

    # A single host has <MACAddress>, a list has <MACList> around its addresses.
    host = _get(hass, "sensor.mac_1_mac_address")
    assert _picked(host, "mac_lists") == ("aa:bb:cc:00:00:01", ["MAC_2"])
    mac_list = _get(hass, "sensor.mac_2_mac_addresses")
    assert _picked(mac_list, "mac_addresses") == ("2", ["aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"])


async def test_closing_a_server_changes_only_the_status(
    hass: HomeAssistant, second: FakeSophosApi
) -> None:
    before = copy.deepcopy(second.records["NATRule"])
    await setup_entry(hass, make_entry(SOURCES, snmp_enabled=False, write_access=True))
    entity_id = "switch.ports_server_1"
    assert _get(hass, entity_id).state == "on"
    await hass.services.async_call("switch", "turn_off", {"entity_id": entity_id}, blocking=True)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _get(hass, entity_id).state == "off"
    assert _get(hass, "sensor.ports_open").state == "0"
    for rule in before:
        rule["Status"] = "Disable"
    assert second.records["NATRule"] == before
