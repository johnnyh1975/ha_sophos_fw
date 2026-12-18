"""MAC host objects as devices of their own (#47)."""
from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er

from custom_components.sophos_firewall import async_remove_config_entry_device
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.diagnostics import async_get_config_entry_diagnostics
from custom_components.sophos_firewall.sophos_client import parse_mac_host

from .conftest import ENTRY_ID, make_entry, setup_entry
from .fake_sophos import FakeSophosApi

MAC_HOSTS = {"poll_xml_mac_hosts": True}


def _by_identifier(hass: HomeAssistant, identifier: str) -> dr.DeviceEntry | None:
    # searched per config entry: async_get_device is deprecated since HA 2026.10
    for device in dr.async_entries_for_config_entry(dr.async_get(hass), ENTRY_ID):
        if (DOMAIN, identifier) in device.identifiers:
            return device
    return None


def _device(hass: HomeAssistant, host: str) -> dr.DeviceEntry | None:
    return _by_identifier(hass, f"{ENTRY_ID}_machost_{host}")


async def _refresh(hass: HomeAssistant, entry: Any) -> None:
    xml = entry.runtime_data.xml
    xml.invalidate("mac_hosts")
    await xml.async_refresh()
    await hass.async_block_till_done()


# ── Parsing ───────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        pytest.param(
            {"Name": "A", "Type": "MACAddress", "MACAddress": " 02:00:5E:10:00:01 "},
            (False, ("02:00:5E:10:00:01",)), id="single",
        ),
        pytest.param(
            {"Name": "B", "Type": "MACLIST", "MACList": {"MACAddress": ["02:00:5E:10:00:01", "02:00:5E:10:00:02"]}},
            (True, ("02:00:5E:10:00:01", "02:00:5E:10:00:02")), id="list",
        ),
        pytest.param(
            {"Name": "C", "Type": "MACLIST", "MACList": {"MACAddress": "02:00:5E:10:00:01"}},
            (True, ("02:00:5E:10:00:01",)), id="list-of-one",
        ),
        pytest.param(
            {"Name": "D", "Type": "MACList", "MACList": {"MACAddress": ["02:00:5E:10:00:01"]}},
            (True, ("02:00:5E:10:00:01",)), id="docs-sample-casing",
        ),
        pytest.param({"Name": "E", "Type": "MACLIST", "MACList": ""}, (True, ()), id="empty-list"),
        pytest.param({"Name": "F", "Type": "MACLIST"}, (True, ()), id="no-list-element"),
        pytest.param({"Name": "G", "Type": "MACAddress"}, (False, ()), id="single-without-address"),
    ],
)
def test_parse_mac_host(record: dict[str, Any], expected: tuple[bool, tuple[str, ...]]) -> None:
    host = parse_mac_host(record)
    assert host is not None
    assert (host.is_list, host.macs) == expected


def test_mac_host_without_name_is_skipped() -> None:
    assert parse_mac_host({"Type": "MACAddress", "MACAddress": "02:00:5E:10:00:01"}) is None


# ── Devices ───────────────────────────────────────────────────────────────────


async def test_option_is_off_by_default(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """An update must not create a device per MAC host unasked."""
    await setup_entry(hass, make_entry(snmp_enabled=False))
    assert xml_api.count("get", "MACHost") == 0
    assert _device(hass, "Kids Tablet") is None


async def test_every_mac_host_becomes_a_named_device(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(MAC_HOSTS, snmp_enabled=False))
    firewall = _by_identifier(hass, ENTRY_ID)
    assert firewall is not None

    tablet = _device(hass, "Kids Tablet")
    assert tablet is not None
    assert (tablet.name, tablet.manufacturer, tablet.model) == ("Kids Tablet", "Sophos", "MAC host")
    assert tablet.connections == {(dr.CONNECTION_NETWORK_MAC, "02:00:5e:10:00:01")}
    assert tablet.via_device_id == firewall.id

    group = _device(hass, "Kids Devices")
    assert group is not None
    assert (group.name, group.model) == ("Kids Devices", "MAC host list")
    assert group.connections == set()  # a list stands for several devices


async def test_sensor_states(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(MAC_HOSTS, snmp_enabled=False))
    state = hass.states.get("sensor.shelly_plug_mac_address")
    assert state is not None
    assert state.state == "02:00:5e:10:00:02"
    assert state.attributes["description"] == "kitchen"
    group = hass.states.get("sensor.kids_devices_mac_addresses")
    assert group is not None
    assert group.state == "2"
    assert group.attributes["mac_addresses"] == ["02:00:5e:10:00:01", "02:00:5e:10:00:03"]
    entity = er.async_get(hass).async_get("sensor.shelly_plug_mac_address")
    assert entity is not None
    assert entity.device_id == _device(hass, "Shelly Plug").id  # type: ignore[union-attr]


async def test_host_without_address_gets_no_device(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.records["MACHost"].append({"Name": "Empty", "Description": "", "Type": "MACLIST"})
    await setup_entry(hass, make_entry(MAC_HOSTS, snmp_enabled=False))
    assert _device(hass, "Empty") is None


async def test_device_of_a_removed_host_is_removed(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(MAC_HOSTS, snmp_enabled=False)
    await setup_entry(hass, entry)
    xml_api.records["MACHost"] = [r for r in xml_api.records["MACHost"] if r["Name"] != "Kids Tablet"]
    await _refresh(hass, entry)
    assert _device(hass, "Kids Tablet") is None
    assert hass.states.get("sensor.kids_tablet_mac_address") is None
    assert _device(hass, "Shelly Plug") is not None


async def test_empty_answer_removes_nothing(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """An empty answer can mean the API profile may not read MAC hosts."""
    entry = make_entry(MAC_HOSTS, snmp_enabled=False)
    await setup_entry(hass, entry)
    xml_api.records["MACHost"] = []
    await _refresh(hass, entry)
    assert _device(hass, "Kids Tablet") is not None


async def test_failed_fetch_removes_nothing(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = make_entry(MAC_HOSTS, snmp_enabled=False)
    await setup_entry(hass, entry)
    xml_api.broken_gets.add("MACHost")
    await _refresh(hass, entry)
    assert _device(hass, "Kids Tablet") is not None


async def test_switching_the_option_off_removes_the_devices(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(MAC_HOSTS, snmp_enabled=False)
    await setup_entry(hass, entry)
    hass.config_entries.async_update_entry(entry, options={**entry.options, "poll_xml_mac_hosts": False})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _device(hass, "Kids Tablet") is None
    assert _device(hass, "Kids Devices") is None
    assert _by_identifier(hass, ENTRY_ID) is not None


async def test_manual_removal_only_for_hosts_that_are_gone(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(MAC_HOSTS, snmp_enabled=False)
    await setup_entry(hass, entry)
    firewall = _by_identifier(hass, ENTRY_ID)
    tablet = _device(hass, "Kids Tablet")
    assert firewall is not None and tablet is not None
    assert not await async_remove_config_entry_device(hass, entry, firewall)
    assert not await async_remove_config_entry_device(hass, entry, tablet)  # still on the firewall
    xml_api.records["MACHost"] = [r for r in xml_api.records["MACHost"] if r["Name"] != "Kids Tablet"]
    entry.runtime_data.xml.invalidate("mac_hosts")
    await entry.runtime_data.xml.async_refresh()
    # the automatic removal ran already; the check itself must allow it, too
    assert await async_remove_config_entry_device(hass, entry, tablet)


async def test_diagnostics_keep_only_counts(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = make_entry(MAC_HOSTS, snmp_enabled=False)
    await setup_entry(hass, entry)
    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    assert diagnostics["xml"]["data"]["mac_hosts"] == {"count": 3, "lists": 1, "without_address": 0}
    assert "02:00:5e" not in str(diagnostics).lower()
    assert "Kids Tablet" not in str(diagnostics)


async def test_diagnostics_show_rule_sources_and_order_without_names(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """For parental control (#175): a report shows whether MAC hosts and MAC
    lists serve as rule sources, and how a rule's position comes back,
    without a single name of a rule or a source."""
    rules = xml_api.records["FirewallRule"]
    rules[0]["NetworkPolicy"]["SourceNetworks"] = {"Network": "Kids Devices"}
    entry = make_entry(MAC_HOSTS, snmp_enabled=False)
    await setup_entry(hass, entry)
    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    shaped = diagnostics["xml"]["data"]["firewall_rules"]
    assert shaped["rule_1"]["source_networks"] == ["mac_list"]
    assert shaped["rule_1"]["position"] == "Top"
    assert shaped["rule_1"]["after"] is None
    assert shaped["rule_2"]["source_networks"] == ["other", "mac_host"]
    assert shaped["rule_2"]["position"] == "After"
    assert shaped["rule_2"]["after"] == "rule_1"
    assert "After/Name" in shaped["rule_2"]["fields"]
    assert "NetworkPolicy/SourceNetworks/Network" in shaped["rule_2"]["fields"]
    text = str(diagnostics)
    for name in ("Allow LAN to IoT", "Block Guest", "Guest Devices", "Kids Tablet", "Kids Devices"):
        assert name not in text, name


async def test_diagnostics_rule_sources_without_mac_hosts(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """MAC hosts off: the source kind is unknown, still without names; a
    rule that follows one the firewall didn't list is redacted."""
    xml_api.records["FirewallRule"][1]["After"] = {"Name": "A rule not in the list"}
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    shaped = diagnostics["xml"]["data"]["firewall_rules"]
    assert shaped["rule_2"]["source_networks"] == ["unknown", "unknown"]
    assert shaped["rule_2"]["after"] == "**REDACTED**"
    assert "A rule not in the list" not in str(diagnostics)


async def test_device_of_another_integration_with_the_same_mac(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Merged with it before HA 2026.8, linked to it from 2026.8 on — either
    way the other integration's device survives our host's removal."""
    from pytest_homeassistant_custom_component.common import MockConfigEntry

    other = MockConfigEntry(domain="unifi", entry_id="other_entry")
    other.add_to_hass(hass)
    mac = (dr.CONNECTION_NETWORK_MAC, "02:00:5e:10:00:02")
    dr.async_get(hass).async_get_or_create(
        config_entry_id=other.entry_id, connections={mac}, name="Shelly (UniFi)"
    )
    entry = make_entry(MAC_HOSTS, snmp_enabled=False)
    await setup_entry(hass, entry)
    ours = _device(hass, "Shelly Plug")
    assert ours is not None and mac in ours.connections

    xml_api.records["MACHost"] = [r for r in xml_api.records["MACHost"] if r["Name"] != "Shelly Plug"]
    await _refresh(hass, entry)
    assert _device(hass, "Shelly Plug") is None
    theirs = dr.async_entries_for_config_entry(dr.async_get(hass), other.entry_id)
    assert [mac in d.connections for d in theirs] == [True]


# ── Home Assistant 2026.12 deprecations (#134) ───────────────────────────────


class _ReportingDeviceInfo(dict[str, Any]):
    """A DeviceInfo that records item assignment.

    HA 2026.12 makes DeviceInfo a dataclass and reports dict-style setting
    ("set the attribute instead", breaks in 2027.12; field log, HA 2026.12.2).
    The HA versions the tests run on still have the TypedDict, so the use is
    caught here.
    """

    assigned: list[str] = []
    built = 0

    def __init__(self, **kwargs: Any) -> None:
        type(self).built += 1
        super().__init__(**kwargs)

    def __setitem__(self, key: str, value: Any) -> None:
        self.assigned.append(key)
        super().__setitem__(key, value)


async def test_device_infos_are_built_without_item_assignment(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    from custom_components.sophos_firewall import mac_hosts, port_forwards

    _ReportingDeviceInfo.assigned = []
    _ReportingDeviceInfo.built = 0
    with (  # the name the modules call, and DeviceInfo itself as before #134
        patch.object(mac_hosts, "build_device_info", _ReportingDeviceInfo),
        patch.object(port_forwards, "build_device_info", _ReportingDeviceInfo),
        patch.object(mac_hosts, "DeviceInfo", _ReportingDeviceInfo),
        patch.object(port_forwards, "DeviceInfo", _ReportingDeviceInfo),
    ):
        await setup_entry(
            hass, make_entry({**MAC_HOSTS, "poll_xml_nat_rules": True}, snmp_enabled=False)
        )
    assert _ReportingDeviceInfo.assigned == []
    assert _ReportingDeviceInfo.built >= 3  # two MAC hosts and the port forwards
    # and the devices still hang under the firewall, the tablet with its MAC
    firewall = _by_identifier(hass, ENTRY_ID)
    tablet = _device(hass, "Kids Tablet")
    forwards = _by_identifier(hass, f"{ENTRY_ID}_port_forwards")
    assert firewall is not None and tablet is not None and forwards is not None
    assert tablet.via_device_id == firewall.id == forwards.via_device_id
    assert tablet.connections


async def test_devices_are_removed_the_way_this_home_assistant_wants(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """HA 2026.12 reports removing a device with
    async_update_device(remove_config_entry_id=...) where a device has a
    single config entry: "remove it with async_remove_device" (breaks in
    2027.8). Before that (HA 2025.8), a device can be shared with another
    integration, and only our entry may be taken from it."""
    from custom_components.sophos_firewall import devices

    entry = make_entry({**MAC_HOSTS, "poll_xml_nat_rules": True}, snmp_enabled=False)
    await setup_entry(hass, entry)
    registry = dr.async_get(hass)
    removed: list[str] = []
    entry_removed: list[str] = []
    remove_device = registry.async_remove_device
    update_device = registry.async_update_device

    def spy_remove(device_id: str) -> None:
        removed.append(device_id)
        remove_device(device_id)

    def spy_update(device_id: str, **kwargs: Any) -> Any:
        if "remove_config_entry_id" in kwargs:
            entry_removed.append(device_id)
        return update_device(device_id, **kwargs)

    tablet = _device(hass, "Kids Tablet")
    forwards = _by_identifier(hass, f"{ENTRY_ID}_port_forwards")
    assert tablet is not None and forwards is not None
    with (
        patch.object(registry, "async_remove_device", spy_remove),
        patch.object(registry, "async_update_device", spy_update),
    ):
        hass.config_entries.async_update_entry(
            entry,
            options={**entry.options, "poll_xml_mac_hosts": False, "poll_xml_nat_rules": False},
        )
        await hass.async_block_till_done(wait_background_tasks=True)
    assert _device(hass, "Kids Tablet") is None
    assert _by_identifier(hass, f"{ENTRY_ID}_port_forwards") is None
    gone = {tablet.id, forwards.id}
    if devices.SINGLE_ENTRY_DEVICES:  # HA 2026.8 and later
        assert gone <= set(removed) and not gone & set(entry_removed)
    else:  # Home Assistant removes the device once no config entry is left
        assert gone <= set(entry_removed)


async def test_device_helpers_take_the_old_path_before_ha_2026_8(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The branches for HA before 2026.8 (devices.py): CI runs them on 2025.8,
    this covers them on the current version too."""
    from custom_components.sophos_firewall import devices

    entry = make_entry(MAC_HOSTS, snmp_enabled=False)
    await setup_entry(hass, entry)
    registry = dr.async_get(hass)
    tablet = _device(hass, "Kids Tablet")
    assert tablet is not None
    calls: list[dict[str, Any]] = []
    with (
        patch.object(devices, "HAS_VIA_DEVICE_ID", False),
        patch.object(devices, "SINGLE_ENTRY_DEVICES", False),
        patch.object(registry, "async_update_device", lambda device_id, **kw: calls.append(kw)),
    ):
        assert devices.via_firewall(hass, entry) == {"via_device": (DOMAIN, ENTRY_ID)}
        devices.remove_entry_device(hass, entry, tablet)
    assert calls == [{"remove_config_entry_id": ENTRY_ID}]
