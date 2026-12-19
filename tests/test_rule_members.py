"""A rule's members, read-only (R67, #49).

The rule entities show the rule's source objects (``sources``) and the
devices behind its MAC hosts and MAC lists (``members``): by their Home
Assistant name when a device has the address, else the address itself.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest
from homeassistant.const import MAJOR_VERSION, MINOR_VERSION
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.sophos_firewall import mac_hosts

from custom_components.sophos_firewall.binary_sensor import SophosFirewallRuleSensor
from custom_components.sophos_firewall.mac_hosts import device_identifier
from custom_components.sophos_firewall.switch import SophosFirewallRuleSwitch

from .conftest import ENTRY_ID, make_entry, setup_entry
from .fake_sophos import FakeSophosApi

SENSOR = "binary_sensor.myfirewall_fwrule_block_guest"
SWITCH = "switch.myfirewall_switch_fwrule_block_guest"
TABLET = "02:00:5e:10:00:01"  # "Kids Tablet", also in the list "Kids Devices"


def _attrs(hass: HomeAssistant, entity_id: str) -> dict[str, Any]:
    state = hass.states.get(entity_id)
    assert state is not None
    return dict(state.attributes)


def _with_list(api: FakeSophosApi) -> None:
    """Block Guest holds the MAC list "Kids Devices" as well."""
    rule = next(r for r in api.records["FirewallRule"] if r["Name"] == "Block Guest")
    rule["NetworkPolicy"]["SourceNetworks"] = {
        "Network": ["Guest Devices", "Kids Tablet", "Kids Devices"],
    }


async def _update(hass: HomeAssistant) -> None:
    """Let the entities write their state again, as after the next poll."""
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    entry.runtime_data.xml.async_update_listeners()
    await hass.async_block_till_done()


def _other_device(hass: HomeAssistant, mac: str, name: str) -> dr.DeviceEntry:
    """A device of another integration (say UniFi) with this MAC address."""
    other = MockConfigEntry(domain="unifi_like", title="Router")
    other.add_to_hass(hass)
    return dr.async_get(hass).async_get_or_create(
        config_entry_id=other.entry_id,
        connections={(dr.CONNECTION_NETWORK_MAC, mac)},
        name=name,
    )


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_members_unknown_without_the_mac_host_poll(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False))
    attrs = _attrs(hass, SENSOR)
    assert attrs["sources"] == ["Guest Devices", "Kids Tablet"]
    assert attrs["members"] is None
    assert _attrs(hass, "binary_sensor.myfirewall_fwrule_allow_lan_to_iot")["sources"] == []


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_mac_host_shown_by_its_device_name(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Only the MAC host is expanded; "Guest Devices" is no MAC object."""
    await setup_entry(hass, make_entry(snmp_enabled=False, poll_xml_mac_hosts=True))
    # At the very first setup the MAC host devices are created after the rule
    # entities wrote their state: the next poll shows the name. After a
    # restart the devices are already in the registry.
    await _update(hass)
    assert _attrs(hass, SENSOR)["members"] == ["Kids Tablet"]

    # The user renames the MAC host's device in Home Assistant.
    registry = dr.async_get(hass)
    wanted = ("sophos_firewall", device_identifier(make_entry(), "Kids Tablet"))
    own = next(
        d for d in dr.async_entries_for_config_entry(registry, ENTRY_ID)
        if wanted in d.identifiers
    )
    registry.async_update_device(own.id, name_by_user="Tablet Anna")
    await _update(hass)
    assert _attrs(hass, SENSOR)["members"] == ["Tablet Anna"]


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_mac_list_expanded_other_integrations_win_unknown_as_address(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _with_list(xml_api)
    _other_device(hass, TABLET, "Anna's iPad")
    await setup_entry(hass, make_entry(snmp_enabled=False, poll_xml_mac_hosts=True))
    await _update(hass)  # now the own MAC host device "Kids Tablet" exists too
    # The tablet is in the rule twice (own host and list): shown once. Since
    # HA 2026.8 by the name the other integration gave it; before, the two
    # are one device that carries the name written last (mac_hosts.py). The
    # list's second address belongs to no device and stays as the firewall
    # writes it.
    separate = (MAJOR_VERSION, MINOR_VERSION) >= (2026, 8)
    tablet = "Anna's iPad" if separate else "Kids Tablet"
    assert _attrs(hass, SENSOR)["members"] == [tablet, "02:00:5E:10:00:03"]


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_device_names_without_the_deprecated_registry_mapping(
    hass: HomeAssistant, xml_api: FakeSophosApi, caplog: pytest.LogCaptureFixture
) -> None:
    """Reading the names does not use DeviceRegistry.devices as a mapping.

    HA 2026.10 logs that use for custom integrations and removes it in 2027.9
    (devices.all_devices). HA 2025.8 has no such warning; the names come out
    the same on both.
    """
    _with_list(xml_api)
    _other_device(hass, TABLET, "Anna's iPad")
    await setup_entry(hass, make_entry(snmp_enabled=False, poll_xml_mac_hosts=True))
    await _update(hass)
    assert "02:00:5E:10:00:03" in _attrs(hass, SENSOR)["members"]
    assert "device_registry.devices" not in caplog.text


async def test_switch_shows_sources_and_members(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _with_list(xml_api)
    await setup_entry(
        hass, make_entry(snmp_enabled=False, write_access=True, poll_xml_mac_hosts=True)
    )
    await _update(hass)
    attrs = _attrs(hass, SWITCH)
    assert attrs["pending"] is False
    assert attrs["sources"] == ["Guest Devices", "Kids Tablet", "Kids Devices"]
    assert attrs["members"] == ["Kids Tablet", "02:00:5E:10:00:03"]


async def test_switch_of_a_rule_that_is_gone_has_no_members(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    xml = entry.runtime_data.xml
    # As between a poll and the entity's removal.
    xml.async_set_updated_data(replace(xml.data, firewall_rules={}))
    await hass.async_block_till_done()
    state = hass.states.get(SWITCH)
    if state is not None:
        assert "members" not in state.attributes


def test_members_are_not_recorded() -> None:
    """They can hold MAC addresses of devices nobody named (privacy)."""
    assert "members" in SophosFirewallRuleSensor._unrecorded_attributes
    assert "members" in SophosFirewallRuleSwitch._unrecorded_attributes
    assert "pending" in SophosFirewallRuleSwitch._unrecorded_attributes
    # Everything the base class leaves out stays out here too (#189 review).
    assert SophosFirewallRuleSwitch.__mro__[1]._unrecorded_attributes <= (
        SophosFirewallRuleSwitch._unrecorded_attributes
    )


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_a_rule_without_mac_sources_reads_no_devices(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The device registry is walked only for rules with a MAC source (#189 review)."""
    await setup_entry(hass, make_entry(snmp_enabled=False, poll_xml_mac_hosts=True))
    calls: list[int] = []
    real = mac_hosts.all_devices

    def counting(hass: HomeAssistant) -> Any:
        calls.append(1)
        return real(hass)

    monkeypatch.setattr(mac_hosts, "all_devices", counting)
    coordinator = hass.config_entries.async_get_entry(ENTRY_ID).runtime_data.xml
    assert mac_hosts.rule_members(hass, coordinator, ()) == []
    assert mac_hosts.rule_members(hass, coordinator, ("Guest Devices",)) == []
    assert calls == []
    assert mac_hosts.rule_members(hass, coordinator, ("Kids Tablet",))
    assert calls == [1]
