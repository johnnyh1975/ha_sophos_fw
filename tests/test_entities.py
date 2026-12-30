"""Entity states and attributes, dynamic entities, actions and diagnostics."""
from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import patch
from datetime import timedelta

import pytest
from freezegun.api import FrozenDateTimeFactory
from homeassistant.components.switch import DOMAIN as SWITCH_DOMAIN
from homeassistant.const import (
    ATTR_ENTITY_ID,
    SERVICE_TURN_OFF,
    SERVICE_TURN_ON,
    STATE_OFF,
    STATE_ON,
    STATE_UNAVAILABLE,
)
from homeassistant.auth.const import GROUP_ID_ADMIN, GROUP_ID_USER
from homeassistant.core import Context, HomeAssistant
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import entity_registry as er
from homeassistant.util import dt as dt_util

from custom_components.sophos_firewall.diagnostics import async_get_config_entry_diagnostics
from pytest_homeassistant_custom_component.common import async_fire_time_changed

from .conftest import make_entry, setup_entry
from .fake_snmp import SOPHOS, FakeSnmpAgent, Integer
from .fake_sophos import FakeSophosApi

P = "myfirewall"


def _attrs(hass: HomeAssistant, entity_id: str) -> dict:
    state = hass.states.get(entity_id)
    assert state is not None, entity_id
    return dict(state.attributes)


def _state(hass: HomeAssistant, entity_id: str) -> str:
    state = hass.states.get(entity_id)
    assert state is not None, entity_id
    return state.state


async def _tick(hass: HomeAssistant, freezer: FrozenDateTimeFactory, seconds: float) -> None:
    freezer.tick(timedelta(seconds=seconds))
    async_fire_time_changed(hass)
    await hass.async_block_till_done(wait_background_tasks=True)


# ── XML entities ──────────────────────────────────────────────────────────────


async def test_interface_sensors(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False))
    assert _state(hass, f"binary_sensor.{P}_iface_porta") == STATE_ON
    assert _state(hass, f"binary_sensor.{P}_iface_portb") == STATE_OFF
    attrs = _attrs(hass, f"binary_sensor.{P}_iface_porta")
    assert attrs["friendly_name"] == "MyFirewall Interface PortA"
    assert attrs["device_class"] == "connectivity"
    assert {k: attrs[k] for k in ("zone", "ipv4_assignment", "speed", "mtu")} == {
        "zone": "LAN", "ipv4_assignment": "Static", "speed": "Auto Negotiate", "mtu": "1500",
    }


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_firewall_rule_sensors_without_write_access(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False))
    entity_id = f"binary_sensor.{P}_fwrule_allow_lan_to_iot"
    assert _state(hass, entity_id) == STATE_ON
    assert _state(hass, f"binary_sensor.{P}_fwrule_block_guest") == STATE_OFF
    assert _attrs(hass, entity_id)["action"] == "Accept"
    assert hass.states.get(f"switch.{P}_switch_fwrule_allow_lan_to_iot") is None


async def test_dhcp_sensors(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False))
    entity_id = f"sensor.{P}_dhcp_leases_main_dhcp"
    assert _state(hass, entity_id) == "on"
    assert _state(hass, f"sensor.{P}_dhcp_leases_guest_dhcp") == "off"
    attrs = _attrs(hass, entity_id)
    assert attrs["lease_count"] == 2
    assert attrs["interface"] == "PortA"
    assert attrs["leases"][0]["MACAddress"] == "aa:bb:cc:00:11:22"
    assert attrs["leases"][1] == {
        "HostName": "tv", "MACAddress": "aa:bb:cc:00:11:33", "IPAddress": "192.0.2.51"
    }
    assert (attrs["default_lease_time"], attrs["max_lease_time"]) == (1440, 2880)
    assert "lease_range" not in attrs
    from custom_components.sophos_firewall.sensor import SophosDHCPLeaseSensor

    assert "leases" in SophosDHCPLeaseSensor._unrecorded_attributes  # MACs stay out of the DB


async def test_web_filter_default_action_prefers_default_policy(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False))
    entity_id = f"sensor.{P}_sensor_web_filter_default_action"
    assert _state(hass, entity_id) == "allow"
    assert _attrs(hass, entity_id)["options"] == ["allow", "deny"]


async def test_web_filter_default_action_deny(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    for policy in xml_api.records["WebFilterPolicy"]:
        policy["DefaultAction"] = "Deny"
    await setup_entry(hass, make_entry(snmp_enabled=False))
    assert _state(hass, f"sensor.{P}_sensor_web_filter_default_action") == "deny"


async def test_unknown_enum_value_is_unknown_and_logged_once(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory, xml_api: FakeSophosApi, caplog
) -> None:
    """HA rejects ENUM values outside the options; a new SFOS value must not
    break the sensor but be reported."""
    for policy in xml_api.records["WebFilterPolicy"]:
        policy["DefaultAction"] = "Quarantine"
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    entity_id = f"sensor.{P}_sensor_web_filter_default_action"
    assert _state(hass, entity_id) == "unknown"
    entry.runtime_data.xml.invalidate("web_filter_policies")
    await _tick(hass, freezer, 30)
    assert caplog.text.count("Unknown value 'Quarantine' for web_filter_default_action") == 1


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_backup_frequency_needs_its_toggle(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(options={"poll_xml_backup": True}, snmp_enabled=False))
    assert _state(hass, f"sensor.{P}_sensor_backup_frequency") == "monthly"


# ── SNMP entities ─────────────────────────────────────────────────────────────


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_snmp_stats_sensors(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    await setup_entry(hass, make_entry())
    assert _state(hass, f"sensor.{P}_sensor_memory_percent") == "33"
    assert _state(hass, f"sensor.{P}_sensor_disk_percent") == "27"
    assert _state(hass, f"sensor.{P}_sensor_swap_percent") == "23"
    assert _state(hass, f"sensor.{P}_sensor_http_hits") == "21355078"
    assert _state(hass, f"sensor.{P}_sensor_ftp_hits") == "0"
    assert _state(hass, f"sensor.{P}_sensor_smtp_hits") == "19"
    assert _state(hass, f"sensor.{P}_sensor_imap_hits") == "47"
    assert _state(hass, f"sensor.{P}_sensor_pop3_hits") == "12"
    assert _state(hass, f"sensor.{P}_sensor_live_users") == "1"
    boot = dt_util.parse_datetime(_state(hass, f"sensor.{P}_sensor_uptime"))
    assert boot is not None
    expected = dt_util.utcnow() - timedelta(seconds=6502743)
    assert abs((boot - expected).total_seconds()) < 2
    assert "uptime_seconds" not in _attrs(hass, f"sensor.{P}_sensor_uptime")
    assert _state(hass, f"sensor.{P}_sensor_ips_version") == "18.25.61"
    assert _state(hass, f"sensor.{P}_sensor_webcat_version") == "1.0.1.1207"


async def test_services_summary(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    await setup_entry(hass, make_entry())
    entity_id = f"sensor.{P}_sensor_services_summary"
    assert _state(hass, entity_id) == "17"
    attrs = _attrs(hass, entity_id)
    assert "unit_of_measurement" not in attrs  # v1.0.x: "/ 21 running"
    assert attrs["total"] == 21
    assert attrs["stopped"] == ["Anti-Spam", "HA-Service", "SSL-VPN", "Tomcat"]
    assert attrs["details"]["Tomcat"] is None


async def test_licenses_summary(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    await setup_entry(hass, make_entry())
    entity_id = f"sensor.{P}_sensor_licenses_summary"
    assert _state(hass, entity_id) == "4"
    attrs = _attrs(hass, entity_id)
    assert "Base Firewall" in attrs["ok"]
    assert "Email Protection" in attrs["problem"]
    assert attrs["next_expiry"] == "Jan 5 2026"
    assert attrs["total"] == 9
    assert "unit_of_measurement" not in attrs  # v1.0.x: "/ 9 OK"


async def test_vpn_tunnels(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    await setup_entry(hass, make_entry())
    assert _state(hass, f"binary_sensor.{P}_vpn_1") == STATE_ON
    assert _state(hass, f"binary_sensor.{P}_vpn_2") == STATE_OFF
    # partially-active counts as connected; degradation visible as attribute
    assert _state(hass, f"binary_sensor.{P}_vpn_3") == STATE_ON
    attrs = _attrs(hass, f"binary_sensor.{P}_vpn_3")
    assert attrs["friendly_name"] == "MyFirewall VPN DR-Site"
    assert attrs["partially_active"] is True
    assert attrs["conn_status_code"] == 2
    assert attrs["activated"] is True
    assert attrs["tunnels_configured"] == 3
    assert hass.states.get(f"binary_sensor.{P}_vpn_7") is None  # policy table not read


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_ha_entities(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    snmp_agent.set(f"{SOPHOS}.4.1.0", Integer(1))  # an HA pair: primary + auxiliary
    snmp_agent.set(f"{SOPHOS}.4.4.0", Integer(3))
    snmp_agent.set(f"{SOPHOS}.4.5.0", Integer(1))
    await setup_entry(hass, make_entry(options={"poll_snmp_ha": True}))
    assert _state(hass, f"binary_sensor.{P}_ha_enabled") == STATE_ON
    assert _state(hass, f"sensor.{P}_ha_current_state") == "primary"
    assert _state(hass, f"sensor.{P}_ha_peer_state") == "auxiliary"
    assert _attrs(hass, f"sensor.{P}_ha_current_state")["state_code"] == 3


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_ha_entities_without_a_cluster(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """A firewall without HA reports 0 for both roles (field data, SFVH)."""
    await setup_entry(hass, make_entry(options={"poll_snmp_ha": True}))
    assert _state(hass, f"binary_sensor.{P}_ha_enabled") == STATE_OFF
    assert _state(hass, f"sensor.{P}_ha_current_state") == "not_applicable"
    assert _state(hass, f"sensor.{P}_ha_peer_state") == "not_applicable"


async def test_no_hardware_entities_on_virtual_appliance(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    await setup_entry(hass, make_entry())
    assert hass.states.get(f"sensor.{P}_sensor_cpu_temperature") is None
    assert hass.states.get(f"sensor.{P}_sensor_fan_1") is None
    assert hass.states.get(f"binary_sensor.{P}_psu_psu_1") is None


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_hardware_entities(
    hass: HomeAssistant, xml_api: FakeSophosApi, hardware_agent: FakeSnmpAgent
) -> None:
    await setup_entry(hass, make_entry())
    assert _state(hass, f"sensor.{P}_sensor_cpu_temperature") == "42.0"
    assert _state(hass, f"sensor.{P}_sensor_npu_temperature") == "65.0"
    assert _state(hass, f"sensor.{P}_sensor_fan_1") == "3000"
    assert _state(hass, f"sensor.{P}_sensor_fan_3") == "2900"
    assert _state(hass, f"binary_sensor.{P}_psu_psu_1") == STATE_ON
    assert _state(hass, f"binary_sensor.{P}_psu_psu_2") == STATE_OFF


# ── Dynamic entities and stale cleanup ────────────────────────────────────────


async def test_new_and_removed_firewall_objects(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False))
    xml_api.records["Interface"].append({"Name": "PortC", "InterfaceStatus": "ON"})
    del xml_api.records["Interface"][1]  # PortB
    await _tick(hass, freezer, 30)
    assert _state(hass, f"binary_sensor.{P}_iface_portc") == STATE_ON
    assert hass.states.get(f"binary_sensor.{P}_iface_portb") is None
    assert er.async_get(hass).async_get(f"binary_sensor.{P}_iface_portb") is None


async def test_orphan_from_previous_session_is_removed(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """Upgrade case: a VPN entity created from the policy table (index 7)."""
    entry = make_entry()
    entry.add_to_hass(hass)
    er.async_get(hass).async_get_or_create(
        "binary_sensor", "sophos_firewall", "sophos_test_entry_vpn_7", config_entry=entry
    )
    await setup_entry(hass, entry)
    unique_ids = {e.unique_id for e in er.async_entries_for_config_entry(er.async_get(hass), entry.entry_id)}
    assert "sophos_test_entry_vpn_7" not in unique_ids
    assert "sophos_test_entry_vpn_1" in unique_ids


async def test_empty_list_never_removes_entities(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False))
    xml_api.records["Interface"] = []
    await _tick(hass, freezer, 30)
    assert er.async_get(hass).async_get(f"binary_sensor.{P}_iface_porta") is not None


async def test_write_access_toggles_move_rules_between_platforms(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    registry = er.async_get(hass)
    assert registry.async_get(f"binary_sensor.{P}_fwrule_allow_lan_to_iot") is not None

    hass.config_entries.async_update_entry(entry, options={**entry.options, "write_access": True})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert registry.async_get(f"binary_sensor.{P}_fwrule_allow_lan_to_iot") is None
    assert _state(hass, f"switch.{P}_switch_fwrule_allow_lan_to_iot") == STATE_ON

    hass.config_entries.async_update_entry(entry, options={**entry.options, "write_access": False})
    await hass.async_block_till_done()
    assert registry.async_get(f"switch.{P}_switch_fwrule_allow_lan_to_iot") is None


# ── Switches ──────────────────────────────────────────────────────────────────


async def test_firewall_rule_switch(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    assert _state(hass, entity_id) == STATE_OFF
    await hass.services.async_call(SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True)
    await hass.async_block_till_done()
    assert xml_api.records["FirewallRule"][1]["Status"] == "Enable"
    assert _state(hass, entity_id) == STATE_ON


# hass_owner_user: Home Assistant makes its first user the owner, and an
# owner is always an admin; a real install has one before anyone else.
@pytest.mark.usefixtures("hass_owner_user")
async def test_switch_needs_an_admin(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """A user without admin rights must not switch a rule, for instance the
    one that blocks their own device. Shared by all firewall switches."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    user = await hass.auth.async_create_user("Kid", group_ids=[GROUP_ID_USER])
    with pytest.raises(ServiceValidationError) as err:
        await hass.services.async_call(
            SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id},
            blocking=True, context=Context(user_id=user.id),
        )
    assert err.value.translation_key == "admin_required"
    assert not [r for r in xml_api.requests if r[0] == "set"]
    assert _state(hass, entity_id) == STATE_OFF


@pytest.mark.usefixtures("hass_owner_user")
async def test_admin_and_automation_may_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    admin = await hass.auth.async_create_user("Parent", group_ids=[GROUP_ID_ADMIN])
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id},
        blocking=True, context=Context(user_id=admin.id),
    )
    assert xml_api.records["FirewallRule"][1]["Status"] == "Enable"
    # An automation's context carries no user.
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id},
        blocking=True, context=Context(parent_id="automation-run"),
    )
    assert xml_api.records["FirewallRule"][1]["Status"] == "Disable"


@pytest.mark.usefixtures("hass_owner_user")
async def test_allowed_user_may_switch(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """#104: a partner without admin rights, chosen under *Also allowed
    for*, may block the kids' tablet; someone not chosen still may not."""
    sam = await hass.auth.async_create_user("Sam", group_ids=[GROUP_ID_USER])
    kid = await hass.auth.async_create_user("Kid", group_ids=[GROUP_ID_USER])
    await setup_entry(
        hass, make_entry(snmp_enabled=False, write_access=True, allowed_users=[sam.id])
    )
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id},
        blocking=True, context=Context(user_id=sam.id),
    )
    assert xml_api.records["FirewallRule"][1]["Status"] == "Enable"
    with pytest.raises(ServiceValidationError) as err:
        await hass.services.async_call(
            SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id},
            blocking=True, context=Context(user_id=kid.id),
        )
    assert err.value.translation_key == "admin_required"
    assert xml_api.records["FirewallRule"][1]["Status"] == "Enable"


async def test_diagnostics_redact_the_allowed_users(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False, write_access=True, allowed_users=["user-id-of-sam"])
    await setup_entry(hass, entry)
    diag = await async_get_config_entry_diagnostics(hass, entry)
    assert "user-id-of-sam" not in str(diag)
    assert diag["entry"]["options"]["allowed_users"] == "**REDACTED**"


async def test_switch_reports_back_before_the_reread(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """#40: the Apple Watch gives an action 15 s, an XML request takes 5-10 s.
    The action returns once the firewall confirmed the write (read + write);
    the re-read follows in the background."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    before = xml_api.count("get", "FirewallRule")
    xml_api.delay = 0.05
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert xml_api.count("set", "FirewallRule") == 1
    assert xml_api.count("get", "FirewallRule") == before + 1  # only the read for the write
    assert _state(hass, entity_id) == STATE_ON  # optimistic until the re-read
    await hass.async_block_till_done(wait_background_tasks=True)
    assert xml_api.count("get", "FirewallRule") == before + 2  # the re-read
    assert _state(hass, entity_id) == STATE_ON


async def test_web_filter_switch_is_reread_after_write(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory, xml_api: FakeSophosApi
) -> None:
    """Regression (A4): the switch flipped back — its static-tier endpoint
    was never re-read after the write."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_webfilter_kids"
    before = xml_api.count("get", "WebFilterPolicy")
    await hass.services.async_call(SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True)
    await hass.async_block_till_done()
    # one read for the write (the whole policy is sent back), one re-read
    assert xml_api.count("get", "WebFilterPolicy") == before + 2
    await _tick(hass, freezer, 30)
    assert _state(hass, entity_id) == STATE_ON


async def test_switch_written_during_a_running_cycle_keeps_its_new_state(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Review finding: a cycle that had read the rules before the write was
    stamped "fetched" at its end, after the write — the switch dropped its new
    state and the requested re-read found the rules fresh (up to 10 min old
    state; 30 min for web filters)."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    assert _state(hass, entity_id) == STATE_OFF
    coordinator = hass.config_entries.async_entries("sophos_firewall")[0].runtime_data.xml
    xml_api.delay = 0.2
    coordinator.invalidate("interfaces", "firewall_rules")
    coordinator.invalidate("web_filter_policies")
    cycle = hass.async_create_task(coordinator.async_refresh())
    while xml_api.count("get", "FirewallRule") < 2:
        await asyncio.sleep(0.01)
    xml_api.auth_failures_left = 1  # the rules are read (old state); the next GET is rejected once
    await asyncio.sleep(0.25)  # the cycle waits to try the login again
    await hass.services.async_call(SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True)
    await cycle
    await hass.async_block_till_done(wait_background_tasks=True)
    assert xml_api.records["FirewallRule"][1]["Status"] == "Enable"
    assert _state(hass, entity_id) == STATE_ON
    # The re-read requested by the switch waits for the running cycle; from
    # HA 2026.x the request debouncer then holds it for its 10 s cooldown.
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=11))
    await hass.async_block_till_done(wait_background_tasks=True)
    # setup, the cycle, the read for the write, the re-read
    assert xml_api.count("get", "FirewallRule") == 4
    assert _state(hass, entity_id) == STATE_ON


# ── Switches: feedback while the write is pending (#94) ──────────────────────


def _call(hass: HomeAssistant, service: str, entity_id: str) -> asyncio.Task[Any]:
    """A switch service call as a running task, as a dashboard tap makes one."""
    return hass.async_create_task(
        hass.services.async_call(SWITCH_DOMAIN, service, {ATTR_ENTITY_ID: entity_id}, blocking=True)
    )


def _xml(hass: HomeAssistant) -> Any:
    return hass.config_entries.async_entries("sophos_firewall")[0].runtime_data.xml


async def test_switch_shows_the_target_while_the_write_is_pending(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The tile showed the old state for the whole write (10-60 s in the
    field): the target state now shows at once, marked pending."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    xml_api.delay = 0.2
    call = _call(hass, SERVICE_TURN_ON, entity_id)
    await asyncio.sleep(0.05)
    assert not call.done() and xml_api.count("set", "FirewallRule") == 0
    assert _state(hass, entity_id) == STATE_ON
    assert _attrs(hass, entity_id)["pending"] is True
    assert _attrs(hass, entity_id)["icon"] == "mdi:timer-sand"
    await call
    assert xml_api.records["FirewallRule"][1]["Status"] == "Enable"
    assert _state(hass, entity_id) == STATE_ON
    assert _attrs(hass, entity_id)["pending"] is False
    assert "icon" not in _attrs(hass, entity_id)  # back to icons.json


async def test_pending_stays_out_of_the_recorder(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity = next(
        e for e in hass.data["entity_components"]["switch"].entities
        if e.entity_id == f"switch.{P}_switch_fwrule_block_guest"
    )
    assert "pending" in entity._unrecorded_attributes  # noqa: SLF001


async def test_a_write_without_the_right_names_the_area(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """A refused write (599) says which area needs Read-write (#233)."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    xml_api.set_codes["FirewallRule"] = "599"
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, SERVICE_TURN_ON, entity_id)
    assert err.value.translation_key == "write_not_allowed"
    assert err.value.translation_placeholders is not None
    assert err.value.translation_placeholders["area"] == "Rules and policies"
    assert _state(hass, entity_id) == STATE_OFF


async def test_a_switch_without_the_right_to_read_asks_for_read_write(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The read before the write is refused first; read-only would not do."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    xml_api.fail_tags["FirewallRule"] = "599"
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, SERVICE_TURN_ON, f"switch.{P}_switch_fwrule_block_guest")
    assert err.value.translation_key == "write_not_allowed"
    assert err.value.translation_placeholders is not None
    assert err.value.translation_placeholders["area"] == "Rules and policies"
    assert ("set", "FirewallRule") not in xml_api.requests


async def test_a_switch_names_a_rejected_login(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    xml_api.password = "rotated"
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, SERVICE_TURN_ON, entity_id)
    assert err.value.translation_key == "login_rejected"
    assert _state(hass, entity_id) == STATE_OFF


async def test_failed_write_flips_back_and_still_raises(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    xml_api.reject_sets.add("FirewallRule")
    xml_api.delay = 0.2
    call = _call(hass, SERVICE_TURN_ON, entity_id)
    await asyncio.sleep(0.05)
    assert _state(hass, entity_id) == STATE_ON  # the target, while pending
    with pytest.raises(HomeAssistantError) as err:
        await call
    assert err.value.translation_key == "write_failed"
    assert _state(hass, entity_id) == STATE_OFF  # flipped back
    assert _attrs(hass, entity_id)["pending"] is False


async def test_same_target_twice_is_one_write(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """A second tap while the write is pending used to queue a second write
    of 10-60 s. It now awaits the same write, and both callers get its result."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    xml_api.delay = 0.2
    first = _call(hass, SERVICE_TURN_ON, entity_id)
    await asyncio.sleep(0.05)
    second = _call(hass, SERVICE_TURN_ON, entity_id)
    await asyncio.gather(first, second)
    assert xml_api.count("set", "FirewallRule") == 1
    assert _state(hass, entity_id) == STATE_ON


async def test_same_target_twice_both_get_the_failure(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    xml_api.reject_sets.add("FirewallRule")
    xml_api.delay = 0.2
    first = _call(hass, SERVICE_TURN_ON, entity_id)
    await asyncio.sleep(0.05)
    second = _call(hass, SERVICE_TURN_ON, entity_id)
    results = await asyncio.gather(first, second, return_exceptions=True)
    assert [getattr(r, "translation_key", None) for r in results] == ["write_failed"] * 2


async def test_taken_back_before_the_write_is_sent_writes_nothing(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Off, then on again, while the first write still waits for the request
    slot: the last request wins, and as the rule already has that state,
    nothing goes to the firewall at all."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_allow_lan_to_iot"  # enabled
    async with _xml(hass).client.request_slot():  # a poll holds the slot
        off = _call(hass, SERVICE_TURN_OFF, entity_id)
        await asyncio.sleep(0.05)
        assert _state(hass, entity_id) == STATE_OFF
        on = _call(hass, SERVICE_TURN_ON, entity_id)
        await asyncio.sleep(0.05)
        assert _state(hass, entity_id) == STATE_ON
    await asyncio.gather(off, on)
    assert xml_api.count("set", "FirewallRule") == 0
    assert xml_api.records["FirewallRule"][0]["Status"] == "Enable"
    assert _state(hass, entity_id) == STATE_ON


async def test_changed_twice_before_the_write_is_sent_is_one_write(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_block_guest"  # disabled
    async with _xml(hass).client.request_slot():
        calls = []
        for service in (SERVICE_TURN_ON, SERVICE_TURN_OFF, SERVICE_TURN_ON):
            calls.append(_call(hass, service, entity_id))
            await asyncio.sleep(0.02)
    await asyncio.gather(*calls)
    assert xml_api.count("set", "FirewallRule") == 1
    assert xml_api.records["FirewallRule"][1]["Status"] == "Enable"


async def test_opposite_target_after_the_write_was_sent_is_written_after_it(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """A write already sent can't be called back: the opposite request waits
    for it, then writes. The tile shows the last request throughout."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    xml_api.delay = 0.3
    on = _call(hass, SERVICE_TURN_ON, entity_id)
    await asyncio.sleep(0.45)  # read answered at 0.3 s, write answered at 0.6 s
    assert _state(hass, entity_id) == STATE_ON
    off = _call(hass, SERVICE_TURN_OFF, entity_id)
    await asyncio.sleep(0.01)
    assert _state(hass, entity_id) == STATE_OFF
    await asyncio.gather(on, off)
    assert xml_api.count("set", "FirewallRule") == 2
    assert xml_api.records["FirewallRule"][1]["Status"] == "Disable"
    assert _state(hass, entity_id) == STATE_OFF


async def test_unload_while_a_write_waits_leaves_no_caller_hanging(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entry = hass.config_entries.async_entries("sophos_firewall")[0]
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    async with _xml(hass).client.request_slot():
        call = _call(hass, SERVICE_TURN_ON, entity_id)
        await asyncio.sleep(0.05)
        await hass.config_entries.async_unload(entry.entry_id)
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(call, 5)
    assert xml_api.count("set", "FirewallRule") == 0


async def test_failure_after_a_confirmed_write_shows_the_confirmed_state(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Review of #98: on, then off while the on-write is sent; the on-write
    is confirmed, the off-write fails. The firewall has "Enable", so the
    switch shows on, not the poll from before both writes."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_block_guest"  # disabled
    xml_api.delay = 0.3
    on = _call(hass, SERVICE_TURN_ON, entity_id)
    await asyncio.sleep(0.45)  # the on-write is on its way
    off = _call(hass, SERVICE_TURN_OFF, entity_id)
    while xml_api.count("set", "FirewallRule") < 1:  # the on-write is confirmed
        await asyncio.sleep(0.01)
    xml_api.reject_sets.add("FirewallRule")
    await on
    with pytest.raises(HomeAssistantError):
        await off
    assert xml_api.records["FirewallRule"][1]["Status"] == "Enable"
    assert _state(hass, entity_id) == STATE_ON
    assert _attrs(hass, entity_id)["pending"] is False
    await hass.async_block_till_done(wait_background_tasks=True)  # the re-read
    assert _state(hass, entity_id) == STATE_ON


async def test_poll_answered_during_the_write_does_not_flip_the_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """A poll that read the rules before the tap answers while the write is
    pending, with the old state: the switch keeps showing the target."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    coordinator = _xml(hass)
    xml_api.delay = 0.2
    coordinator.invalidate("firewall_rules")
    cycle = hass.async_create_task(coordinator.async_refresh())
    await asyncio.sleep(0.05)  # the poll holds the slot, reading the old state
    call = _call(hass, SERVICE_TURN_ON, entity_id)
    await cycle  # answered with "Disable" while the write waits
    assert _state(hass, entity_id) == STATE_ON
    await call
    assert _state(hass, entity_id) == STATE_ON
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _state(hass, entity_id) == STATE_ON


async def test_rejected_switch_write_raises_translated_error(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    xml_api.reject_sets.add("FirewallRule")
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    with pytest.raises(HomeAssistantError) as err:
        await hass.services.async_call(
            SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True
        )
    assert err.value.translation_key == "write_failed"
    assert _state(hass, entity_id) == STATE_OFF


async def test_switch_write_timeout_is_translated(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Regression (A8): a timeout escaped as a raw TimeoutError."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    xml_api.exc = TimeoutError()
    with pytest.raises(HomeAssistantError) as err:
        await hass.services.async_call(
            SWITCH_DOMAIN, SERVICE_TURN_OFF,
            {ATTR_ENTITY_ID: f"switch.{P}_switch_fwrule_allow_lan_to_iot"}, blocking=True,
        )
    assert err.value.translation_key == "write_failed"


# ── Diagnostics ───────────────────────────────────────────────────────────────


async def test_diagnostics_redacts_secrets(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """Regression (A11): the serial number leaked under its OID key."""
    entry = make_entry()
    await setup_entry(hass, entry)
    diag = await async_get_config_entry_diagnostics(hass, entry)
    text = str(diag)
    for secret in ("secret", "C0100TESTSERIAL", "aa:bb:cc:00:11:22", "192.0.2.50", "127.0.0.1"):
        assert secret not in text, secret
    assert diag["xml"]["endpoints"]["interfaces"]["available"] is True
    assert diag["snmp"]["is_virtual"] is None  # decided after three empty health reads
    assert diag["snmp"]["data"]["stats"]["memory_percent"] == 33
    # Leases: count and field names only, so a wrong shape (#29) is visible.
    assert diag["xml"]["data"]["dhcp_servers"]["Main_DHCP"]["static_leases"] == {
        "count": 2, "fields": ["HostName", "IPAddress", "MACAddress"]
    }


async def test_diagnostics_show_only_a_current_error(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory, xml_api: FakeSophosApi
) -> None:
    """HA never clears last_exception after a successful update, so the
    diagnostics showed an old outage beside last_update_success true (field
    diagnostics 1.5.0b2). The error is shown only while it is current."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    xml_api.exc = TimeoutError()
    await _tick(hass, freezer, 30)
    diag = await async_get_config_entry_diagnostics(hass, entry)
    assert diag["xml"]["last_update_success"] is False
    assert "UpdateFailed" in diag["xml"]["last_exception"]

    xml_api.exc = None
    await _tick(hass, freezer, 30)
    diag = await async_get_config_entry_diagnostics(hass, entry)
    assert diag["xml"]["last_update_success"] is True
    assert diag["xml"]["last_exception"] is None


async def test_diagnostics_replace_firewall_rule_names(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The NAT wizard names a forward's firewall rule after its server
    (#127, field data with placeholders): no rule name may appear in the
    diagnostics, only rule_1, rule_2 ... with the rule's other fields."""
    wizard_rule = {
        **xml_api.records["FirewallRule"][0],
        "Name": "DNAT to 192.0.2.10-SERVER_A1_1700000000000",
    }
    xml_api.records["FirewallRule"].append(wizard_rule)
    names = [record["Name"] for record in xml_api.records["FirewallRule"]]
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    diag = await async_get_config_entry_diagnostics(hass, entry)
    text = str(diag)
    for name in names:
        assert name not in text, name
    assert "SERVER_A1" not in text
    rules = diag["xml"]["data"]["firewall_rules"]
    assert list(rules) == [f"rule_{n}" for n in range(1, len(names) + 1)]
    assert all(rule["name"] == key for key, rule in rules.items())
    assert rules["rule_1"]["enabled"] is not None  # the fields a report needs stay


async def test_diagnostics_redact_the_hostname(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """The hostname often names the owner or household (#63); it was in the
    XML admin settings and in the SNMP device info. Object names stay."""
    entry = make_entry()
    await setup_entry(hass, entry)
    diag = await async_get_config_entry_diagnostics(hass, entry)
    assert "MyFirewall" not in str(diag)
    assert diag["xml"]["data"]["admin"]["hostname"] == "**REDACTED**"
    assert diag["snmp"]["data"]["device"]["name"] == "**REDACTED**"
    assert diag["snmp"]["data"]["device"]["model"] == "SFVH_KV01_SFOS"
    assert "Main_DHCP" in diag["xml"]["data"]["dhcp_servers"]


async def test_diagnostics_redact_snmp_v3_credentials(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry(
        snmp_protocol="v3", snmp_v3_user="ha-user", snmp_v3_auth_protocol="sha256",
        snmp_v3_auth_key="auth-secret", snmp_v3_priv_protocol="aes",
        snmp_v3_priv_key="priv-secret",
    )
    await setup_entry(hass, entry)
    diag = await async_get_config_entry_diagnostics(hass, entry)
    for secret in ("ha-user", "auth-secret", "priv-secret"):
        assert secret not in str(diag), secret
    assert diag["entry"]["options"]["snmp_v3_auth_protocol"] == "sha256"


# ── Missing values are unknown, never invented ────────────────────────────────


def test_items_callbacks_return_none_before_the_first_fetch() -> None:
    """DynamicFamily contract: None = never fetched (nothing is added or removed)."""
    from custom_components.sophos_firewall import binary_sensor, sensor, switch
    from custom_components.sophos_firewall.models import SnmpData, XmlData

    xml, snmp = XmlData(), SnmpData()
    assert switch._rule_items(xml) is None  # noqa: SLF001
    assert switch._policy_items(xml) is None  # noqa: SLF001
    assert sensor._dhcp_items(xml) is None  # noqa: SLF001
    assert sensor._fan_items(snmp) is None  # noqa: SLF001
    assert sensor._cpu_usage_items(snmp) is None  # noqa: SLF001
    assert sensor._cpu_core_items(snmp) is None  # noqa: SLF001
    assert sensor._traffic_items("rx_rate", set)(snmp) is None  # noqa: SLF001
    assert binary_sensor._vpn_items(snmp) is None  # noqa: SLF001
    assert binary_sensor._psu_items(snmp) is None  # noqa: SLF001


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_summaries_are_unknown_when_nothing_is_reported(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """No service/license reported a state: "unknown", not "0 running"."""
    from .fake_snmp import SOPHOS

    snmp_agent.remove_prefix(f"{SOPHOS}.3")
    snmp_agent.remove_prefix(f"{SOPHOS}.5")
    snmp_agent.remove_prefix(f"{SOPHOS}.2.2.0")  # uptime
    await setup_entry(hass, make_entry())
    assert _state(hass, f"sensor.{P}_sensor_services_summary") == "unknown"
    assert _state(hass, f"sensor.{P}_sensor_licenses_summary") == "unknown"
    assert _state(hass, f"sensor.{P}_sensor_uptime") == "unknown"
    assert _state(hass, f"sensor.{P}_service_ips") == "unknown"


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_unparseable_license_expiry_is_none(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    from .fake_snmp import SOPHOS, OctetString

    snmp_agent.set(f"{SOPHOS}.5.1.2.0", OctetString(b"never"))  # base firewall
    await setup_entry(hass, make_entry())
    assert _attrs(hass, f"sensor.{P}_license_base_fw")["expiry_date"] is None
    assert _attrs(hass, f"sensor.{P}_sensor_licenses_summary")["next_expiry"] == "Jan 5 2026"


async def test_dhcp_server_without_status(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    del xml_api.records["DHCPServer"][0]["Status"]
    await setup_entry(hass, make_entry(snmp_enabled=False))
    entity_id = f"sensor.{P}_dhcp_leases_main_dhcp"
    assert _state(hass, entity_id) == "unknown"
    assert _attrs(hass, entity_id)["lease_count"] == 2


async def test_dhcp_server_with_a_status_we_do_not_know(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.records["DHCPServer"][0]["Status"] = "2"  # invented
    await setup_entry(hass, make_entry(snmp_enabled=False))
    assert _state(hass, f"sensor.{P}_dhcp_leases_main_dhcp") == "unknown"
    assert _state(hass, f"sensor.{P}_dhcp_leases_guest_dhcp") == "off"


async def test_web_filter_without_policies_or_default_action(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.records["WebFilterPolicy"] = [{"Name": "Kids"}]  # no DefaultAction
    entry = make_entry(snmp_enabled=False, write_access=True)
    await setup_entry(hass, entry)
    assert _state(hass, f"sensor.{P}_sensor_web_filter_default_action") == "unknown"
    assert _state(hass, f"switch.{P}_switch_webfilter_kids") == "unknown"

    xml_api.records["WebFilterPolicy"] = []
    entry.runtime_data.xml.invalidate("web_filter_policies")
    await entry.runtime_data.xml.async_refresh()
    await hass.async_block_till_done()
    assert _state(hass, f"sensor.{P}_sensor_web_filter_default_action") == "unknown"


async def test_rejected_web_filter_write_names_the_policy(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    xml_api.reject_sets.add("WebFilterPolicy")
    with pytest.raises(HomeAssistantError) as err:
        await hass.services.async_call(
            SWITCH_DOMAIN, SERVICE_TURN_ON,
            {ATTR_ENTITY_ID: f"switch.{P}_switch_webfilter_kids"}, blocking=True,
        )
    assert err.value.translation_key == "write_failed"
    assert err.value.translation_placeholders["name"] == "Kids"


# ── Entities follow the enabled data sources ──────────────────────────────────


async def test_entities_of_disabled_sources_are_not_created(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """Default install: backup and HA polling are off → no forever-unavailable entities."""
    await setup_entry(hass, make_entry())
    for entity_id in (
        f"sensor.{P}_sensor_backup_frequency",
        f"binary_sensor.{P}_ha_enabled",
        f"sensor.{P}_ha_current_state",
        f"sensor.{P}_ha_peer_state",
    ):
        assert hass.states.get(entity_id) is None, entity_id


async def test_switching_a_source_off_removes_its_entities(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry()
    await setup_entry(hass, entry)
    registry = er.async_get(hass)
    assert registry.async_get(f"sensor.{P}_sensor_memory_percent") is not None
    assert registry.async_get(f"binary_sensor.{P}_vpn_1") is not None

    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "poll_snmp_stats": False, "poll_snmp_tunnels": False}
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    assert registry.async_get(f"sensor.{P}_sensor_memory_percent") is None
    assert registry.async_get(f"sensor.{P}_sensor_uptime") is None
    assert registry.async_get(f"binary_sensor.{P}_vpn_1") is None
    assert registry.async_get(f"sensor.{P}_sensor_services_summary") is not None


async def test_switching_snmp_off_removes_exactly_the_snmp_entities(
    hass: HomeAssistant, xml_api: FakeSophosApi, hardware_agent: FakeSnmpAgent
) -> None:
    """Review finding: with SNMP switched off, every SNMP entity stayed
    "unavailable". Compared against an XML-only setup of the same firewall,
    so no SNMP entity is left and no XML entity is lost."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    registry = er.async_get(hass)

    def _entities() -> set[str]:
        return {e.entity_id for e in er.async_entries_for_config_entry(registry, entry.entry_id)}

    xml_only = _entities()
    hass.config_entries.async_update_entry(entry, options={**entry.options, "snmp_enabled": True, "poll_snmp_ha": True})
    await hass.async_block_till_done(wait_background_tasks=True)
    with_snmp = _entities()
    assert {f"sensor.{P}_sensor_memory_percent", f"sensor.{P}_service_ips",
            f"sensor.{P}_traffic_rx_rate_portb", f"sensor.{P}_sensor_cpu_core_1",
            f"sensor.{P}_sensor_fan_1", f"binary_sensor.{P}_psu_psu_1",
            f"binary_sensor.{P}_vpn_1", f"binary_sensor.{P}_ha_enabled",
            f"sensor.{P}_ha_current_state"} <= with_snmp - xml_only

    hass.config_entries.async_update_entry(entry, options={**entry.options, "snmp_enabled": False})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _entities() == xml_only


async def test_snmp_that_fails_to_start_keeps_its_entities(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """Only the user's choice removes entities, not an SNMP start error."""
    entry = make_entry()
    await setup_entry(hass, entry)
    registry = er.async_get(hass)
    assert registry.async_get(f"sensor.{P}_sensor_memory_percent") is not None
    with patch(
        "custom_components.sophos_firewall.SNMPClient.preload", side_effect=OSError("boom")
    ):
        await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.runtime_data.snmp is None
    assert registry.async_get(f"sensor.{P}_sensor_memory_percent") is not None


async def test_hardware_entities_survive_a_missing_row(
    hass: HomeAssistant, xml_api: FakeSophosApi, hardware_agent: FakeSnmpAgent
) -> None:
    """A failed PSU/fan dropping out of the table must keep its entity."""
    from .fake_snmp import FAN_SPEED, PSU_STATUS

    entry = make_entry()
    await setup_entry(hass, entry)
    hardware_agent.remove_prefix(f"{PSU_STATUS}.2")
    hardware_agent.remove_prefix(f"{FAN_SPEED}.3")
    entry.runtime_data.snmp.invalidate("health")
    await entry.runtime_data.snmp.async_refresh()
    await hass.async_block_till_done()
    registry = er.async_get(hass)
    assert registry.async_get(f"binary_sensor.{P}_psu_psu_2") is not None
    assert registry.async_get(f"sensor.{P}_sensor_fan_3") is not None


# ── Switch optimistic state ───────────────────────────────────────────────────


async def test_switch_shows_firewall_truth_after_reread(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """A write the firewall accepts but does not apply reverts after the re-read."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_fwrule_block_guest"
    original = xml_api._answer

    def accept_but_ignore(url, data):
        response = original(url, data)
        xml_api.records["FirewallRule"][1]["Status"] = "Disable"
        return response

    xml_api._answer = accept_but_ignore  # type: ignore[method-assign]
    await hass.services.async_call(SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True)
    await hass.async_block_till_done()
    assert _state(hass, entity_id) == STATE_OFF


async def test_switch_with_failed_reread_is_unavailable_not_stale(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory, xml_api: FakeSophosApi
) -> None:
    """If the re-read after a write fails, the old value must not come back."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = f"switch.{P}_switch_webfilter_kids"
    xml_api.break_gets_after_set.add("WebFilterPolicy")
    await hass.services.async_call(SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True)
    await hass.async_block_till_done()
    assert _state(hass, entity_id) == STATE_UNAVAILABLE
    xml_api.broken_gets.clear()
    await _tick(hass, freezer, 30)  # failed endpoints are retried on the next run
    assert _state(hass, entity_id) == STATE_ON


async def test_v102_policy_table_leftovers_removed_without_ipsec(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """Field test: no IPsec connections → empty tunnel table after a successful
    walk → the VPN entities v1.0.2 created from the policy table must go."""
    from .fake_snmp import VPN_ENTRY

    snmp_agent.remove_prefix(VPN_ENTRY)
    entry = make_entry()
    entry.add_to_hass(hass)
    registry = er.async_get(hass)
    for index in (1, 4, 9):
        registry.async_get_or_create(
            "binary_sensor", "sophos_firewall", f"sophos_test_entry_vpn_{index}", config_entry=entry
        )
    await setup_entry(hass, entry)

    def vpn_entities() -> list[str]:
        return [
            e.unique_id for e in er.async_entries_for_config_entry(registry, entry.entry_id)
            if "_vpn_" in e.unique_id
        ]

    assert len(vpn_entities()) == 3  # one empty walk is not enough
    for _ in range(2):
        entry.runtime_data.snmp.invalidate("tunnels")
        await entry.runtime_data.snmp.async_refresh()
        await hass.async_block_till_done()
    assert vpn_entities() == []  # third consecutive empty walk


async def test_transiently_empty_tunnel_table_keeps_entities(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """E.g. the IPsec service still starting after a firewall reboot."""
    from .fake_snmp import VPN_ENTRY, sophos_mib

    entry = make_entry()
    await setup_entry(hass, entry)
    snmp = entry.runtime_data.snmp
    registry = er.async_get(hass)
    snmp_agent.remove_prefix(VPN_ENTRY)
    for _ in range(2):
        snmp.invalidate("tunnels")
        await snmp.async_refresh()
        await hass.async_block_till_done()
    for oid, value in sophos_mib().items():  # tunnels are back
        snmp_agent.set(oid, value)
    snmp.invalidate("tunnels")
    await snmp.async_refresh()
    await hass.async_block_till_done()
    snmp_agent.remove_prefix(VPN_ENTRY)
    snmp.invalidate("tunnels")
    await snmp.async_refresh()
    await hass.async_block_till_done()
    assert registry.async_get(f"binary_sensor.{P}_vpn_1") is not None


async def test_failed_walk_never_counts_as_empty(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """The trust in empty tables must not extend to failed walks."""
    entry = make_entry()
    await setup_entry(hass, entry)
    snmp_agent.drop_prefixes = {"1.3.6.1.4.1.2604.5.1.6"}
    entry.runtime_data.snmp.invalidate("tunnels")
    await entry.runtime_data.snmp.async_refresh()
    await hass.async_block_till_done()
    assert er.async_get(hass).async_get(f"binary_sensor.{P}_vpn_1") is not None


# ── Gold: categories, defaults, icons (Phase 3) ───────────────────────────────


async def test_rarely_used_entities_are_created_disabled(
    hass: HomeAssistant, xml_api: FakeSophosApi, hardware_agent: FakeSnmpAgent
) -> None:
    await setup_entry(hass, make_entry(options={"poll_xml_backup": True, "poll_snmp_ha": True}))
    registry = er.async_get(hass)
    disabled = {
        e.entity_id.removeprefix(f"{e.domain}.{P}_")
        for e in er.async_entries_for_config_entry(registry, "sophos_test_entry")
        if e.disabled_by is er.RegistryEntryDisabler.INTEGRATION
    }
    assert disabled == {
        "fwrule_allow_lan_to_iot", "fwrule_block_guest",
        "sensor_swap_percent", "sensor_ftp_hits", "sensor_smtp_hits",
        "sensor_imap_hits", "sensor_pop3_hits",
        "sensor_ips_version", "sensor_webcat_version",
        "sensor_fan_1", "sensor_fan_2", "sensor_fan_3",
        "ha_peer_state", "sensor_backup_frequency",
        # Phase 4: per core, per service, per license
        "sensor_cpu_core_1", "sensor_cpu_core_2", "sensor_cpu_core_3", "sensor_cpu_core_4",
        *(f"service_{key}" for key in (
            "pop3", "imap", "smtp", "ftp", "http", "av", "antispam", "dns", "ha_svc", "ips",
            "apache", "ntp", "tomcat", "ssl_vpn", "ipsec_vpn", "database", "network",
            "garner", "drouting", "sshd", "dgd",
        )),
        *(f"license_{key}" for key in (
            "base_fw", "net_protect", "web_protect", "mail_protect", "web_server",
            "sandstorm", "enh_support", "enh_plus", "central_orch",
        )),
        # byte counters of every interface; rates of interfaces the XML API
        # does not list (VLANs, wireless network)
        *(f"traffic_{kind}_{name}" for kind in ("rx_bytes", "tx_bytes")
          for name in ("porta", "portb", "porta_30", "porta_40", "porta_50", "guestap")),
        *(f"traffic_{kind}_{name}" for kind in ("rx_rate", "tx_rate")
          for name in ("porta_30", "porta_40", "porta_50", "guestap")),
    }
    assert hass.states.get(f"sensor.{P}_sensor_swap_percent") is None


async def test_existing_entities_stay_enabled_and_get_their_category(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """Update from v1.0.x: disabled-by-default only applies to new entities;
    the category of existing ones is updated."""
    entry = make_entry()
    entry.add_to_hass(hass)
    registry = er.async_get(hass)
    for suffix in ("sensor_swap_percent", "sensor_uptime"):
        registry.async_get_or_create(
            "sensor", "sophos_firewall", f"sophos_test_entry_{suffix}",
            config_entry=entry, suggested_object_id=f"{P}_{suffix}",
        )
    await setup_entry(hass, entry)
    swap = registry.async_get(f"sensor.{P}_sensor_swap_percent")
    assert swap is not None and swap.disabled_by is None
    assert _state(hass, f"sensor.{P}_sensor_swap_percent") == "23"
    uptime = registry.async_get(f"sensor.{P}_sensor_uptime")
    assert uptime is not None and uptime.entity_category is er.EntityCategory.DIAGNOSTIC


async def test_icons_come_from_icons_json(
    hass: HomeAssistant, xml_api: FakeSophosApi, hardware_agent: FakeSnmpAgent
) -> None:
    """No hard-coded icons: the icon-translations rule replaces _attr_icon."""
    await setup_entry(
        hass,
        make_entry(write_access=True, options={"poll_xml_backup": True, "poll_snmp_ha": True}),
    )
    entries = er.async_entries_for_config_entry(er.async_get(hass), "sophos_test_entry")
    assert entries
    assert [e.entity_id for e in entries if e.original_icon] == []


async def _refresh_stats(hass: HomeAssistant, entry) -> None:
    snmp = entry.runtime_data.snmp
    snmp.invalidate("stats")
    await snmp.async_refresh()
    await hass.async_block_till_done()


async def test_last_boot_is_stable_and_follows_reboots(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory, xml_api: FakeSophosApi,
    snmp_agent: FakeSnmpAgent,
) -> None:
    """v1.0.x wrote a new uptime state every poll; the boot time must only
    change on a reboot (or a drift beyond the tolerance)."""
    from .fake_snmp import SOPHOS, TimeTicks

    uptime_oid = f"{SOPHOS}.2.2.0"
    uptime = 650274300  # ticks (1/100 s)
    entry = make_entry()
    await setup_entry(hass, entry)
    entity_id = f"sensor.{P}_sensor_uptime"
    first = hass.states.get(entity_id)
    assert first is not None

    # 30 s later, the agent reports 31 s more (poll timing jitter): unchanged
    freezer.tick(timedelta(seconds=30))
    snmp_agent.set(uptime_oid, TimeTicks(uptime + 3100))
    await _refresh_stats(hass, entry)
    assert hass.states.get(entity_id).state == first.state
    assert hass.states.get(entity_id).last_changed == first.last_changed

    # drift beyond the 60 s tolerance: corrected
    freezer.tick(timedelta(seconds=30))
    snmp_agent.set(uptime_oid, TimeTicks(uptime + 6000 + 9000))
    await _refresh_stats(hass, entry)
    drifted = dt_util.parse_datetime(_state(hass, entity_id))
    assert drifted == dt_util.parse_datetime(first.state) - timedelta(seconds=90)

    # state written again long after the fetch (no new data): the uptime was
    # valid at fetch time, so the boot time must not move by the elapsed time
    before = _state(hass, entity_id)
    freezer.tick(timedelta(seconds=120))
    entity = hass.data["entity_components"]["sensor"].get_entity(entity_id)
    entity.async_write_ha_state()
    assert _state(hass, entity_id) == before

    # reboot: uptime starts again
    freezer.tick(timedelta(seconds=30))
    snmp_agent.set(uptime_oid, TimeTicks(12000))
    await _refresh_stats(hass, entry)
    rebooted = dt_util.parse_datetime(_state(hass, entity_id))
    assert rebooted == (dt_util.utcnow() - timedelta(seconds=120)).replace(microsecond=0)


async def test_version_entity_without_value_is_removed_after_confirmation(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """Field test: SFOS 22 reports "not available" as the web category
    version; the entity left over from v1.0.x stayed "unavailable" forever."""
    from .fake_snmp import SOPHOS, OctetString

    snmp_agent.set(f"{SOPHOS}.1.5.0", OctetString(b"not available"))
    entry = make_entry()
    entry.add_to_hass(hass)
    registry = er.async_get(hass)
    registry.async_get_or_create(
        "sensor", "sophos_firewall", "sophos_test_entry_sensor_webcat_version",
        config_entry=entry, suggested_object_id=f"{P}_sensor_webcat_version",
    )
    await setup_entry(hass, entry)
    webcat = f"sensor.{P}_sensor_webcat_version"
    assert registry.async_get(webcat) is not None  # one answer is not enough

    snmp = entry.runtime_data.snmp
    for _ in range(2):
        snmp.invalidate("device")
        await snmp.async_refresh()
        await hass.async_block_till_done()
    assert registry.async_get(webcat) is None
    assert registry.async_get(f"sensor.{P}_sensor_ips_version") is not None


async def test_version_entity_survives_a_failed_fetch(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """Only successful answers without a value count."""
    from .fake_snmp import SOPHOS, OctetString

    snmp_agent.set(f"{SOPHOS}.1.5.0", OctetString(b"not available"))
    entry = make_entry()
    entry.add_to_hass(hass)
    er.async_get(hass).async_get_or_create(
        "sensor", "sophos_firewall", "sophos_test_entry_sensor_webcat_version",
        config_entry=entry, suggested_object_id=f"{P}_sensor_webcat_version",
    )
    await setup_entry(hass, entry)  # first confirmation
    snmp = entry.runtime_data.snmp
    snmp_agent.drop_all = True
    for _ in range(3):
        snmp.invalidate("device")
        await snmp.async_refresh()
        await hass.async_block_till_done()
    assert er.async_get(hass).async_get(f"sensor.{P}_sensor_webcat_version") is not None


# ── Per-service and per-license sensors (Phase 4) ─────────────────────────────


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_service_sensors(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    await setup_entry(hass, make_entry())
    assert _state(hass, f"sensor.{P}_service_ips") == "running"
    assert _state(hass, f"sensor.{P}_service_antispam") == "untouched"
    assert _state(hass, f"sensor.{P}_service_ssl_vpn") == "unregistered"
    assert _state(hass, f"sensor.{P}_service_tomcat") == "unknown"  # not implemented
    attrs = _attrs(hass, f"sensor.{P}_service_ips")
    assert attrs["friendly_name"] == "MyFirewall Service IPS"
    assert attrs["state_code"] == 3
    assert attrs["options"][7] == "unregistered"


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_unknown_service_code_is_unknown_and_logged(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent, caplog
) -> None:
    from .fake_snmp import SOPHOS, Integer

    snmp_agent.set(f"{SOPHOS}.3.10.0", Integer(9))  # IPS
    await setup_entry(hass, make_entry())
    assert _state(hass, f"sensor.{P}_service_ips") == "unknown"
    assert _attrs(hass, f"sensor.{P}_service_ips")["state_code"] == 9
    assert "Unknown value '9' for service ips" in caplog.text


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_license_sensors(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    await setup_entry(hass, make_entry())
    entity_id = f"sensor.{P}_license_base_fw"
    assert _state(hass, entity_id) == "subscribed"
    assert _attrs(hass, entity_id)["expiry_date"] == "2999-12-31"
    assert _attrs(hass, entity_id)["friendly_name"] == "MyFirewall License Base Firewall"
    assert _state(hass, f"sensor.{P}_license_mail_protect") == "expired"
    assert _state(hass, f"sensor.{P}_license_enh_support") == "none"
    assert _attrs(hass, f"sensor.{P}_license_enh_support")["expiry_date"] is None


async def test_service_and_license_sensors_follow_their_options(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry(options={"poll_snmp_services": False, "poll_snmp_licenses": False})
    await setup_entry(hass, entry)
    ids = [e.entity_id for e in er.async_entries_for_config_entry(er.async_get(hass), entry.entry_id)]
    assert not [i for i in ids if "_service_" in i or "_license_" in i]


# ── Interface link state (IF-MIB) ─────────────────────────────────────────────


async def test_interface_shows_the_link_not_the_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """Audit finding: InterfaceStatus is the port's on/off switch. A port
    that is switched on but has no link must not show "connected"."""
    from .fake_snmp import IF_ENTRY

    entry = make_entry()
    await setup_entry(hass, entry)
    entity_id = f"binary_sensor.{P}_iface_porta"
    assert _state(hass, entity_id) == STATE_ON
    assert _attrs(hass, entity_id)["oper_status"] == 1
    snmp_agent.set(f"{IF_ENTRY}.8.6", Integer(2))  # PortA (ifIndex 6): cable out
    snmp = entry.runtime_data.snmp
    snmp.invalidate("links")
    await snmp.async_refresh()
    await hass.async_block_till_done()
    assert _state(hass, entity_id) == STATE_OFF
    attrs = _attrs(hass, entity_id)
    assert attrs["enabled"] is True and attrs["link_source"] == "snmp"
    assert attrs["oper_status"] == 2


async def test_switched_off_interface_is_off_even_with_link(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    await setup_entry(hass, make_entry())
    # PortB: InterfaceStatus OFF in the XML fixture, ifOperStatus up(1)
    assert _state(hass, f"binary_sensor.{P}_iface_portb") == STATE_OFF


async def test_interface_without_snmp_row_falls_back_to_the_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """Review: an interface whose ifName does not match the XML Hardware
    name stayed "unknown" for good although SNMP answered."""
    from .fake_snmp import IFX_ENTRY, OctetString

    snmp_agent.set(f"{IFX_ENTRY}.1.6", OctetString(b"eth0"))  # PortA under another name
    await setup_entry(hass, make_entry())
    entity_id = f"binary_sensor.{P}_iface_porta"
    assert _state(hass, entity_id) == STATE_ON
    assert _attrs(hass, entity_id)["link_source"] == "switch"


async def test_without_snmp_the_switch_is_all_there_is(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False))
    attrs = _attrs(hass, f"binary_sensor.{P}_iface_porta")
    assert _state(hass, f"binary_sensor.{P}_iface_porta") == STATE_ON
    assert attrs["link_source"] == "switch" and attrs["oper_status"] is None


# ── Wireless, access points, PoE, IPsec (built from MIB/docs, untested) ───────


def _ap_index(name: str) -> str:
    """String INDEX encoding (RFC 2578 7.7): length, then one sub-id per byte."""
    return ".".join(str(n) for n in [len(name), *name.encode()])


async def test_access_points_and_poe(
    hass: HomeAssistant, xml_api: FakeSnmpAgent, snmp_agent: FakeSnmpAgent
) -> None:
    from .fake_snmp import Gauge, IpAddress, OctetString

    ap = f"{SOPHOS}.7.1.1"
    for name, status, clients, ip in (("AP-Garden", 0, 5, "192.0.2.21"), ("AP-Loft", 1, 0, "192.0.2.22")):
        idx = _ap_index(name)
        snmp_agent.set(f"{ap}.1.{idx}", OctetString(name.encode()))
        snmp_agent.set(f"{ap}.2.{idx}", OctetString(b"APX 120"))
        snmp_agent.set(f"{ap}.3.{idx}", IpAddress(ip))
        snmp_agent.set(f"{ap}.5.{idx}", Integer(status))
        snmp_agent.set(f"{ap}.6.{idx}", Integer(clients))
    poe = f"{SOPHOS}.9.5.1"
    snmp_agent.set(f"{poe}.2.1", OctetString(b"Port1"))
    snmp_agent.set(f"{poe}.3.1", Integer(1))
    snmp_agent.set(f"{poe}.4.1", Gauge(30000))
    snmp_agent.set(f"{poe}.5.1", Gauge(6500))
    await setup_entry(hass, make_entry())
    assert _state(hass, f"binary_sensor.{P}_ap_ap_garden") == STATE_ON
    assert _state(hass, f"binary_sensor.{P}_ap_ap_loft") == STATE_OFF
    assert _attrs(hass, f"binary_sensor.{P}_ap_ap_garden")["ip_address"] == "192.0.2.21"
    assert _state(hass, f"sensor.{P}_ap_clients_ap_garden") == "5"
    assert _state(hass, f"sensor.{P}_poe_port1") == "6.5"
    assert _attrs(hass, f"sensor.{P}_poe_port1")["limit_w"] == 30.0


async def test_no_access_points_no_entities(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    await setup_entry(hass, make_entry())
    registry = er.async_get(hass)
    ids = [e.entity_id for e in er.async_entries_for_config_entry(registry, "sophos_test_entry")]
    assert not [i for i in ids if "_ap_" in i or "_poe_" in i or "wlan" in i]


_WLAN = {"Name": "Guest WiFi", "HardwareName": "wlnet1", "SSID": "Guest", "Status": "Enable"}


async def test_wireless_network_read_only(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    xml_api.records["WirelessNetworks"] = [dict(_WLAN)]
    await setup_entry(hass, make_entry(snmp_enabled=False, poll_xml_wireless=True))
    assert _state(hass, f"binary_sensor.{P}_wlan_wlnet1") == STATE_ON
    assert _attrs(hass, f"binary_sensor.{P}_wlan_wlnet1")["ssid"] == "Guest"


async def test_wireless_network_switch(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    xml_api.records["WirelessNetworks"] = [dict(_WLAN)]
    await setup_entry(
        hass, make_entry(snmp_enabled=False, write_access=True, poll_xml_wireless=True)
    )
    entity_id = f"switch.{P}_switch_wlan_wlnet1"
    assert _state(hass, entity_id) == STATE_ON
    await hass.services.async_call(SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True)
    await hass.async_block_till_done()
    assert xml_api.records["WirelessNetworks"][0]["Status"] == "Disable"
    assert ("set", "WirelessNetworkStatus") in xml_api.requests
    assert _state(hass, entity_id) == STATE_OFF


async def test_wireless_off_by_default(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    xml_api.records["WirelessNetworks"] = [dict(_WLAN)]
    await setup_entry(hass, make_entry(snmp_enabled=False))
    assert ("get", "WirelessNetworks") not in xml_api.requests


async def test_ipsec_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    await setup_entry(hass, make_entry(write_access=True))
    entity_id = f"switch.{P}_switch_ipsec_1"
    assert _state(hass, entity_id) == STATE_ON  # Azure-VPN: activated(1)
    await hass.services.async_call(SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True)
    await hass.async_block_till_done()
    assert xml_api.ipsec_actions == [("DeActive", "Azure-VPN")]


async def test_ipsec_switch_follows_a_renumbered_row(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """Review: the switch wrote the name it saw at creation, though its
    state follows the SNMP row index."""
    from .fake_snmp import VPN_ENTRY, OctetString

    entry = make_entry(write_access=True)
    await setup_entry(hass, entry)
    snmp_agent.set(f"{VPN_ENTRY}.2.1", OctetString(b"Branch-VPN"))
    snmp = entry.runtime_data.snmp
    snmp.invalidate("tunnels")
    await snmp.async_refresh()
    await hass.async_block_till_done()
    entity_id = f"switch.{P}_switch_ipsec_1"
    await hass.services.async_call(SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True)
    assert xml_api.ipsec_actions == [("DeActive", "Branch-VPN")]


async def test_switching_snmp_off_removes_the_ipsec_switches(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """Review: with write access on and SNMP switched off, the IPsec
    switches stayed as unavailable entities."""
    entry = make_entry(write_access=True)
    await setup_entry(hass, entry)
    registry = er.async_get(hass)
    assert registry.async_get(f"switch.{P}_switch_ipsec_1") is not None
    hass.config_entries.async_update_entry(entry, options={**entry.options, "snmp_enabled": False})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert registry.async_get(f"switch.{P}_switch_ipsec_1") is None
    assert registry.async_get(f"switch.{P}_switch_fwrule_allow_lan_to_iot") is not None


async def test_ipsec_switch_without_its_row_refuses_to_write(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """No row behind the index: no connection name to send, so no request."""
    from custom_components.sophos_firewall.models import VpnTunnel
    from custom_components.sophos_firewall.sophos_client import SophosAPIError
    from custom_components.sophos_firewall.switch import SophosIpsecSwitch

    entry = make_entry(write_access=True)
    await setup_entry(hass, entry)
    runtime = entry.runtime_data
    switch = SophosIpsecSwitch(runtime.snmp, VpnTunnel(index="9", name="Gone"), runtime.xml.client)
    assert switch._object_name == "#9"
    with pytest.raises(SophosAPIError):
        await switch._write(False)
    assert xml_api.ipsec_actions == []


async def test_wireless_switch_write_error_names_the_network(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.records["WirelessNetworks"] = [dict(_WLAN)]
    await setup_entry(
        hass, make_entry(snmp_enabled=False, write_access=True, poll_xml_wireless=True)
    )
    xml_api.reject_sets.add("WirelessNetworkStatus")
    with pytest.raises(HomeAssistantError) as err:
        await hass.services.async_call(
            SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: f"switch.{P}_switch_wlan_wlnet1"},
            blocking=True,
        )
    assert err.value.translation_placeholders["name"] == "Guest WiFi"


def test_callback_decorates_the_sync_helper_only() -> None:
    """@callback belongs to the sync helper; on an async function it would
    claim it may run in the event loop without being awaited."""
    from homeassistant.core import is_callback

    from custom_components.sophos_firewall import entity

    assert is_callback(entity.async_remove_stale_entities)
    assert not is_callback(entity.async_require_admin)
