"""Parental control: "Internet access" switches and the rule checks (R12, R9a, #175)."""
from __future__ import annotations

from typing import Any

import pytest
from homeassistant.auth.const import GROUP_ID_USER
from homeassistant.components.switch import DOMAIN as SWITCH_DOMAIN
from homeassistant.const import (
    ATTR_ENTITY_ID,
    SERVICE_TURN_OFF,
    SERVICE_TURN_ON,
    STATE_OFF,
    STATE_ON,
    STATE_UNKNOWN,
)
from homeassistant.core import Context, Event, HomeAssistant, callback
from homeassistant.data_entry_flow import FlowResultType, UnknownFlow
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.sophos_firewall import logbook
from custom_components.sophos_firewall.changes import EVENT_CHANGE
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.diagnostics import async_get_config_entry_diagnostics
from custom_components.sophos_firewall.mac_hosts import device_identifier
from custom_components.sophos_firewall.models import MacHost
from custom_components.sophos_firewall.parental import overlaps
from custom_components.sophos_firewall.sophos_client import SophosClient
from custom_components.sophos_firewall.switch import SophosInternetAccessSwitch

from .conftest import ENTRY_ID, in_sections, make_entry, setup_entry
from .fake_sophos import FakeSophosApi

RULE = "HA Parental"
KIDS = "switch.kids_devices_internet_access"
PLUG = "switch.shelly_plug_internet_access"


def _add_rule(api: FakeSophosApi, **changes: Any) -> dict[str, Any]:
    """The integration's own block rule, first of all rules, as the admin
    prepares it: Drop, LAN to WAN, no source networks, off. The fake's
    other rules move behind it (Position/After as on SFOS 22.0.3, #175)."""
    rule: dict[str, Any] = {
        "Name": RULE, "Description": "", "IPFamily": "IPv4", "Status": "Disable",
        "Position": "Top", "PolicyType": "Network",
        "NetworkPolicy": {
            "Action": "Drop", "LogTraffic": "Disable", "SkipLocalDestined": "Disable",
            "SourceZones": {"Zone": "LAN"}, "DestinationZones": {"Zone": "WAN"},
            "Schedule": "All The Time",
        },
        **changes,
    }
    rules = api.records["FirewallRule"]
    rules[0] |= {"Position": "After", "After": {"Name": RULE}}
    rules.insert(0, rule)
    return rule


def _entry(**options: Any) -> Any:
    return make_entry(
        snmp_enabled=False, write_access=True, poll_xml_mac_hosts=True,
        parental_rule=RULE, parental_devices=["Kids Devices", "Shelly Plug"],
        **options,
    )


def _rule(api: FakeSophosApi) -> dict[str, Any]:
    return next(r for r in api.records["FirewallRule"] if r["Name"] == RULE)


def _sources(api: FakeSophosApi) -> list[str] | None:
    """The rule's source networks; None when it has no SourceNetworks block."""
    block = _rule(api)["NetworkPolicy"].get("SourceNetworks")
    if block is None:
        return None
    networks = block["Network"]
    return [networks] if isinstance(networks, str) else list(networks)


async def _switch(hass: HomeAssistant, entity_id: str, on: bool, **kwargs: Any) -> None:
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON if on else SERVICE_TURN_OFF,
        {ATTR_ENTITY_ID: entity_id}, blocking=True, **kwargs,
    )
    await hass.async_block_till_done(wait_background_tasks=True)


def _collect(hass: HomeAssistant, events: list[Event]) -> None:
    @callback
    def collect(event: Event) -> None:
        events.append(event)

    hass.bus.async_listen(EVENT_CHANGE, collect)


def _issues(hass: HomeAssistant) -> dict[str, ir.IssueEntry]:
    prefix = "parental_"
    return {
        issue_id.removesuffix(f"_{ENTRY_ID}"): issue
        for (domain, issue_id), issue in ir.async_get(hass).issues.items()
        if domain == DOMAIN and issue_id.startswith(prefix)
    }


async def _poll(hass: HomeAssistant) -> None:
    """Read the firewall again, as the next poll would."""
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    entry.runtime_data.xml.invalidate("firewall_rules", "mac_hosts")
    await entry.runtime_data.xml.async_refresh()
    await hass.async_block_till_done()


# ── Switches ──────────────────────────────────────────────────────────────────


async def test_a_lists_switch_names_its_members(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Who a tap blocks: known devices by name, others by address (#150)."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    await _poll(hass)  # now the MAC host devices exist
    assert hass.states.get(KIDS).attributes["members"] == ["Kids Tablet", "02:00:5E:10:00:03"]
    assert "members" not in hass.states.get(PLUG).attributes  # one device: itself
    # It can hold addresses of devices nobody named (privacy, R67).
    assert "members" in SophosInternetAccessSwitch._unrecorded_attributes
    assert "pending" in SophosInternetAccessSwitch._unrecorded_attributes


async def test_a_mac_host_shows_its_lists_and_what_blocks_it(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The tablet is blocked through a list, which nothing on its own device
    showed (#150)."""
    tablet, plug = "sensor.kids_tablet_mac_address", "sensor.shelly_plug_mac_address"
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    assert hass.states.get(tablet).attributes["mac_lists"] == ["Kids Devices"]
    assert hass.states.get(tablet).attributes["blocked_by"] == []
    assert hass.states.get(plug).attributes["mac_lists"] == []

    await _switch(hass, KIDS, False)
    assert hass.states.get(tablet).attributes["blocked_by"] == ["Kids Devices"]
    assert hass.states.get(plug).attributes["blocked_by"] == []
    await _switch(hass, PLUG, False)
    await _poll(hass)
    assert hass.states.get(plug).attributes["blocked_by"] == ["Shelly Plug"]

    # Switched off on the firewall: the sources stay, but block nobody.
    _rule(xml_api)["Status"] = "Disable"
    await _poll(hass)
    assert hass.states.get(tablet).attributes["blocked_by"] == []
    # The rule is gone: unknown, not "not blocked".
    xml_api.records["FirewallRule"].remove(_rule(xml_api))
    await _poll(hass)
    assert hass.states.get(tablet).attributes["blocked_by"] is None
    assert "mac_lists" not in hass.states.get("sensor.kids_devices_mac_addresses").attributes


async def test_without_parental_control_a_mac_host_shows_only_its_lists(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, poll_xml_mac_hosts=True))
    attrs = hass.states.get("sensor.kids_tablet_mac_address").attributes
    assert attrs["mac_lists"] == ["Kids Devices"]
    assert "blocked_by" not in attrs


async def test_switches_for_the_chosen_objects_only(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """A switch on the device of each chosen MAC host and MAC list; the
    third MAC host gets none (#175: only what you pick)."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    assert hass.states.get(KIDS).state == STATE_ON  # on = allowed
    assert hass.states.get(PLUG).state == STATE_ON
    assert hass.states.get("switch.kids_tablet_internet_access") is None
    entity = er.async_get(hass).async_get(KIDS)
    assert entity is not None
    assert entity.unique_id == f"{ENTRY_ID}_internet_access_Kids Devices"
    assert entity.entity_category is None  # for dashboards and Assist
    device = dr.async_get(hass).async_get(entity.device_id or "")
    assert device is not None
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    assert (DOMAIN, device_identifier(entry, "Kids Devices")) in device.identifiers
    assert _issues(hass) == {}  # rule off, but nobody is blocked


async def test_first_block_enables_the_rule_last_allow_disables_it(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """No placeholder (#175): the rule is never on without sources, which
    SFOS reads as "Any" (field data SFOS 22.0.3)."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry())

    await _switch(hass, KIDS, False)
    assert _sources(xml_api) == ["Kids Devices"]
    assert _rule(xml_api)["Status"] == "Enable"
    assert hass.states.get(KIDS).state == STATE_OFF

    await _switch(hass, PLUG, False)
    assert _sources(xml_api) == ["Kids Devices", "Shelly Plug"]

    await _switch(hass, KIDS, True)
    assert _sources(xml_api) == ["Shelly Plug"]
    assert _rule(xml_api)["Status"] == "Enable"  # the plug is still blocked

    await _switch(hass, PLUG, True)
    assert _sources(xml_api) is None  # no empty block left behind
    assert _rule(xml_api)["Status"] == "Disable"
    assert hass.states.get(PLUG).state == STATE_ON
    # Every tap was one write: source and status together.
    assert xml_api.count("set", "FirewallRule") == 4


async def test_allow_disables_a_rule_left_on_without_sources(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """A rule switched on without sources blocks every device ("Any"); the
    next allow turns it off instead of leaving it."""
    _add_rule(xml_api, Status="Enable")
    await setup_entry(hass, _entry())
    assert set(_issues(hass)) == {"parental_rule_open"}  # #185 review
    await _switch(hass, KIDS, False)
    await _switch(hass, KIDS, True)
    assert _rule(xml_api)["Status"] == "Disable"
    await _poll(hass)
    assert _issues(hass) == {}


async def test_block_again_turns_a_switched_off_rule_back_on(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api, Status="Disable")
    _rule(xml_api)["NetworkPolicy"]["SourceNetworks"] = {"Network": "Kids Devices"}
    await setup_entry(hass, _entry())
    assert "parental_rule_off" in _issues(hass)
    await _switch(hass, KIDS, False)
    assert _rule(xml_api)["Status"] == "Enable"
    assert _sources(xml_api) == ["Kids Devices"]
    await _poll(hass)
    assert "parental_rule_off" not in _issues(hass)


BLOCKED = "sensor.myfirewall_parental_blocked"


async def test_blocked_sensor_counts_and_names_who_is_offline(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    state = hass.states.get(BLOCKED)
    assert state is not None
    assert state.state == "0"
    assert state.attributes["blocked"] == []

    await _switch(hass, KIDS, False)
    await _poll(hass)
    assert hass.states.get(BLOCKED).state == "1"
    assert hass.states.get(BLOCKED).attributes["blocked"] == ["Kids Devices"]

    # Shown by the name the device has in Home Assistant.
    registry = dr.async_get(hass)
    device = next(
        d for d in dr.async_entries_for_config_entry(registry, ENTRY_ID)
        if d.name == "Kids Devices"
    )
    registry.async_update_device(device.id, name_by_user="Anna")
    await _poll(hass)
    assert hass.states.get(BLOCKED).attributes["blocked"] == ["Anna"]


async def test_blocked_sensor_with_the_rule_off_or_gone(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Sources in a rule that is off block nobody; a missing rule is unknown.
    Objects not picked in the options are not counted."""
    _add_rule(xml_api, Status="Disable")
    _rule(xml_api)["NetworkPolicy"]["SourceNetworks"] = {
        "Network": ["Kids Devices", "Kids Tablet"],
    }
    await setup_entry(hass, _entry())
    assert hass.states.get(BLOCKED).state == "0"

    _rule(xml_api)["Status"] = "Enable"
    await _poll(hass)
    assert hass.states.get(BLOCKED).attributes["blocked"] == ["Kids Devices"]

    xml_api.records["FirewallRule"].remove(_rule(xml_api))
    await _poll(hass)
    assert hass.states.get(BLOCKED).state == STATE_UNKNOWN


async def test_no_blocked_sensor_without_parental_control(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    entry = _entry()
    await setup_entry(hass, entry)
    assert hass.states.get(BLOCKED) is not None
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "parental_rule": ""}
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(BLOCKED) is None
    assert er.async_get(hass).async_get(BLOCKED) is None


async def test_a_target_the_firewall_has_is_not_written(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    events: list[Event] = []
    _collect(hass, events)
    await _switch(hass, KIDS, True)
    assert xml_api.count("set", "FirewallRule") == 0
    assert events == []  # nothing changed, so nobody is named (#183 review)


async def test_a_refused_write_flips_back_and_fires_nothing(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    events: list[Event] = []
    _collect(hass, events)
    xml_api.reject_sets.add("FirewallRule")
    with pytest.raises(HomeAssistantError):
        await _switch(hass, KIDS, False)
    assert hass.states.get(KIDS).state == STATE_ON
    assert events == []


async def test_a_timed_out_block_is_read_back(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The firewall often applies a write after the reply timed out (#46)."""
    monkeypatch.setattr(
        "custom_components.sophos_firewall.sophos_client.WRITE_READBACK_INTERVAL", 0
    )
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    xml_api.timeout_sets.add("FirewallRule")
    await _switch(hass, KIDS, False)
    assert _sources(xml_api) == ["Kids Devices"]
    assert xml_api.count("set", "FirewallRule") == 1  # never resent


async def test_the_logbook_says_who_blocked_whom(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    events: list[Event] = []
    _collect(hass, events)
    context = Context(parent_id="automation-bedtime")
    await _switch(hass, KIDS, False, context=context)
    assert [e.data for e in events] == [{
        "config_entry_id": ENTRY_ID, "kind": "internet_access", "name": "Kids Devices",
        "state": "off", "entity_id": KIDS,
    }]
    assert events[0].context.id == context.id
    describers: dict[tuple[str, str], Any] = {}
    logbook.async_describe_events(
        hass, lambda domain, name, fn: describers.__setitem__((domain, name), fn)
    )
    assert describers[(DOMAIN, EVENT_CHANGE)](events[0])["message"] == "Internet access blocked"


@pytest.mark.usefixtures("hass_owner_user")
async def test_only_admins_and_allowed_users_may_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """R41 (#104) holds for the parental switches too."""
    sam = await hass.auth.async_create_user("Sam", group_ids=[GROUP_ID_USER])
    kid = await hass.auth.async_create_user("Kid", group_ids=[GROUP_ID_USER])
    _add_rule(xml_api)
    await setup_entry(hass, _entry(allowed_users=[sam.id]))
    with pytest.raises(ServiceValidationError):
        await _switch(hass, KIDS, False, context=Context(user_id=kid.id))
    assert xml_api.count("set", "FirewallRule") == 0
    await _switch(hass, KIDS, False, context=Context(user_id=sam.id))
    assert _sources(xml_api) == ["Kids Devices"]


async def test_no_switches_without_allow_changes(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api, Position="After", After={"Name": "x"})
    entry = _entry()
    await setup_entry(hass, entry)
    assert hass.states.get(KIDS) is not None
    assert "parental_not_top" in _issues(hass)
    hass.config_entries.async_update_entry(entry, options={**entry.options, "write_access": False})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(KIDS) is None
    assert _issues(hass) == {}  # parental control is off: no checks


async def test_unchosen_objects_lose_their_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    entry = _entry()
    await setup_entry(hass, entry)
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "parental_devices": ["Shelly Plug"]}
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(KIDS) is None
    assert hass.states.get(PLUG) is not None
    hass.config_entries.async_update_entry(entry, options={**entry.options, "parental_rule": ""})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(PLUG) is None


async def test_diagnostics_hide_the_children_and_the_rule(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The chosen objects carry the children's names; the rule's name is
    hidden in the rule list too (#127)."""
    _add_rule(xml_api)
    entry = _entry()
    await setup_entry(hass, entry)
    options = (await async_get_config_entry_diagnostics(hass, entry))["entry"]["options"]
    assert options["parental_rule"] == "**REDACTED**"
    assert options["parental_devices"] == "**REDACTED**"


# ── Rule checks (R9a) ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("changes", "issue", "severity", "placeholders"),
    [
        ({"Position": "After", "After": {"Name": "Allow LAN to IoT"}},
         "parental_not_top", ir.IssueSeverity.WARNING, {"after": "Allow LAN to IoT"}),
        ({"NetworkPolicy": {"Action": "Accept", "SourceZones": {"Zone": "LAN"}}},
         "parental_not_blocking", ir.IssueSeverity.ERROR, {"action": "Accept"}),
        ({"Status": "Enable", "NetworkPolicy": {
            "Action": "Drop", "SourceNetworks": {"Network": ["Kids Devices", "Guest Devices"]}}},
         "parental_foreign_source", ir.IssueSeverity.WARNING, {"objects": "Guest Devices"}),
        ({"NetworkPolicy": {"Action": "Drop", "SourceNetworks": {"Network": "Kids Devices"}}},
         "parental_rule_off", ir.IssueSeverity.ERROR, {"devices": "Kids Devices"}),
        # On without sources = "Any": blocks everyone, switches say allowed.
        ({"Status": "Enable"}, "parental_rule_open", ir.IssueSeverity.ERROR, {}),
    ],
)
async def test_rule_checks(
    hass: HomeAssistant,
    xml_api: FakeSophosApi,
    changes: dict[str, Any],
    issue: str,
    severity: ir.IssueSeverity,
    placeholders: dict[str, str],
) -> None:
    _add_rule(xml_api, **changes)
    await setup_entry(hass, _entry())
    issues = _issues(hass)
    assert set(issues) == {issue}
    assert issues[issue].severity is severity
    assert issues[issue].translation_placeholders is not None
    assert issues[issue].translation_placeholders.items() >= {"rule": RULE, **placeholders}.items()


async def test_missing_rule_and_recovery(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, _entry())
    assert set(_issues(hass)) == {"parental_rule_missing"}
    assert hass.states.get(KIDS).state == "unknown"
    _add_rule(xml_api)
    await _poll(hass)
    assert _issues(hass) == {}
    assert hass.states.get(KIDS).state == STATE_ON


async def test_unreadable_rules_are_not_a_missing_rule(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """A missing right (599, #233) is not "someone deleted the rule"."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    await _poll(hass)
    xml_api.fail_tags["FirewallRule"] = "599"
    await _poll(hass)
    assert "parental_rule_missing" not in _issues(hass)


async def test_a_failed_poll_raises_and_clears_nothing(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api, Position="After", After={"Name": "x"})
    await setup_entry(hass, _entry())
    assert set(_issues(hass)) == {"parental_not_top"}
    xml_api.broken_gets.add("FirewallRule")
    _rule(xml_api)["Position"] = "Top"
    await _poll(hass)
    assert set(_issues(hass)) == {"parental_not_top"}


# ── Options ───────────────────────────────────────────────────────────────────


async def _open(hass: HomeAssistant, entry_id: str, *path: str) -> dict[str, Any]:
    result = await hass.config_entries.options.async_init(entry_id)
    for option in path:
        assert result["type"] is FlowResultType.MENU, result
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {"next_step_id": option}
        )
    return result


async def _settings(hass: HomeAssistant, entry_id: str) -> dict[str, Any]:
    """The settings page as the menu leads to it.

    With a block rule it is in the parental-control menu. Without one the
    setup comes first: pick the rule, then "Choose existing ..." (#175).
    """
    result = await _open(hass, entry_id, "parental_control")
    if "parental_settings" not in result["menu_options"]:
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {"next_step_id": "parental_pick_rule"}
        )
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], in_sections(result, {"parental_rule": RULE})
        )
        assert result["step_id"] == "parental_children", result
    return await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "parental_settings"}
    )


async def test_parental_control_without_allow_changes_says_what_to_turn_on(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Always in the menu, so it can be found; the page points to Allow changes."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await _open(hass, entry.entry_id)
    assert result["menu_options"] == [
        "write_access", "parental_control", "data", "snmp", "syslog", "netflow", "check", "save",
    ]
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "parental_control"}
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "parental_needs_write"}
    assert result["data_schema"].schema == {}
    result = await hass.config_entries.options.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.MENU
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "write_access"}
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"write_access": True}
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "parental_control"}
    )
    assert result["type"] is FlowResultType.MENU
    # Ticked but not saved: the creates, which write at once, stay hidden.
    assert result["menu_options"] == ["parental_settings", "back"]
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "back"}
    )
    assert result["step_id"] == "unsaved"


async def test_options_page_lists_rules_and_hosts_and_saves(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    entry = make_entry(snmp_enabled=False, write_access=True)
    await setup_entry(hass, entry)
    result = await _settings(hass, entry.entry_id)
    assert result["type"] is FlowResultType.FORM
    schema = {str(key): value for key, value in result["data_schema"].schema.items()}
    assert set(schema["parental_rule"].config["options"]) == {
        RULE, "Allow LAN to IoT", "Block Guest",
    }
    assert [o["value"] for o in schema["parental_devices"].config["options"]] == [
        "Kids Devices", "Kids Tablet", "Shelly Plug",
    ]
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], in_sections(result, {"parental_rule": RULE, "parental_devices": ["Kids Devices"]})
    )
    assert result["type"] is FlowResultType.MENU
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "save"}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options["parental_rule"] == RULE
    assert entry.options["parental_devices"] == ["Kids Devices"]
    # The switches read both: they are turned on with the rule.
    assert entry.options["poll_xml_mac_hosts"] is True
    assert entry.options["poll_xml_fw_rules"] is True
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(KIDS) is not None


@pytest.mark.parametrize(
    ("rule", "devices"),
    [
        ("", ["Kids Devices", "Shelly Plug"]),  # parental control off
        ("Block Guest", ["Kids Devices", "Shelly Plug"]),  # another rule
        (RULE, ["Shelly Plug"]),  # the blocked list no longer chosen
    ],
)
async def test_options_refuse_to_strand_a_blocked_child(
    hass: HomeAssistant, xml_api: FakeSophosApi, rule: str, devices: list[str]
) -> None:
    """A blocked child would stay offline with no switch left (#185 review)."""
    _add_rule(xml_api)
    entry = _entry()
    await setup_entry(hass, entry)
    await _switch(hass, KIDS, False)
    data: dict[str, Any] = {"parental_devices": devices}
    if rule:
        data["parental_rule"] = rule
    result = await _settings(hass, entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], in_sections(result, data)
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "parental_still_blocked"}
    assert result["description_placeholders"]["names"] == "Kids Devices"
    assert entry.options["parental_rule"] == RULE

    # Allowed again: the same change goes through.
    await _switch(hass, KIDS, True)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], in_sections(result, data)
    )
    assert result["type"] is FlowResultType.MENU


async def test_options_keep_a_blocked_child_that_stays_chosen(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    entry = _entry()
    await setup_entry(hass, entry)
    await _switch(hass, KIDS, False)
    result = await _settings(hass, entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], in_sections(result, {"parental_rule": RULE, "parental_devices": ["Kids Devices"]})
    )
    assert result["type"] is FlowResultType.MENU


async def test_options_refuse_a_device_that_is_also_in_a_list(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The kids' tablet is in "Kids Devices": two switches could disagree (#175)."""
    _add_rule(xml_api)
    entry = make_entry(snmp_enabled=False, write_access=True)
    await setup_entry(hass, entry)
    result = await _settings(hass, entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        in_sections(result, {"parental_rule": RULE, "parental_devices": ["Kids Devices", "Kids Tablet"]}),
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "parental_overlap"}
    assert result["description_placeholders"] == {"names": "Kids Tablet"}
    assert "parental_rule" not in entry.options


async def test_options_page_when_the_firewall_cannot_be_read(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False, write_access=True)
    await setup_entry(hass, entry)
    xml_api.broken_gets.add("MACHost")
    result = await _open(hass, entry.entry_id, "parental_control", "parental_pick_rule")
    assert result["errors"] == {"base": "parental_cannot_read"}
    result = await hass.config_entries.options.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.MENU


async def test_settings_when_the_firewall_cannot_be_read(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    entry = _entry()
    await setup_entry(hass, entry)
    xml_api.broken_gets.add("MACHost")
    result = await _open(hass, entry.entry_id, "parental_control", "parental_settings")
    assert result["errors"] == {"base": "parental_cannot_read"}
    result = await hass.config_entries.options.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.MENU


def test_overlaps_compare_addresses_in_any_notation() -> None:
    hosts = {
        "Tablet": MacHost("Tablet", None, False, ("02-00-5e-10-00-01",)),
        "TV": MacHost("TV", None, False, ("02:00:5E:10:00:09",)),
        "Anna": MacHost("Anna", None, True, ("02:00:5E:10:00:01", "02:00:5E:10:00:03")),
    }
    assert overlaps(hosts, ["Anna", "Tablet", "TV"]) == ["Tablet"]
    assert overlaps(hosts, ["Tablet", "TV"]) == []


# ── Creating the rule and a child's list ─────────────────────────────────────


async def test_create_the_block_rule_at_the_top(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False, write_access=True)
    await setup_entry(hass, entry)
    result = await _open(hass, entry.entry_id, "parental_control", "parental_new_rule")
    assert result["type"] is FlowResultType.FORM
    schema = {str(key): key for key in result["data_schema"].schema}
    assert schema["name"].default() == "Home Assistant parental control"
    assert schema["source_zone"].default() == "LAN"
    assert schema["destination_zone"].default() == "WAN"
    zones = {str(k): v for k, v in result["data_schema"].schema.items()}["source_zone"]
    assert zones.config["options"] == ["LAN", "WAN", "DMZ", "VPN", "Guest", "IoT"]

    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {"name": f" {RULE} ", "source_zone": "Guest", "destination_zone": "WAN"},
    )
    # Saved and closed: the firewall has the rule, so the options know it
    # (field test of 1.5.0rc1, #150).
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options["parental_rule"] == RULE
    assert entry.options["poll_xml_fw_rules"] is True
    assert entry.options["poll_xml_mac_hosts"] is True
    await hass.async_block_till_done(wait_background_tasks=True)
    rule = _rule(xml_api)
    assert xml_api.records["FirewallRule"][0] is rule
    assert rule["Status"] == "Disable"
    assert rule["Position"] == "Top"
    assert rule["NetworkPolicy"]["Action"] == "Drop"
    assert rule["NetworkPolicy"]["SourceZones"] == {"Zone": "Guest"}
    assert rule["NetworkPolicy"]["DestinationZones"] == {"Zone": "WAN"}
    assert "SourceNetworks" not in rule["NetworkPolicy"]
    # The old first rule now follows it.
    assert xml_api.records["FirewallRule"][1]["After"] == {"Name": RULE}

    # The next visit goes on with the children, with the new rule chosen.
    result = await _open(hass, entry.entry_id, "parental_control")
    assert result["menu_options"] == [
        "parental_new_list", "parental_settings", "parental_block_rule", "back",
    ]
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "parental_settings"}
    )
    schema = {str(key): key for key in result["data_schema"].schema}
    assert schema["parental_rule"].description == {"suggested_value": RULE}
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], in_sections(result, {"parental_rule": RULE, "parental_devices": ["Kids Devices"]})
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "save"}
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(KIDS) is not None
    assert _issues(hass) == {}  # first of all rules, drops, nothing foreign


NEW_RULE = {"name": RULE, "source_zone": "LAN", "destination_zone": "WAN"}
NEW_LIST = {"name": "Anna", "other_macs": "02:00:5E:10:00:31"}


@pytest.mark.parametrize(
    ("step", "user_input", "method"),
    [
        ("parental_new_rule", NEW_RULE, "create_block_rule"),
        ("parental_new_list", NEW_LIST, "create_mac_list"),
    ],
)
async def test_a_dialog_closed_while_creating_keeps_the_new_object(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch,
    step: str, user_input: dict[str, str], method: str,
) -> None:
    """A write takes up to a minute (#46). Home Assistant drops the result of
    a dialog closed meanwhile, but the firewall has the object."""
    entry = make_entry(snmp_enabled=False, write_access=True)
    if step == "parental_new_list":
        _add_rule(xml_api)
        entry = _entry()
    await setup_entry(hass, entry)
    result = await _open(hass, entry.entry_id, "parental_control", step)
    create = getattr(SophosClient, method)

    async def _create_then_close(self: SophosClient, *args: Any) -> None:
        await create(self, *args)
        hass.config_entries.options.async_abort(result["flow_id"])

    monkeypatch.setattr(SophosClient, method, _create_then_close)
    with pytest.raises(UnknownFlow):
        await hass.config_entries.options.async_configure(result["flow_id"], user_input)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["parental_rule"] == RULE
    if step == "parental_new_list":
        assert entry.options["parental_devices"][-1] == "Anna"
        assert hass.states.get("switch.anna_internet_access") is not None


async def test_creating_saves_the_other_changes_of_the_dialog(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Creating closes the dialog, so what was changed before is saved too."""
    _add_rule(xml_api)
    entry = make_entry(snmp_enabled=False, write_access=True)
    await setup_entry(hass, entry)
    result = await _open(hass, entry.entry_id, "parental_control", "parental_pick_rule")
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], in_sections(result, {"parental_rule": RULE})
    )
    assert "parental_rule" not in entry.options
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "parental_new_list"}
    )
    result = await hass.config_entries.options.async_configure(result["flow_id"], NEW_LIST)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["parental_rule"] == RULE
    assert entry.options["parental_devices"] == ["Anna"]
    assert hass.states.get("switch.anna_internet_access") is not None


@pytest.mark.parametrize(
    ("step", "user_input", "tag", "area"),
    [
        ("parental_new_rule", NEW_RULE, "FirewallRule", "Rules and policies"),
        ("parental_new_list", NEW_LIST, "MACHost", "Objects"),
    ],
)
async def test_creating_without_the_right_names_the_area(
    hass: HomeAssistant, xml_api: FakeSophosApi,
    step: str, user_input: dict[str, str], tag: str, area: str,
) -> None:
    entry = make_entry(snmp_enabled=False, write_access=True)
    if step == "parental_new_list":
        _add_rule(xml_api)
        entry = _entry()
    await setup_entry(hass, entry)
    result = await _open(hass, entry.entry_id, "parental_control", step)
    xml_api.set_codes[tag] = "599"
    result = await hass.config_entries.options.async_configure(result["flow_id"], user_input)
    assert result["errors"] == {"base": "parental_create_not_allowed"}
    assert result["description_placeholders"]["area"] == area


async def test_create_rule_refused_shows_the_firewalls_reason(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False, write_access=True)
    await setup_entry(hass, entry)
    result = await _open(hass, entry.entry_id, "parental_control", "parental_new_rule")
    xml_api.set_codes["FirewallRule"] = "527"
    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {"name": RULE, "source_zone": "LAN", "destination_zone": "WAN"},
    )
    assert result["errors"] == {"base": "parental_create_failed"}
    assert "Maximum limit reached" in result["description_placeholders"]["error"]
    assert "parental_rule" not in entry.options


async def test_a_new_rule_refuses_a_name_the_firewall_has(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Before anything is sent: a timed-out add would otherwise find the
    user's own rule under that name and take it as the block rule (#193
    review). Common after 1.5.0rc1, which didn't save a new rule at once: the
    default name is on the firewall already."""
    entry = make_entry(snmp_enabled=False, write_access=True)
    await setup_entry(hass, entry)
    result = await _open(hass, entry.entry_id, "parental_control", "parental_new_rule")
    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {"name": " Block Guest ", "source_zone": "LAN", "destination_zone": "WAN"},
    )
    assert result["step_id"] == "parental_new_rule"
    assert result["errors"] == {"base": "parental_name_taken"}
    assert result["description_placeholders"]["name"] == "Block Guest"
    assert xml_api.count("set", "FirewallRule") == 0


@pytest.mark.parametrize(
    ("name", "sent"),
    [
        ("Kids Devices", 0),  # a MAC list: seen before anything is sent
        ("Taken by an IP host", 1),  # shares the names: the firewall answers 502
    ],
)
async def test_a_new_list_refuses_a_name_the_firewall_has(
    hass: HomeAssistant, xml_api: FakeSophosApi, name: str, sent: int
) -> None:
    """Same for a child's MAC list (#193 review)."""
    xml_api.records["IPHost"].append({"Name": "Taken by an IP host", "HostType": "IP"})
    entry = _entry()
    await setup_entry(hass, entry)
    result = await _open(hass, entry.entry_id, "parental_control", "parental_new_list")
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"name": name, "other_macs": "02:00:5E:10:00:31"}
    )
    assert result["errors"] == {"base": "parental_list_name_taken"}
    assert result["description_placeholders"]["name"] == name
    assert xml_api.count("set", "MACHost") == sent


async def test_a_new_list_shows_the_firewalls_reason(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = _entry()
    await setup_entry(hass, entry)
    xml_api.set_codes["MACHost"] = "527"
    result = await _open(hass, entry.entry_id, "parental_control", "parental_new_list")
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"name": "Anna", "other_macs": "02:00:5E:10:00:31"}
    )
    assert result["errors"] == {"base": "parental_create_failed"}
    assert "Maximum limit reached" in result["description_placeholders"]["error"]


async def test_create_rule_when_the_zones_cannot_be_read(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False, write_access=True)
    await setup_entry(hass, entry)
    xml_api.broken_gets.add("Zone")
    result = await _open(hass, entry.entry_id, "parental_control", "parental_new_rule")
    assert result["errors"] == {"base": "parental_cannot_read"}
    result = await hass.config_entries.options.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.MENU


async def test_add_a_child_from_known_devices_and_typed_addresses(
    hass: HomeAssistant, xml_api: FakeSophosApi, caplog: pytest.LogCaptureFixture
) -> None:
    _add_rule(xml_api)
    other = MockConfigEntry(domain="router_like", title="Router")
    other.add_to_hass(hass)
    dr.async_get(hass).async_get_or_create(
        config_entry_id=other.entry_id, name="Anna's iPad",
        connections={(dr.CONNECTION_NETWORK_MAC, "02:00:5e:10:00:21")},
    )
    entry = _entry()
    await setup_entry(hass, entry)
    result = await _open(hass, entry.entry_id, "parental_control", "parental_new_list")
    devices = {str(k): v for k, v in result["data_schema"].schema.items()}["devices"]
    labels = {o["value"]: o["label"] for o in devices.config["options"]}
    assert labels["02:00:5E:10:00:21"] == "Anna's iPad (02:00:5E:10:00:21)"
    # Without the registry mapping HA 2026.10 reports (devices.all_devices).
    assert "device_registry.devices" not in caplog.text

    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {"name": "Anna", "devices": ["02:00:5E:10:00:21"],
         "other_macs": "02-00-5e-10-00-22; 02:00:5E:10:00:21"},
    )
    # Saved and closed, with a switch for the new list.
    assert result["type"] is FlowResultType.CREATE_ENTRY
    created = next(h for h in xml_api.records["MACHost"] if h["Name"] == "Anna")
    assert created["Type"] == "MACLIST"
    assert created["MACList"] == {"MACAddress": ["02:00:5E:10:00:21", "02:00:5E:10:00:22"]}
    assert entry.options["parental_devices"] == ["Kids Devices", "Shelly Plug", "Anna"]
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get("switch.anna_internet_access") is not None


async def test_known_devices_show_both_names(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """A device another integration knows and a MAC host with its address is
    listed once, under both names; which one was shown depended on which
    device came first (field test of 1.5.0rc2, #150)."""
    entry = _entry()
    await setup_entry(hass, entry)  # our MAC host device "Kids Tablet" first
    other = MockConfigEntry(domain="router_like", title="Router")
    other.add_to_hass(hass)
    for name, mac in (("Anna's iPad", "02:00:5e:10:00:01"), ("shelly plug", "02:00:5e:10:00:02")):
        dr.async_get(hass).async_get_or_create(
            config_entry_id=other.entry_id, name=name,
            connections={(dr.CONNECTION_NETWORK_MAC, mac)},
        )
    result = await _open(hass, entry.entry_id, "parental_control", "parental_new_list")
    devices = {str(k): v for k, v in result["data_schema"].schema.items()}["devices"]
    labels = {o["value"]: o["label"] for o in devices.config["options"]}
    assert labels == {
        "02:00:5E:10:00:01": "Anna's iPad (Kids Tablet, 02:00:5E:10:00:01)",
        # The same name twice is shown once.
        "02:00:5E:10:00:02": "shelly plug (02:00:5E:10:00:02)",
    }


@pytest.mark.parametrize("identifier", [("legacy_like", "abc", "extra"), ("legacy_like",)])
async def test_a_device_with_an_odd_identifier_breaks_nothing(
    hass: HomeAssistant, xml_api: FakeSophosApi, identifier: tuple[str, ...]
) -> None:
    """Home Assistant stores identifiers that are no pairs; one such device
    of another integration broke *Add a child* and, with the address of a MAC
    host, a list's members (field test of 1.5.0rc3, #150)."""
    _add_rule(xml_api)
    entry = _entry()
    other = MockConfigEntry(domain="legacy_like", title="Legacy")
    other.add_to_hass(hass)
    for name, mac, identifiers in (
        ("Old hub", "02:00:5e:10:00:09", {identifier}),
        ("Old tag", "02:00:5e:10:00:03", {(*identifier, "tag", "x")}),
    ):
        dr.async_get(hass).async_get_or_create(
            config_entry_id=other.entry_id, name=name,
            connections={(dr.CONNECTION_NETWORK_MAC, mac)}, identifiers=identifiers,
        )
    await setup_entry(hass, entry)
    await _poll(hass)
    assert hass.states.get(KIDS).attributes["members"] == ["Kids Tablet", "Old tag"]
    result = await _open(hass, entry.entry_id, "parental_control", "parental_new_list")
    devices = {str(k): v for k, v in result["data_schema"].schema.items()}["devices"]
    labels = {o["value"]: o["label"] for o in devices.config["options"]}
    assert labels["02:00:5E:10:00:09"] == "Old hub (02:00:5E:10:00:09)"


@pytest.mark.parametrize(
    ("user_input", "errors", "mac"),
    [
        ({"name": "Anna"}, {"base": "parental_list_empty"}, ""),
        ({"name": "Anna", "other_macs": "02:00:5E:10:00"}, {"other_macs": "parental_bad_mac"},
         "02:00:5E:10:00"),
    ],
)
async def test_add_a_child_errors(
    hass: HomeAssistant, xml_api: FakeSophosApi,
    user_input: dict[str, Any], errors: dict[str, str], mac: str,
) -> None:
    entry = _entry()
    await setup_entry(hass, entry)
    result = await _open(hass, entry.entry_id, "parental_control", "parental_new_list")
    result = await hass.config_entries.options.async_configure(result["flow_id"], user_input)
    assert result["errors"] == errors
    assert result["description_placeholders"]["mac"] == mac


async def test_create_steps_need_a_running_entry(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = _entry()
    entry.add_to_hass(hass)  # not set up
    for path in (("parental_block_rule", "parental_new_rule"), ("parental_new_list",)):
        result = await _open(hass, entry.entry_id, "parental_control", *path)
        assert result["errors"] == {"base": "parental_cannot_read"}


async def test_without_a_rule_the_menu_starts_the_setup(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Rule first (make or pick), then the children, then the switches (#175)."""
    _add_rule(xml_api)
    entry = make_entry(snmp_enabled=False, write_access=True)
    await setup_entry(hass, entry)
    result = await _open(hass, entry.entry_id, "parental_control")
    assert result["menu_options"] == ["parental_new_rule", "parental_pick_rule", "back"]
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "parental_pick_rule"}
    )
    assert result["step_id"] == "parental_pick_rule"
    rules = {str(k): v for k, v in result["data_schema"].schema.items()}["parental_rule"]
    assert set(rules.config["options"]) == {RULE, "Allow LAN to IoT", "Block Guest"}
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], in_sections(result, {"parental_rule": RULE})
    )
    assert result["menu_options"] == ["parental_new_list", "parental_settings", "parental_back"]
    # Back: the rule is picked, so the everyday menu shows.
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "parental_back"}
    )
    assert result["menu_options"] == [
        "parental_new_list", "parental_settings", "parental_block_rule", "back",
    ]
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "parental_settings"}
    )
    schema = {str(key): key for key in result["data_schema"].schema}
    assert schema["parental_rule"].description == {"suggested_value": RULE}
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], in_sections(result, {"parental_rule": RULE, "parental_devices": ["Kids Devices"]})
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "save"}
    )
    assert entry.options["parental_rule"] == RULE
    assert entry.options["poll_xml_fw_rules"] is True
    # Saving reloads the entry; let it finish, as the other saving tests do.
    await hass.async_block_till_done(wait_background_tasks=True)


async def test_with_a_rule_the_menu_shows_the_everyday_items(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    entry = _entry()
    await setup_entry(hass, entry)
    result = await _open(hass, entry.entry_id, "parental_control", "parental_block_rule")
    assert result["menu_options"] == ["parental_new_rule", "parental_pick_rule", "parental_back"]
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "parental_pick_rule"}
    )
    # The current rule is preselected.
    schema = {str(key): key for key in result["data_schema"].schema}
    assert schema["parental_rule"].default() == RULE


@pytest.mark.parametrize("step", ["parental_pick_rule", "parental_new_rule"])
async def test_changing_the_rule_refuses_to_strand_a_blocked_child(
    hass: HomeAssistant, xml_api: FakeSophosApi, step: str
) -> None:
    """Before a new rule is created or another one picked (#185 review)."""
    _add_rule(xml_api)
    entry = _entry()
    await setup_entry(hass, entry)
    await _switch(hass, KIDS, False)
    before = len(xml_api.records["FirewallRule"])
    result = await _open(hass, entry.entry_id, "parental_control", "parental_block_rule", step)
    data = (
        {"parental_rule": "Block Guest"} if step == "parental_pick_rule"
        else {"name": "New rule", "source_zone": "LAN", "destination_zone": "WAN"}
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], in_sections(result, data)
    )
    assert result["errors"] == {"base": "parental_still_blocked"}
    assert result["description_placeholders"]["names"] == "Kids Devices"
    assert len(xml_api.records["FirewallRule"]) == before

    await _switch(hass, KIDS, True)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], in_sections(result, data)
    )
    if step == "parental_pick_rule":
        assert result["step_id"] == "parental_children"
    else:
        assert result["type"] is FlowResultType.CREATE_ENTRY
        await hass.async_block_till_done(wait_background_tasks=True)


async def test_add_a_child_refuses_a_chosen_device_in_the_new_list(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Shelly Plug is chosen on its own; a list with its MAC would overlap it."""
    entry = _entry()
    await setup_entry(hass, entry)
    before = [h["Name"] for h in xml_api.records["MACHost"]]
    result = await _open(hass, entry.entry_id, "parental_control", "parental_new_list")
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"name": "Anna", "other_macs": "02:00:5e:10:00:02"},
    )
    assert result["errors"] == {"base": "parental_overlap"}
    assert result["description_placeholders"]["names"] == "Shelly Plug"
    assert [h["Name"] for h in xml_api.records["MACHost"]] == before
