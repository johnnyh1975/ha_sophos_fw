"""Parental control for a while: pause button, select per child and the
``set_internet_access`` action (R19)."""
from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import Any

import pytest
from freezegun.api import FrozenDateTimeFactory
from homeassistant.auth.const import GROUP_ID_USER
from homeassistant.components.button import DOMAIN as BUTTON_DOMAIN
from homeassistant.components.button import SERVICE_PRESS
from homeassistant.components.select import DOMAIN as SELECT_DOMAIN
from homeassistant.components.select import SERVICE_SELECT_OPTION
from homeassistant.const import ATTR_ENTITY_ID, STATE_OFF, STATE_ON, STATE_UNAVAILABLE
from homeassistant.core import Context, Event, HomeAssistant, State
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import area_registry as ar
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import (
    async_fire_time_changed,
    mock_restore_cache_with_extra_data,
)

from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.switch import TimedAccess

from .conftest import ENTRY_ID, make_entry, setup_entry
from .fake_sophos import FakeSophosApi
from .test_parental import (
    KIDS,
    PLUG,
    RULE,
    _add_rule,
    _collect,
    _entry,
    _open,
    _poll,
    _rule,
    _settings,
    _sources,
    _switch,
)

PAUSE = "button.kids_devices_pause_internet"
SELECT = "select.kids_devices_internet"
PLUG_SELECT = "select.shelly_plug_internet"


async def _press(hass: HomeAssistant, entity_id: str = PAUSE, **kwargs: Any) -> None:
    await hass.services.async_call(
        BUTTON_DOMAIN, SERVICE_PRESS, {ATTR_ENTITY_ID: entity_id}, blocking=True, **kwargs
    )
    await hass.async_block_till_done(wait_background_tasks=True)


async def _select(hass: HomeAssistant, option: str, entity_id: str = SELECT) -> None:
    await hass.services.async_call(
        SELECT_DOMAIN, SERVICE_SELECT_OPTION, {ATTR_ENTITY_ID: entity_id, "option": option},
        blocking=True,
    )
    await hass.async_block_till_done(wait_background_tasks=True)


async def _action(hass: HomeAssistant, data: dict[str, Any], **kwargs: Any) -> None:
    await hass.services.async_call(
        DOMAIN, "set_internet_access", data, blocking=True, **kwargs
    )
    await hass.async_block_till_done(wait_background_tasks=True)


async def _later(hass: HomeAssistant, freezer: FrozenDateTimeFactory, minutes: float) -> None:
    freezer.tick(timedelta(minutes=minutes))
    async_fire_time_changed(hass)
    await hass.async_block_till_done(wait_background_tasks=True)


# ── Pause button ──────────────────────────────────────────────────────────────


async def test_pause_blocks_and_allows_again_when_the_time_is_up(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry(parental_pause_minutes=45))
    events: list[Event] = []
    _collect(hass, events)
    started = dt_util.utcnow()
    await _press(hass)
    assert _sources(xml_api) == ["Kids Devices"]
    state = hass.states.get(KIDS)
    assert state.state == STATE_OFF
    assert state.attributes["until"] == started + timedelta(minutes=45)

    await _later(hass, freezer, 44)
    assert _sources(xml_api) == ["Kids Devices"]
    await _later(hass, freezer, 2)
    assert _sources(xml_api) is None
    state = hass.states.get(KIDS)
    assert state.state == STATE_ON
    assert state.attributes["until"] is None
    # Both writes are in the logbook; the second one by nobody in particular.
    assert [e.data["state"] for e in events] == ["off", "on"]
    assert events[1].context.user_id is None


async def test_pause_uses_one_hour_by_default(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    await _press(hass)
    await _later(hass, freezer, 59)
    assert _sources(xml_api) == ["Kids Devices"]
    await _later(hass, freezer, 2)
    assert _sources(xml_api) is None


async def test_a_tap_on_the_switch_cancels_the_pause(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    await _press(hass)
    await _switch(hass, KIDS, False)  # "keep it blocked"
    assert hass.states.get(KIDS).attributes["until"] is None
    writes = xml_api.count("set", "FirewallRule")
    await _later(hass, freezer, 120)
    assert xml_api.count("set", "FirewallRule") == writes
    assert _sources(xml_api) == ["Kids Devices"]


async def test_changed_in_between_is_not_undone(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """Allowed again on the firewall during the pause: nothing to write."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    await _press(hass)
    await _switch(hass, KIDS, True)
    await _switch(hass, KIDS, False)
    await _switch(hass, KIDS, True)  # three taps: the timer is gone anyway
    writes = xml_api.count("set", "FirewallRule")
    await _later(hass, freezer, 61)
    assert xml_api.count("set", "FirewallRule") == writes


async def test_state_already_reached_when_the_time_is_up(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    await _press(hass)
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    # Someone allowed it on the firewall itself; the next poll sees it.
    rule = next(r for r in xml_api.records["FirewallRule"] if r["Name"] == RULE)
    rule["NetworkPolicy"].pop("SourceNetworks")
    entry.runtime_data.xml.invalidate("firewall_rules")
    await entry.runtime_data.xml.async_refresh()
    await _later(hass, freezer, 0.1)  # past the re-read after the write
    entry.runtime_data.xml.invalidate("firewall_rules")
    await entry.runtime_data.xml.async_refresh()
    await hass.async_block_till_done()
    assert hass.states.get(KIDS).state == STATE_ON
    writes = xml_api.count("set", "FirewallRule")
    await _later(hass, freezer, 61)
    assert xml_api.count("set", "FirewallRule") == writes
    assert hass.states.get(KIDS).attributes["until"] is None


async def test_allowed_and_blocked_again_on_the_firewall_during_the_pause(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """The poll that sees the end state ends the pause; the blocking on the
    firewall afterwards is someone's own, and the old timer doesn't lift it
    (#299 review)."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    await _press(hass)
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    rule = next(r for r in xml_api.records["FirewallRule"] if r["Name"] == RULE)
    blocked = rule["NetworkPolicy"].pop("SourceNetworks")
    await _later(hass, freezer, 0.1)  # past the re-read after the write
    entry.runtime_data.xml.invalidate("firewall_rules")
    await entry.runtime_data.xml.async_refresh()
    await hass.async_block_till_done()
    assert hass.states.get(KIDS).state == STATE_ON
    assert hass.states.get(KIDS).attributes["until"] is None
    rule["NetworkPolicy"]["SourceNetworks"] = blocked
    entry.runtime_data.xml.invalidate("firewall_rules")
    await entry.runtime_data.xml.async_refresh()
    await hass.async_block_till_done()
    assert hass.states.get(KIDS).state == STATE_OFF
    await _later(hass, freezer, 61)
    assert _sources(xml_api) == ["Kids Devices"]


async def test_a_refused_pause_keeps_no_timer(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    xml_api.reject_sets.add("FirewallRule")
    with pytest.raises(HomeAssistantError):
        await _press(hass)
    state = hass.states.get(KIDS)
    assert state.state == STATE_ON
    assert state.attributes["until"] is None


async def test_a_refused_write_when_the_time_is_up_is_tried_again(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The one write nobody watches keeps its timer until it goes through
    (#192 review, finding 3)."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    await _press(hass)
    until = hass.states.get(KIDS).attributes["until"]
    xml_api.reject_sets.add("FirewallRule")
    await _later(hass, freezer, 61)
    assert "Could not allow Kids Devices when its time ran out" in caplog.text
    state = hass.states.get(KIDS)
    assert state.state == STATE_OFF
    assert state.attributes["until"] == until  # still owed, and shown
    # Refused again at the next poll: tried, but warned only once.
    caplog.clear()
    await _later(hass, freezer, 5)
    assert not [
        r for r in caplog.records if r.levelname == "WARNING" and "Could not allow" in r.message
    ]
    assert hass.states.get(KIDS).attributes["until"] == until
    # The firewall takes it again: the next poll writes it.
    xml_api.reject_sets.discard("FirewallRule")
    await _later(hass, freezer, 5)
    state = hass.states.get(KIDS)
    assert state.state == STATE_ON
    assert state.attributes["until"] is None
    assert _sources(xml_api) is None


async def test_an_owed_end_write_survives_a_reload(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """A reload before the end write went through keeps it (finding 5)."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    await _press(hass)
    xml_api.reject_sets.add("FirewallRule")
    await _later(hass, freezer, 61)
    assert hass.states.get(KIDS).state == STATE_OFF
    xml_api.reject_sets.discard("FirewallRule")
    await hass.config_entries.async_reload(ENTRY_ID)
    await hass.async_block_till_done(wait_background_tasks=True)
    state = hass.states.get(KIDS)
    assert state.state == STATE_ON
    assert state.attributes["until"] is None


@pytest.mark.usefixtures("hass_owner_user")
async def test_pause_needs_an_admin_or_an_allowed_user(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    kid = await hass.auth.async_create_user("Kid", group_ids=[GROUP_ID_USER])
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    with pytest.raises(ServiceValidationError):
        await _press(hass, context=Context(user_id=kid.id))
    assert xml_api.count("set", "FirewallRule") == 0
    assert hass.states.get(KIDS).attributes["until"] is None


async def test_no_buttons_or_selects_without_parental_control(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    assert hass.states.async_entity_ids(BUTTON_DOMAIN) == ["button.myfirewall_backup_now"]
    assert hass.states.async_entity_ids(SELECT_DOMAIN) == []


async def test_without_its_switch_the_button_and_select_are_unavailable(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The switch does the writing; disabled, the others can't act."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry(parental_select=True))
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    entry.runtime_data.internet_access.clear()
    entry.runtime_data.xml.async_update_listeners()
    await hass.async_block_till_done()
    assert hass.states.get(PAUSE).state == STATE_UNAVAILABLE
    assert hass.states.get(SELECT).state == STATE_UNAVAILABLE
    button = hass.data["entity_components"][BUTTON_DOMAIN].get_entity(PAUSE)
    select = hass.data["entity_components"][SELECT_DOMAIN].get_entity(SELECT)
    with pytest.raises(HomeAssistantError, match="internet_access_switch_missing|disabled"):
        await button.async_press()
    with pytest.raises(HomeAssistantError, match="internet_access_switch_missing|disabled"):
        await select.async_select_option("blocked")


# ── Select per child ──────────────────────────────────────────────────────────


async def test_select_only_with_the_option(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    assert hass.states.get(SELECT) is None
    assert hass.states.get(PAUSE) is not None


async def test_select_blocks_for_a_while_and_follows_the_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry(parental_select=True))
    state = hass.states.get(SELECT)
    assert state.state == "allowed"
    assert state.attributes["options"] == [
        "allowed", "blocked", "blocked_30m", "blocked_1h", "blocked_2h",
        "allowed_30m", "allowed_1h",
    ]
    await _select(hass, "blocked_1h")
    assert _sources(xml_api) == ["Kids Devices"]
    assert hass.states.get(SELECT).state == "blocked_1h"
    assert hass.states.get(KIDS).state == STATE_OFF

    await _later(hass, freezer, 61)
    assert _sources(xml_api) is None
    assert hass.states.get(SELECT).state == "allowed"

    await _switch(hass, PLUG, False)  # the switch moves the select too
    assert hass.states.get(PLUG_SELECT).state == "blocked"
    await _press(hass)  # the button's 60 minutes are a choice of the select
    assert hass.states.get(SELECT).state == "blocked_1h"


async def test_select_allows_for_a_while(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry(parental_select=True))
    await _select(hass, "blocked")
    assert hass.states.get(KIDS).attributes["until"] is None
    await _select(hass, "allowed_30m")
    assert _sources(xml_api) is None
    assert hass.states.get(SELECT).state == "allowed_30m"
    await _later(hass, freezer, 31)
    assert _sources(xml_api) == ["Kids Devices"]
    assert hass.states.get(SELECT).state == "blocked"


async def test_a_time_the_select_does_not_offer_shows_plain(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry(parental_select=True))
    await _action(hass, {ATTR_ENTITY_ID: KIDS, "allowed": False, "duration": "00:45:00"})
    assert hass.states.get(SELECT).state == "blocked"


# ── Action ────────────────────────────────────────────────────────────────────


async def test_action_for_several_children_with_a_duration(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    await _action(
        hass, {ATTR_ENTITY_ID: [KIDS, PLUG], "allowed": False, "duration": {"minutes": 20}}
    )
    assert sorted(_sources(xml_api) or []) == ["Kids Devices", "Shelly Plug"]
    await _later(hass, freezer, 21)
    assert _sources(xml_api) is None


async def test_action_without_duration_stays(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    await _press(hass)
    await _action(hass, {ATTR_ENTITY_ID: KIDS, "allowed": False})  # replaces the pause
    assert hass.states.get(KIDS).attributes["until"] is None
    await _later(hass, freezer, 24 * 60)
    assert _sources(xml_api) == ["Kids Devices"]


@pytest.mark.parametrize(
    "target",
    ["switch.myfirewall_allow_lan_to_iot", "sensor.myfirewall_cpu_usage", "switch.nothing_here"],
)
async def test_action_refuses_other_entities(
    hass: HomeAssistant, xml_api: FakeSophosApi, target: str
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    with pytest.raises(ServiceValidationError) as err:
        await _action(hass, {ATTR_ENTITY_ID: [KIDS, target], "allowed": False})
    assert err.value.translation_key == "not_internet_access"
    assert xml_api.count("set", "FirewallRule") == 0  # all or nothing


async def test_action_needs_a_target(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    with pytest.raises(ServiceValidationError) as err:
        await _action(hass, {ATTR_ENTITY_ID: [], "allowed": False})
    assert err.value.translation_key == "no_internet_access_target"


@pytest.mark.parametrize("duration", ["00:00:30", {"days": 8}])
async def test_action_refuses_odd_durations(
    hass: HomeAssistant, xml_api: FakeSophosApi, duration: Any
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    with pytest.raises(Exception, match="duration"):
        await _action(hass, {ATTR_ENTITY_ID: KIDS, "allowed": False, "duration": duration})


async def test_action_reports_a_refused_write(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    xml_api.reject_sets.add("FirewallRule")
    with pytest.raises(HomeAssistantError):
        await _action(hass, {ATTR_ENTITY_ID: KIDS, "allowed": False, "duration": "01:00:00"})
    assert hass.states.get(KIDS).attributes["until"] is None


@pytest.mark.usefixtures("hass_owner_user")
async def test_action_checks_the_caller(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    sam = await hass.auth.async_create_user("Sam", group_ids=[GROUP_ID_USER])
    kid = await hass.auth.async_create_user("Kid", group_ids=[GROUP_ID_USER])
    _add_rule(xml_api)
    await setup_entry(hass, _entry(allowed_users=[sam.id]))
    with pytest.raises(ServiceValidationError):
        await _action(hass, {ATTR_ENTITY_ID: KIDS, "allowed": False}, context=Context(user_id=kid.id))
    assert xml_api.count("set", "FirewallRule") == 0
    await _action(hass, {ATTR_ENTITY_ID: KIDS, "allowed": False}, context=Context(user_id=sam.id))
    assert _sources(xml_api) == ["Kids Devices"]


# ── Restart ───────────────────────────────────────────────────────────────────


def _restore(hass: HomeAssistant, until: Any, revert_to: bool = True) -> None:
    mock_restore_cache_with_extra_data(hass, ((
        State(KIDS, STATE_OFF),
        {"until": until, "duration": 3600, "revert_to": revert_to},
    ),))


async def test_a_pause_survives_a_restart(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    rule = _add_rule(xml_api, Status="Enable")
    rule["NetworkPolicy"]["SourceNetworks"] = {"Network": "Kids Devices"}
    _restore(hass, (dt_util.utcnow() + timedelta(minutes=10)).isoformat())
    await setup_entry(hass, _entry())
    assert hass.states.get(KIDS).attributes["until"] is not None
    await _later(hass, freezer, 11)
    assert _sources(xml_api) is None
    assert hass.states.get(KIDS).state == STATE_ON


async def test_a_pause_that_ran_out_while_down_ends_at_once(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    rule = _add_rule(xml_api, Status="Enable")
    rule["NetworkPolicy"]["SourceNetworks"] = {"Network": "Kids Devices"}
    _restore(hass, (dt_util.utcnow() - timedelta(minutes=10)).isoformat())
    await setup_entry(hass, _entry())
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _sources(xml_api) is None


@pytest.mark.parametrize(
    "data",
    [{}, {"until": "not a time", "duration": 1, "revert_to": True},
     {"until": "2026-12-17T10:00:00+00:00", "duration": "x", "revert_to": True}],
)
def test_unreadable_restore_data_is_ignored(data: dict[str, Any]) -> None:
    assert TimedAccess.from_dict(data) is None


def test_restore_data_round_trip() -> None:
    timed = TimedAccess(
        until=dt_util.utcnow(), duration=timedelta(minutes=90), revert_to=False
    )
    assert TimedAccess.from_dict(timed.as_dict()) == timed


# ── Options ───────────────────────────────────────────────────────────────────


async def test_options_save_the_pause_and_the_select(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    entry = _entry()
    await setup_entry(hass, entry)
    result = await _settings(hass, entry.entry_id)
    assert result["type"] is FlowResultType.FORM
    result = await hass.config_entries.options.async_configure(result["flow_id"], {
        "parental_rule": RULE, "parental_devices": ["Kids Devices", "Shelly Plug"],
        "parental_pause_minutes": 30, "parental_select": True,
    })
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "save"}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options["parental_pause_minutes"] == 30
    assert entry.options["parental_select"] is True
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(SELECT) is not None

    # Off again: the selects go, the buttons stay.
    result = await _settings(hass, entry.entry_id)
    result = await hass.config_entries.options.async_configure(result["flow_id"], {
        "parental_rule": RULE, "parental_devices": ["Kids Devices", "Shelly Plug"],
        "parental_pause_minutes": 30, "parental_select": False,
    })
    await hass.config_entries.options.async_configure(result["flow_id"], {"next_step_id": "save"})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(SELECT) is None
    assert hass.states.get(PAUSE) is not None


# ── Review of #185 ────────────────────────────────────────────────────────────


@pytest.mark.usefixtures("hass_owner_user")
async def test_a_refused_call_keeps_the_running_timer(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """A child without rights can't end a pause, nor an "allowed for 30
    minutes", by pressing, switching or picking (#185 review)."""
    kid = await hass.auth.async_create_user("Kid", group_ids=[GROUP_ID_USER])
    _add_rule(xml_api)
    await setup_entry(hass, _entry(parental_select=True))
    await _press(hass)
    until = hass.states.get(KIDS).attributes["until"]
    assert until is not None
    as_kid = Context(user_id=kid.id)
    with pytest.raises(ServiceValidationError):
        await _press(hass, context=as_kid)
    with pytest.raises(ServiceValidationError):
        await _switch(hass, KIDS, True, context=as_kid)
    with pytest.raises(ServiceValidationError):
        await hass.services.async_call(
            SELECT_DOMAIN, SERVICE_SELECT_OPTION, {ATTR_ENTITY_ID: SELECT, "option": "allowed"},
            blocking=True, context=as_kid,
        )
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(KIDS).attributes["until"] == until
    assert xml_api.count("set", "FirewallRule") == 1


async def test_a_failed_write_puts_the_earlier_timer_back(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    await _press(hass)
    until = hass.states.get(KIDS).attributes["until"]
    xml_api.reject_sets.add("FirewallRule")
    with pytest.raises(HomeAssistantError):
        await _switch(hass, KIDS, True)
    state = hass.states.get(KIDS)
    assert state.state == STATE_OFF
    assert state.attributes["until"] == until


async def test_a_failed_earlier_write_leaves_a_later_timer(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The first write fails, a second call joined the next one and
    succeeds: its end time stays (#185 review)."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    switch = entry.runtime_data.internet_access["Kids Devices"]
    xml_api.delay = 0.05
    xml_api.reject_sets.add("FirewallRule")
    answer = xml_api._answer

    def reject_once(*args: Any) -> Any:
        result = answer(*args)
        if xml_api.requests[-1][0] == "set":
            xml_api.reject_sets.discard("FirewallRule")
        return result

    xml_api._answer = reject_once  # type: ignore[method-assign]
    first = hass.async_create_task(switch.async_set_access(False, timedelta(hours=1), None))
    while xml_api.count("set", "FirewallRule") == 0 and xml_api.in_flight == 0:
        await asyncio.sleep(0.01)
    await asyncio.sleep(0.01)
    second = hass.async_create_task(switch.async_set_access(False, timedelta(hours=2), None))
    with pytest.raises(HomeAssistantError):
        await first
    await second
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _sources(xml_api) == ["Kids Devices"]
    timed = switch.timed
    assert timed is not None
    assert timed.duration == timedelta(hours=2)


async def test_a_pause_survives_a_reload(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """Saving any option reloads the entry; the pause must go on (#185 review)."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    await _press(hass)
    until = hass.states.get(KIDS).attributes["until"]
    await hass.config_entries.async_reload(ENTRY_ID)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(KIDS).attributes["until"] == until
    await _later(hass, freezer, 61)
    assert _sources(xml_api) is None


async def test_action_checks_every_target_before_writing(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rights are checked for all targets first, so a user refused on one
    firewall gets nothing written on another (#185 review)."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    checked: list[str] = []

    async def refuse_second(hass: HomeAssistant, context: Any, entry: Any = None) -> None:
        checked.append(entry.entry_id)
        if len(checked) == 2:
            raise ServiceValidationError("refused")

    monkeypatch.setattr(
        "custom_components.sophos_firewall.services.async_require_admin", refuse_second
    )
    with pytest.raises(ServiceValidationError):
        await _action(hass, {ATTR_ENTITY_ID: [KIDS, PLUG], "allowed": False})
    assert xml_api.count("set", "FirewallRule") == 0


def _kids_switch(hass: HomeAssistant) -> Any:
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    return entry.runtime_data.internet_access["Kids Devices"]


async def test_a_failed_earlier_tap_does_not_bring_back_an_old_timer(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Pause running, "allow" fails while a later "block" goes through: the
    pause must not come back and later allow (#192 review, finding 1)."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    await _press(hass)
    switch = _kids_switch(hass)
    assert switch.timed is not None
    xml_api.delay = 0.05
    xml_api.reject_sets.add("FirewallRule")
    answer = xml_api._answer

    def reject_once(*args: Any) -> Any:
        result = answer(*args)
        if xml_api.requests[-1][0] == "set":
            xml_api.reject_sets.discard("FirewallRule")
        return result

    xml_api._answer = reject_once  # type: ignore[method-assign]
    sets = xml_api.count("set", "FirewallRule")
    first = hass.async_create_task(switch.async_set_access(True, None, None))
    while xml_api.count("set", "FirewallRule") == sets and xml_api.in_flight == 0:
        await asyncio.sleep(0.01)
    await asyncio.sleep(0.01)
    second = hass.async_create_task(switch.async_set_access(False, None, None))
    with pytest.raises(HomeAssistantError):
        await first
    await second
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _sources(xml_api) == ["Kids Devices"]
    assert switch.timed is None
    assert hass.states.get(KIDS).attributes["until"] is None


async def test_two_failed_joined_presses_leave_no_timer(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Both fail: the second must not put the first one's timer back (finding 2)."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    switch = _kids_switch(hass)
    xml_api.delay = 0.05
    xml_api.reject_sets.add("FirewallRule")
    first = hass.async_create_task(switch.async_set_access(False, timedelta(hours=1), None))
    while xml_api.count("set", "FirewallRule") == 0 and xml_api.in_flight == 0:
        await asyncio.sleep(0.01)
    await asyncio.sleep(0.01)
    second = hass.async_create_task(switch.async_set_access(False, timedelta(hours=2), None))
    for task in (first, second):
        with pytest.raises(HomeAssistantError):
            await task
    await hass.async_block_till_done(wait_background_tasks=True)
    state = hass.states.get(KIDS)
    assert state.state == STATE_ON
    assert switch.timed is None
    assert state.attributes["until"] is None


async def test_action_on_a_device_or_area_takes_only_its_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The child's device also holds the pause button (finding 4)."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    device_id = er.async_get(hass).async_get(KIDS).device_id
    assert device_id is not None
    await _action(hass, {"device_id": device_id, "allowed": False, "duration": "01:00:00"})
    assert _sources(xml_api) == ["Kids Devices"]
    assert hass.states.get(KIDS).attributes["until"] is not None
    area = ar.async_get(hass).async_create("Kids room")
    dr.async_get(hass).async_update_device(device_id, area_id=area.id)
    await _action(hass, {"area_id": area.id, "allowed": True})
    assert _sources(xml_api) is None
    assert hass.states.get(KIDS).attributes["until"] is None


async def test_action_names_the_targets_it_changed_when_one_fails(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Kids Devices is written, the Shelly Plug refused (finding 7)."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    answer = xml_api._answer
    sets = xml_api.count("set", "FirewallRule")

    def reject_second(*args: Any) -> Any:
        if xml_api.count("set", "FirewallRule") > sets:
            xml_api.reject_sets.add("FirewallRule")
        return answer(*args)

    xml_api._answer = reject_second  # type: ignore[method-assign]
    with pytest.raises(HomeAssistantError) as err:
        await _action(hass, {ATTR_ENTITY_ID: [KIDS, PLUG], "allowed": False})
    assert err.value.translation_key == "internet_access_partly"
    assert err.value.translation_placeholders["done"] == KIDS
    assert _sources(xml_api) == ["Kids Devices"]



async def test_options_refuse_to_drop_a_child_allowed_for_a_while(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Its timer would go with the switch, the block never come back (finding 6)."""
    _add_rule(xml_api)
    entry = _entry()
    await setup_entry(hass, entry)
    await _switch(hass, KIDS, False)
    await _action(hass, {ATTR_ENTITY_ID: KIDS, "allowed": True, "duration": "01:00:00"})
    result = await _settings(hass, entry.entry_id)
    data = {"parental_rule": RULE, "parental_devices": ["Shelly Plug"]}
    result = await hass.config_entries.options.async_configure(result["flow_id"], data)
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "parental_timer_running"}
    assert result["description_placeholders"]["names"] == "Kids Devices"
    # Ended by a tap: the same change goes through.
    await _switch(hass, KIDS, True)
    result = await hass.config_entries.options.async_configure(result["flow_id"], data)
    assert result["type"] is FlowResultType.MENU


@pytest.mark.parametrize("step", ["parental_pick_rule", "parental_new_rule"])
async def test_a_new_rule_refuses_to_drop_a_child_allowed_for_a_while(
    hass: HomeAssistant, xml_api: FakeSophosApi, step: str
) -> None:
    """Another rule ends every switch, and with it the timer (finding 6)."""
    _add_rule(xml_api)
    entry = _entry()
    await setup_entry(hass, entry)
    await _switch(hass, KIDS, False)
    await _action(hass, {ATTR_ENTITY_ID: KIDS, "allowed": True, "duration": "01:00:00"})
    before = len(xml_api.records["FirewallRule"])
    result = await _open(hass, entry.entry_id, "parental_control", "parental_block_rule", step)
    data = (
        {"parental_rule": "Block Guest"} if step == "parental_pick_rule"
        else {"name": "New rule", "source_zone": "LAN", "destination_zone": "WAN"}
    )
    result = await hass.config_entries.options.async_configure(result["flow_id"], data)
    assert result["errors"] == {"base": "parental_timer_running"}
    assert result["description_placeholders"]["names"] == "Kids Devices"
    assert len(xml_api.records["FirewallRule"]) == before

    await _switch(hass, KIDS, True)
    result = await hass.config_entries.options.async_configure(result["flow_id"], data)
    if step == "parental_pick_rule":
        assert result["step_id"] == "parental_children"
    else:
        assert result["type"] is FlowResultType.CREATE_ENTRY
        await hass.async_block_till_done(wait_background_tasks=True)


@pytest.mark.parametrize("page, data", [
    ("write_access", {"write_access": False}),
    ("data", {"firewall": {"poll_xml_fw_rules": False}}),
])
@pytest.mark.parametrize("timed", [False, True])
async def test_the_switches_stay_while_a_child_needs_them(
    hass: HomeAssistant, xml_api: FakeSophosApi, page: str, data: dict[str, Any], timed: bool
) -> None:
    """Without Allow changes or the rules every switch goes: a blocked child
    would stay offline, one allowed for a while would never be blocked again."""
    _add_rule(xml_api)
    entry = _entry()
    await setup_entry(hass, entry)
    await _switch(hass, KIDS, False)
    if timed:
        await _action(hass, {ATTR_ENTITY_ID: KIDS, "allowed": True, "duration": "01:00:00"})
    result = await _open(hass, entry.entry_id, page)
    if page == "data":
        data = {SECTION: data["firewall"] for SECTION in _sections_with(result, "poll_xml_fw_rules")}
    result = await hass.config_entries.options.async_configure(result["flow_id"], data)
    assert result["errors"] == {
        "base": "parental_timer_running" if timed else "parental_still_blocked"
    }
    assert result["description_placeholders"]["names"] == "Kids Devices"
    await _switch(hass, KIDS, True)
    result = await hass.config_entries.options.async_configure(result["flow_id"], data)
    assert result["type"] is FlowResultType.MENU


async def test_a_block_rule_that_is_off_keeps_nobody(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """It blocks nobody, whoever is still in it."""
    _add_rule(xml_api)
    entry = _entry()
    await setup_entry(hass, entry)
    await _switch(hass, KIDS, False)
    _rule(xml_api)["Status"] = "Disable"
    await _poll(hass)
    result = await _open(hass, entry.entry_id, "write_access")
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"write_access": False}
    )
    assert result["type"] is FlowResultType.MENU


def _sections_with(result: Any, key: str) -> list[str]:
    """The sections of a page that have this field."""
    return [
        str(name) for name, part in result["data_schema"].schema.items()
        if key in getattr(getattr(part, "schema", None), "schema", {})
    ]
