"""The parental-control blueprints (#68), run as real automations.

Each blueprint is copied into the test config directory, set up through the
automation integration (which validates it against HA's blueprint and
automation schemas) and then drives the actions against the fake firewall.
"""
from __future__ import annotations

import os
import shutil
from collections.abc import AsyncGenerator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from freezegun.api import FrozenDateTimeFactory
from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import CoreState, HomeAssistant
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.setup import async_setup_component
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import async_fire_time_changed

from custom_components.sophos_firewall.const import DOMAIN

from .conftest import ENTRY_ID, make_entry, setup_entry
from .fake_sophos import FakeSophosApi
from .test_syslog import FAILED_LOGIN, LOGINS, PORT, send

BLUEPRINTS = Path(__file__).parent.parent / "blueprints" / "automation" / "sophos_firewall"
RULE = "Block Guest"
HOST = "Shelly Plug"  # a MAC host that is not yet in the rule
HELPER = "input_boolean.shelly_blocked"
AUTOMATION = "automation.block_shelly"
# A Monday (2026-12-07) in the test instance's time zone.
MONDAY = (2026, 12, 7)


def _sources(xml_api: FakeSophosApi) -> list[str]:
    rule = next(r for r in xml_api.records["FirewallRule"] if r["Name"] == RULE)
    networks = rule["NetworkPolicy"]["SourceNetworks"]["Network"]
    return [networks] if isinstance(networks, str) else list(networks)


def _rule_switch(hass: HomeAssistant) -> str:
    entity_id = er.async_get(hass).async_get_entity_id(
        "switch", DOMAIN, f"{ENTRY_ID}_switch_fwrule_{RULE}"
    )
    assert entity_id is not None
    return entity_id


def _mac_host_device(hass: HomeAssistant) -> str:
    for device in dr.async_entries_for_config_entry(dr.async_get(hass), ENTRY_ID):
        if (DOMAIN, f"{ENTRY_ID}_machost_{HOST}") in device.identifiers:
            return device.id
    raise AssertionError(HOST)


@pytest.fixture(autouse=True)
async def detach_automation(hass: HomeAssistant) -> AsyncGenerator[None]:
    """Turn the automation off at the end, so its time triggers don't linger."""
    yield
    if hass.states.get(AUTOMATION) is not None:
        await hass.services.async_call(
            "automation", "turn_off", {"entity_id": AUTOMATION}, blocking=True
        )


def _put_host_in_rule(xml_api: FakeSophosApi) -> None:
    """As if something else (a person, the other blueprint) had blocked the host."""
    rule = next(r for r in xml_api.records["FirewallRule"] if r["Name"] == RULE)
    rule["NetworkPolicy"]["SourceNetworks"]["Network"].append(HOST)


async def _start_home_assistant(hass: HomeAssistant) -> None:
    """Finish a start that _setup ran with hass not yet running.

    The real start sequence: how automations arm the "homeassistant: start"
    trigger differs between HA versions (2025.8 on EVENT_HOMEASSISTANT_STARTED,
    newer ones through a startup job), and hass.async_start() covers both.
    """
    await hass.async_start()
    await hass.async_block_till_done()


async def _firewall_unreachable(hass: HomeAssistant) -> None:
    """The entry is not loaded, as when HA started before the firewall."""
    assert await hass.config_entries.async_unload(ENTRY_ID)
    await hass.async_block_till_done()
    state = hass.states.get(_rule_switch(hass))
    assert state is not None and state.state == "unavailable"


async def _firewall_back(hass: HomeAssistant, freezer: FrozenDateTimeFactory) -> None:
    """The entry loads; the blueprints act once the rule switch has been back 30 s."""
    assert await hass.config_entries.async_setup(ENTRY_ID)
    # the first fetch runs in the background; the entities follow it
    await hass.async_block_till_done(wait_background_tasks=True)
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None and entry.state is ConfigEntryState.LOADED
    await _thirty_seconds_later(hass, freezer)


async def _thirty_seconds_later(hass: HomeAssistant, freezer: FrozenDateTimeFactory) -> None:
    freezer.tick(31)
    async_fire_time_changed(hass)
    await hass.async_block_till_done()


def _local(day: tuple[int, int, int], hour: int, minute: int = 0) -> datetime:
    tz = dt_util.get_default_time_zone()
    return datetime(*day, hour, minute, tzinfo=tz)


async def _setup(hass: HomeAssistant, blueprint: str, **inputs: Any) -> None:
    """Set up the firewall and one automation from the blueprint."""
    await setup_entry(
        hass, make_entry(snmp_enabled=False, write_access=True, poll_xml_mac_hosts=True)
    )
    await _automation(
        hass, blueprint,
        firewall=ENTRY_ID, rule=_rule_switch(hass), device=_mac_host_device(hass), **inputs,
    )


async def _automation(hass: HomeAssistant, blueprint: str, **inputs: Any) -> None:
    """Set up one automation from the blueprint."""
    # Loaded in every real Home Assistant (a core integration); the
    # blueprints dismiss or show their notice with it (R65).
    assert await async_setup_component(hass, "persistent_notification", {})
    target = Path(hass.config.path("blueprints", "automation", "sophos_firewall"))
    target.mkdir(parents=True, exist_ok=True)
    # Every test shares one config directory, and pytest-xdist runs them in
    # parallel. A plain copy truncates the file while another worker may be
    # reading it, which fails as "Invalid blueprint: required key not provided
    # at 'blueprint'. Got None". os.replace is atomic: a reader sees either
    # the old or the new file, both complete.
    staging = target / f".{blueprint}.{os.getpid()}.tmp"
    shutil.copyfile(BLUEPRINTS / blueprint, staging)
    os.replace(staging, target / blueprint)
    assert await async_setup_component(
        hass,
        "automation",
        {
            "automation": {
                "id": "block_shelly",
                "alias": "Block Shelly",
                "use_blueprint": {
                    "path": f"sophos_firewall/{blueprint}",
                    "input": inputs,
                },
            }
        },
    )
    await hass.async_block_till_done()
    # an invalid blueprint or input leaves no automation entity behind
    state = hass.states.get(AUTOMATION)
    assert state is not None and state.state == "on"


@pytest.mark.parametrize("blueprint", sorted(p.name for p in BLUEPRINTS.glob("*.yaml")))
def test_blueprint_metadata(blueprint: str) -> None:
    """Every blueprint names its own file as source; the blocking ones need a rule."""
    from homeassistant.util.yaml import load_yaml_dict

    data = load_yaml_dict(BLUEPRINTS / blueprint)
    meta = data["blueprint"]
    assert meta["domain"] == "automation"
    assert meta["source_url"].endswith(f"/blueprints/automation/sophos_firewall/{blueprint}")
    if blueprint.startswith("block_"):
        assert {"firewall", "rule", "device"} <= set(meta["input"])


# ── Block with a switch ──────────────────────────────────────────────────────


async def test_switch_blocks_and_unblocks(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    assert await async_setup_component(
        hass, "input_boolean", {"input_boolean": {"shelly_blocked": {"initial": False}}}
    )
    await _setup(hass, "block_device_switch.yaml", helper=HELPER)
    assert HOST not in _sources(xml_api)

    await hass.services.async_call("input_boolean", "turn_on", {"entity_id": HELPER}, blocking=True)
    await hass.async_block_till_done()
    assert HOST in _sources(xml_api)

    await hass.services.async_call("input_boolean", "turn_off", {"entity_id": HELPER}, blocking=True)
    await hass.async_block_till_done()
    assert HOST not in _sources(xml_api)
    # the rule's other sources are untouched
    assert _sources(xml_api) == ["Guest Devices", "Kids Tablet"]


async def test_switch_reconciles_when_run_without_a_change(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The start trigger runs the same actions: the firewall follows the helper."""
    assert await async_setup_component(
        hass, "input_boolean", {"input_boolean": {"shelly_blocked": {"initial": True}}}
    )
    await _setup(hass, "block_device_switch.yaml", helper=HELPER)
    await hass.services.async_call("automation", "trigger", {"entity_id": AUTOMATION}, blocking=True)
    await hass.async_block_till_done()
    assert HOST in _sources(xml_api)


async def test_switch_sets_the_helper_state_when_home_assistant_starts(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The "homeassistant: start" trigger, fired by a real start."""
    hass.set_state(CoreState.not_running)
    assert await async_setup_component(
        hass, "input_boolean", {"input_boolean": {"shelly_blocked": {"initial": True}}}
    )
    await _setup(hass, "block_device_switch.yaml", helper=HELPER)
    assert HOST not in _sources(xml_api)

    await _start_home_assistant(hass)
    assert HOST in _sources(xml_api)


async def test_switch_does_nothing_while_the_helper_is_unavailable(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """An unknown or unavailable helper is no reason to unblock."""
    _put_host_in_rule(xml_api)
    assert await async_setup_component(
        hass, "input_boolean", {"input_boolean": {"shelly_blocked": {"initial": True}}}
    )
    await _setup(hass, "block_device_switch.yaml", helper=HELPER)
    hass.states.async_set(HELPER, "unavailable")

    await hass.services.async_call(
        "automation", "trigger",
        {"entity_id": AUTOMATION, "skip_condition": False}, blocking=True,
    )
    await hass.async_block_till_done()
    assert HOST in _sources(xml_api)


async def test_switch_catches_up_when_the_firewall_comes_back(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """A change while the entry isn't loaded fails; the comeback applies it.

    The actions raise "not loaded" until the entry is loaded (services.py),
    as after a power cut when HA starts before the firewall.
    """
    assert await async_setup_component(
        hass, "input_boolean", {"input_boolean": {"shelly_blocked": {"initial": False}}}
    )
    await _setup(hass, "block_device_switch.yaml", helper=HELPER)
    await _firewall_unreachable(hass)

    await hass.services.async_call("input_boolean", "turn_on", {"entity_id": HELPER}, blocking=True)
    await hass.async_block_till_done()
    assert HOST not in _sources(xml_api)  # the action failed: entry not loaded

    await _firewall_back(hass, freezer)
    assert HOST in _sources(xml_api)


# ── Telling the parents when a change fails (R65) ────────────────────────────

FAILED = f"{AUTOMATION}_failed"


def _notifications(hass: HomeAssistant) -> dict[str, Any]:
    from homeassistant.components import persistent_notification

    return dict(persistent_notification._async_get_or_create_notifications(hass))


async def test_switch_tells_when_the_firewall_refuses(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """A refused write is shown in HA and sent to the chosen notify action;
    the next confirmed change takes the notice away."""
    sent: list[dict[str, Any]] = []
    hass.services.async_register("notify", "parents_phone", lambda call: sent.append(call.data))
    assert await async_setup_component(
        hass, "input_boolean", {"input_boolean": {"shelly_blocked": {"initial": False}}}
    )
    await _setup(
        hass, "block_device_switch.yaml", helper=HELPER, notify_action=" notify.parents_phone "
    )
    xml_api.reject_sets.add("FirewallRule")
    await hass.services.async_call("input_boolean", "turn_on", {"entity_id": HELPER}, blocking=True)
    await hass.async_block_till_done()
    assert HOST not in _sources(xml_api)
    notice = _notifications(hass)[FAILED]
    assert notice["title"] == "Sophos Firewall"
    assert notice["message"].startswith('"Block Shelly" could not block the devices')
    assert sent == [{"title": "Sophos Firewall", "message": notice["message"]}]

    xml_api.reject_sets.clear()
    await hass.services.async_call("input_boolean", "turn_off", {"entity_id": HELPER}, blocking=True)
    await hass.services.async_call("input_boolean", "turn_on", {"entity_id": HELPER}, blocking=True)
    await hass.async_block_till_done()
    assert HOST in _sources(xml_api)
    assert FAILED not in _notifications(hass)
    assert len(sent) == 1


async def test_no_notice_while_the_firewall_is_unreachable(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """After a power cut HA often starts first: no alarm, the comeback
    applies the change."""
    assert await async_setup_component(
        hass, "input_boolean", {"input_boolean": {"shelly_blocked": {"initial": False}}}
    )
    await _setup(hass, "block_device_switch.yaml", helper=HELPER)
    await _firewall_unreachable(hass)
    await hass.services.async_call("input_boolean", "turn_on", {"entity_id": HELPER}, blocking=True)
    await hass.async_block_till_done()
    assert FAILED not in _notifications(hass)
    await _firewall_back(hass, freezer)
    assert HOST in _sources(xml_api)
    assert FAILED not in _notifications(hass)


async def test_schedule_tells_when_the_firewall_refuses(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    freezer.move_to(_local(MONDAY, 20, 59))
    await _setup(
        hass, "block_device_schedule.yaml",
        block_from="21:00:00", block_until="07:00:00", weekdays=["mon"],
    )
    xml_api.reject_sets.add("FirewallRule")
    freezer.move_to(_local(MONDAY, 21))
    async_fire_time_changed(hass)
    await hass.async_block_till_done()
    assert HOST not in _sources(xml_api)
    assert _notifications(hass)[FAILED]["message"].startswith(
        '"Block Shelly" could not block the devices'
    )


def _last_triggered(hass: HomeAssistant) -> Any:
    state = hass.states.get(AUTOMATION)
    assert state is not None
    return state.attributes.get("last_triggered")


async def _seconds_later(hass: HomeAssistant, freezer: FrozenDateTimeFactory, seconds: int) -> None:
    freezer.tick(seconds)
    async_fire_time_changed(hass)
    await hass.async_block_till_done()


@pytest.mark.parametrize("down", ["unavailable", "unknown"])
async def test_comeback_waits_30_seconds(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory, down: str
) -> None:
    """Both "down" states count, and only after the switch has been back 30 s.

    The rule switch's state is set directly: the trigger only sees states.
    """
    assert await async_setup_component(
        hass, "input_boolean", {"input_boolean": {"shelly_blocked": {"initial": True}}}
    )
    await _setup(hass, "block_device_switch.yaml", helper=HELPER)
    rule = _rule_switch(hass)
    hass.states.async_set(rule, down)
    await hass.async_block_till_done()
    hass.states.async_set(rule, "off")
    await hass.async_block_till_done()

    await _seconds_later(hass, freezer, 20)
    assert _last_triggered(hass) is None
    await _seconds_later(hass, freezer, 11)
    assert _last_triggered(hass) is not None


async def test_comeback_does_not_fire_when_the_switch_drops_again(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """unknown → on → unavailable within 30 s: the firewall is gone again."""
    assert await async_setup_component(
        hass, "input_boolean", {"input_boolean": {"shelly_blocked": {"initial": True}}}
    )
    await _setup(hass, "block_device_switch.yaml", helper=HELPER)
    rule = _rule_switch(hass)
    for state in ("unknown", "on"):
        hass.states.async_set(rule, state)
        await hass.async_block_till_done()
    await _seconds_later(hass, freezer, 10)
    hass.states.async_set(rule, "unavailable")
    await hass.async_block_till_done()

    await _seconds_later(hass, freezer, 31)
    assert _last_triggered(hass) is None


# ── Block on a schedule ──────────────────────────────────────────────────────


async def test_schedule_across_midnight(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    freezer.move_to(_local(MONDAY, 20, 59))
    await _setup(
        hass, "block_device_schedule.yaml",
        block_from="21:00:00", block_until="07:00:00", weekdays=["mon"],
    )
    assert HOST not in _sources(xml_api)

    freezer.move_to(_local(MONDAY, 21))
    async_fire_time_changed(hass)
    await hass.async_block_till_done()
    assert HOST in _sources(xml_api)

    tuesday = (MONDAY[0], MONDAY[1], MONDAY[2] + 1)
    freezer.move_to(_local(tuesday, 7))
    async_fire_time_changed(hass)
    await hass.async_block_till_done()
    assert HOST not in _sources(xml_api)

    # Tuesday is not selected: no block in the evening
    freezer.move_to(_local(tuesday, 21))
    async_fire_time_changed(hass)
    await hass.async_block_till_done()
    assert HOST not in _sources(xml_api)


@pytest.mark.parametrize(
    ("day_offset", "hour", "block_from", "block_until", "blocked"),
    [
        # across midnight, Monday selected
        pytest.param(0, 22, "21:00:00", "07:00:00", True, id="monday-evening"),
        pytest.param(1, 3, "21:00:00", "07:00:00", True, id="tuesday-night-from-monday"),
        pytest.param(1, 12, "21:00:00", "07:00:00", False, id="tuesday-noon"),
        pytest.param(0, 3, "21:00:00", "07:00:00", False, id="monday-night-from-sunday"),
        # within one day
        pytest.param(0, 15, "14:00:00", "18:00:00", True, id="monday-afternoon"),
        pytest.param(0, 18, "14:00:00", "18:00:00", False, id="end-is-exclusive"),
        pytest.param(1, 15, "14:00:00", "18:00:00", False, id="tuesday-not-selected"),
        # equal times: never blocked, not always
        pytest.param(0, 21, "21:00:00", "21:00:00", False, id="empty-window"),
    ],
)
async def test_schedule_reconciles_the_current_state(
    hass: HomeAssistant,
    xml_api: FakeSophosApi,
    freezer: FrozenDateTimeFactory,
    day_offset: int,
    hour: int,
    block_from: str,
    block_until: str,
    blocked: bool,
) -> None:
    """What the start trigger does: set the state that applies right now."""
    if not blocked:  # start blocked, so an unblock is visible
        rule = next(r for r in xml_api.records["FirewallRule"] if r["Name"] == RULE)
        rule["NetworkPolicy"]["SourceNetworks"]["Network"].append(HOST)
    freezer.move_to(_local((MONDAY[0], MONDAY[1], MONDAY[2] + day_offset), hour))
    await _setup(
        hass, "block_device_schedule.yaml",
        block_from=block_from, block_until=block_until, weekdays=["mon"],
    )
    await hass.services.async_call("automation", "trigger", {"entity_id": AUTOMATION}, blocking=True)
    await hass.async_block_till_done()
    assert (HOST in _sources(xml_api)) is blocked


async def test_schedule_sets_the_current_state_when_home_assistant_starts(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """HA was off at 21:00; the start at 22:00 blocks."""
    freezer.move_to(_local(MONDAY, 22))
    hass.set_state(CoreState.not_running)
    await _setup(
        hass, "block_device_schedule.yaml",
        block_from="21:00:00", block_until="07:00:00", weekdays=["mon"],
    )
    assert HOST not in _sources(xml_api)

    await _start_home_assistant(hass)
    assert HOST in _sources(xml_api)


async def test_schedule_catches_up_when_the_firewall_comes_back(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """The 21:00 block fails while the entry isn't loaded; the comeback blocks."""
    freezer.move_to(_local(MONDAY, 20, 59))
    await _setup(
        hass, "block_device_schedule.yaml",
        block_from="21:00:00", block_until="07:00:00", weekdays=["mon"],
    )
    await _firewall_unreachable(hass)

    freezer.move_to(_local(MONDAY, 21))
    async_fire_time_changed(hass)
    await hass.async_block_till_done()
    assert HOST not in _sources(xml_api)  # the action failed: entry not loaded

    await _firewall_back(hass, freezer)
    assert HOST in _sources(xml_api)


async def test_schedule_leaves_a_block_alone_on_other_days(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """Only Monday is selected: Tuesday's 21:00 and Wednesday's 07:00 change nothing.

    The device is in the rule for another reason (blocked by hand), which the
    schedule must not undo on a day it has no window.
    """
    _put_host_in_rule(xml_api)
    tuesday = (MONDAY[0], MONDAY[1], MONDAY[2] + 1)
    wednesday = (MONDAY[0], MONDAY[1], MONDAY[2] + 2)
    freezer.move_to(_local(tuesday, 20, 59))
    await _setup(
        hass, "block_device_schedule.yaml",
        block_from="21:00:00", block_until="07:00:00", weekdays=["mon"],
    )
    for moment in (_local(tuesday, 21), _local(wednesday, 7)):
        freezer.move_to(moment)
        async_fire_time_changed(hass)
        await hass.async_block_till_done()
        assert HOST in _sources(xml_api)


async def test_schedule_from_sunday_ends_on_monday(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """The week wraps: Sunday's 21:00 window still applies on Monday night,
    and Monday's 07:00 ends it, though Monday is not selected."""
    freezer.move_to(_local(MONDAY, 3))
    await _setup(
        hass, "block_device_schedule.yaml",
        block_from="21:00:00", block_until="07:00:00", weekdays=["sun"],
    )
    await hass.services.async_call("automation", "trigger", {"entity_id": AUTOMATION}, blocking=True)
    await hass.async_block_till_done()
    assert HOST in _sources(xml_api)

    freezer.move_to(_local(MONDAY, 7))
    async_fire_time_changed(hass)
    await hass.async_block_till_done()
    assert HOST not in _sources(xml_api)


# ── A message about failed admin sign-ins ────────────────────────────────────


async def test_failed_sign_ins_send_one_message(
    hass: HomeAssistant, xml_api: FakeSophosApi, socket_enabled: None
) -> None:
    """From the firewall's lines to the phone: the first event, a doubtful
    address, and no message for the old event after a reload or a restart."""
    sent: list[dict[str, Any]] = []
    hass.services.async_register("notify", "my_phone", lambda call: sent.append(call.data))
    await setup_entry(hass, make_entry(snmp_enabled=False, syslog_enabled=True, syslog_port=PORT))
    await _automation(
        hass, "failed_admin_login_notify.yaml", event=LOGINS, notify_action=" notify.my_phone "
    )
    line = FAILED_LOGIN.format(name="somebody")
    await send(hass, line, line)
    assert sent == []

    await send(hass, line)
    message = "3 failed admin sign-ins from 192.0.2.7 (API)"
    assert sent == [{"title": "Sophos Firewall", "message": message}]
    assert _notifications(hass)[AUTOMATION]["message"] == message

    await hass.config_entries.async_reload(ENTRY_ID)
    await hass.async_block_till_done(wait_background_tasks=True)
    state = hass.states.get(LOGINS)
    assert state is not None and state.attributes["source_address"] == "192.0.2.7"
    assert len(sent) == 1

    await send(hass, *[FAILED_LOGIN.format(name='x" src_ip="198.51.100.1')] * 3)
    assert sent[1]["message"] == "3 failed admin sign-ins from ? (?)"
    await hass.config_entries.async_unload(ENTRY_ID)


async def test_the_message_in_own_words_and_run_by_hand(
    hass: HomeAssistant, xml_api: FakeSophosApi, socket_enabled: None
) -> None:
    """"Run" in the menu shows what a message looks like, before any event too."""
    await setup_entry(hass, make_entry(snmp_enabled=False, syslog_enabled=True, syslog_port=PORT))
    await _automation(
        hass, "failed_admin_login_notify.yaml",
        event=LOGINS, title="Firewall", message="{attempts}x falsch von {address}",
    )
    await hass.services.async_call("automation", "trigger", {"entity_id": AUTOMATION}, blocking=True)
    notice = _notifications(hass)[AUTOMATION]
    assert (notice["title"], notice["message"]) == ("Firewall", "?x falsch von ?")
    await hass.config_entries.async_unload(ENTRY_ID)
