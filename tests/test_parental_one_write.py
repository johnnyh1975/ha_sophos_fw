"""Several children in one write (#268, pull request 1).

Every child is a source of the same block rule, so the "Internet access"
switches of a rule share one writer: what waits for the request slot goes
out as one ``<Set>``. Each switch keeps its own result, logbook entry and
timer (#94, #192).
"""
from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Any

import pytest
from homeassistant.const import ATTR_ENTITY_ID, STATE_OFF, STATE_ON
from homeassistant.core import Context, Event, HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er

from custom_components.sophos_firewall.switch import SophosInternetAccessSwitch

from .conftest import ENTRY_ID, make_entry, setup_entry
from .fake_sophos import FakeSophosApi
from .test_parental import KIDS, PLUG, RULE, _add_rule, _collect, _rule, _sources
from .test_parental_timing import _action

CAMERA = "switch.garden_camera_internet_access"
ALL = [KIDS, PLUG, CAMERA]


@pytest.fixture(autouse=True)
def _no_readback_pause(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "custom_components.sophos_firewall.sophos_client.WRITE_READBACK_INTERVAL", 0
    )


async def _setup(hass: HomeAssistant, xml_api: FakeSophosApi) -> Any:
    """Three children: a MAC list and two MAC hosts (invented names,
    locally administered addresses as in the fake)."""
    _add_rule(xml_api)
    xml_api.records["MACHost"].append(
        {"Name": "Garden Camera", "Description": "", "Type": "MACAddress",
         "MACAddress": "02:00:5e:10:00:04"},
    )
    entry = make_entry(
        snmp_enabled=False, write_access=True, poll_xml_mac_hosts=True,
        parental_rule=RULE, parental_devices=["Kids Devices", "Shelly Plug", "Garden Camera"],
    )
    await setup_entry(hass, entry)
    return entry


def _switch_of(hass: HomeAssistant, entity_id: str) -> SophosInternetAccessSwitch:
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    return next(s for s in entry.runtime_data.internet_access.values() if s.entity_id == entity_id)


@asynccontextmanager
async def _slot_taken(hass: HomeAssistant) -> AsyncIterator[None]:
    """Another request holds the slot, as a poll would."""
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    async with entry.runtime_data.xml.client.request_slot():
        yield


def _tap(hass: HomeAssistant, entity_id: str, allowed: bool) -> asyncio.Task[None]:
    return hass.async_create_task(
        _switch_of(hass, entity_id).async_set_access(allowed, None, Context())
    )


async def _until_pending(hass: HomeAssistant, *entity_ids: str) -> None:
    while not all(hass.states.get(e).attributes.get("pending") for e in entity_ids):
        await asyncio.sleep(0.01)


async def test_the_action_writes_three_children_in_one_write(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """With a free slot too: the action queues all before the writer runs
    (#268 review, point 1). The old code wrote the first child alone."""
    await _setup(hass, xml_api)
    events: list[Event] = []
    _collect(hass, events)
    sets = xml_api.count("set", "FirewallRule")
    context = Context()
    await _action(hass, {ATTR_ENTITY_ID: ALL, "allowed": False}, context=context)
    assert xml_api.count("set", "FirewallRule") == sets + 1
    assert sorted(_sources(xml_api) or []) == ["Garden Camera", "Kids Devices", "Shelly Plug"]
    assert _rule(xml_api)["Status"] == "Enable"
    for entity_id in ALL:
        assert hass.states.get(entity_id).state == STATE_OFF
        assert hass.states.get(entity_id).attributes["pending"] is False
    # One logbook entry per child, each with the caller (R13).
    assert sorted(e.data["entity_id"] for e in events) == sorted(ALL)
    assert {e.context.id for e in events} == {context.id}

    await _action(hass, {ATTR_ENTITY_ID: ALL, "allowed": True, "duration": "00:30:00"})
    assert xml_api.count("set", "FirewallRule") == sets + 2
    assert _sources(xml_api) is None
    assert _rule(xml_api)["Status"] == "Disable"
    for entity_id in ALL:
        assert hass.states.get(entity_id).attributes["until"] is not None


async def test_taps_waiting_for_the_slot_join_one_write(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Allow one, block another: one write with both (the docs promise no more)."""
    await _setup(hass, xml_api)
    await _action(hass, {ATTR_ENTITY_ID: KIDS, "allowed": False})
    sets = xml_api.count("set", "FirewallRule")
    async with _slot_taken(hass):
        taps = [_tap(hass, KIDS, True), _tap(hass, PLUG, False)]
        await _until_pending(hass, KIDS, PLUG)
        assert hass.states.get(KIDS).state == STATE_ON  # the target at once (#94)
        assert hass.states.get(PLUG).state == STATE_OFF
    await asyncio.gather(*taps)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert xml_api.count("set", "FirewallRule") == sets + 1
    assert _sources(xml_api) == ["Shelly Plug"]
    assert _rule(xml_api)["Status"] == "Enable"


async def test_a_tap_on_a_free_slot_goes_out_at_once(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """No delay to collect others (#268 review, point 2): the second tap
    comes while the first is on its way and gets a write of its own."""
    await _setup(hass, xml_api)
    xml_api.delay = 0.05
    sets = xml_api.count("set", "FirewallRule")
    first = _tap(hass, KIDS, False)
    while xml_api.count("set", "FirewallRule") == sets:
        await asyncio.sleep(0.01)
    second = _tap(hass, PLUG, False)
    await asyncio.gather(first, second)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert xml_api.count("set", "FirewallRule") == sets + 2
    assert sorted(_sources(xml_api) or []) == ["Kids Devices", "Shelly Plug"]


async def test_a_refused_write_flips_every_child_back_with_one_message(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """One error that names them all (#268 review, point 4); a timer from an
    earlier confirmed write comes back, by the #192 rules."""
    await _setup(hass, xml_api)
    await _action(hass, {ATTR_ENTITY_ID: KIDS, "allowed": False, "duration": "01:00:00"})
    kids_until = hass.states.get(KIDS).attributes["until"]
    events: list[Event] = []
    _collect(hass, events)
    xml_api.reject_sets.add("FirewallRule")
    with pytest.raises(HomeAssistantError) as err:
        await _action(hass, {ATTR_ENTITY_ID: ALL, "allowed": False, "duration": "02:00:00"})
    assert err.value.translation_key == "internet_access_failed"
    assert err.value.translation_placeholders["names"] == ", ".join(sorted(ALL))
    assert xml_api.count("set", "FirewallRule") == 2  # the first action, and this one
    assert events == []
    assert hass.states.get(KIDS).state == STATE_OFF  # its confirmed state
    assert hass.states.get(KIDS).attributes["until"] == kids_until
    for entity_id in (PLUG, CAMERA):
        assert hass.states.get(entity_id).state == STATE_ON
        assert hass.states.get(entity_id).attributes["until"] is None


async def test_a_timeout_whose_read_back_shows_one_child_only(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The first is confirmed, the second flips back. The fake applies the
    write; an edit on the firewall right after takes the plug out again, so
    the read-back never shows both."""
    await _setup(hass, xml_api)
    events: list[Event] = []
    _collect(hass, events)
    xml_api.timeout_sets.add("FirewallRule")
    answer = xml_api._answer

    def edited_after(*args: Any) -> Any:
        response = answer(*args)
        if xml_api.requests[-1] == ("set", "FirewallRule"):
            _rule(xml_api)["NetworkPolicy"]["SourceNetworks"] = {"Network": "Kids Devices"}
        return response

    xml_api._answer = edited_after  # type: ignore[method-assign]
    with pytest.raises(HomeAssistantError) as err:
        await _action(hass, {ATTR_ENTITY_ID: [KIDS, PLUG], "allowed": False})
    assert err.value.translation_key == "internet_access_partly"
    assert err.value.translation_placeholders["done"] == KIDS
    assert xml_api.count("set", "FirewallRule") == 1  # never resent
    assert hass.states.get(KIDS).state == STATE_OFF
    assert hass.states.get(PLUG).state == STATE_ON
    assert [e.data["entity_id"] for e in events] == [KIDS]


async def test_a_child_at_its_target_already_is_not_in_the_logbook(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await _setup(hass, xml_api)
    await _action(hass, {ATTR_ENTITY_ID: KIDS, "allowed": False})
    events: list[Event] = []
    _collect(hass, events)
    await _action(hass, {ATTR_ENTITY_ID: [KIDS, PLUG], "allowed": False})
    assert [e.data["entity_id"] for e in events] == [PLUG]
    assert sorted(_sources(xml_api) or []) == ["Kids Devices", "Shelly Plug"]


async def test_a_switch_that_goes_away_drops_only_its_own_change(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """#268 review, point 3: the old code cancelled the switch's own writer;
    a shared one must keep the others."""
    await _setup(hass, xml_api)
    sets = xml_api.count("set", "FirewallRule")
    async with _slot_taken(hass):
        taps = {e: _tap(hass, e, False) for e in ALL}
        await _until_pending(hass, *ALL)
        er.async_get(hass).async_update_entity(PLUG, disabled_by=er.RegistryEntryDisabler.USER)
        await asyncio.sleep(0)
    with pytest.raises(asyncio.CancelledError):
        await taps[PLUG]
    await taps[KIDS]
    await taps[CAMERA]
    assert xml_api.count("set", "FirewallRule") == sets + 1
    assert sorted(_sources(xml_api) or []) == ["Garden Camera", "Kids Devices"]


async def test_a_reload_lets_the_shared_write_finish(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Saving the options while the write is on its way (#143)."""
    entry = await _setup(hass, xml_api)
    xml_api.delay = 0.3
    xml_api.peak_in_flight = 0
    sets = xml_api.count("set", "FirewallRule")
    call = hass.async_create_task(_action(hass, {ATTR_ENTITY_ID: ALL, "allowed": False}))
    await asyncio.sleep(0.45)  # read answered at 0.3 s, the <Set> is on its way
    assert xml_api.in_flight == 1
    reload = hass.async_create_task(hass.config_entries.async_reload(entry.entry_id))
    await call  # the real result
    assert await reload
    await hass.async_block_till_done(wait_background_tasks=True)
    assert xml_api.count("set", "FirewallRule") == sets + 1
    assert xml_api.peak_in_flight == 1
    assert sorted(_sources(xml_api) or []) == ["Garden Camera", "Kids Devices", "Shelly Plug"]
    for entity_id in ALL:
        assert hass.states.get(entity_id).state == STATE_OFF


async def test_the_client_writes_several_networks_in_one_set(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Block and allow together; the last allow disables the rule."""
    entry = await _setup(hass, xml_api)
    client = entry.runtime_data.xml.client
    assert await client.set_internet_access_of(
        RULE, {"Kids Devices": False, "Shelly Plug": False}
    ) == ["Kids Devices", "Shelly Plug"]
    assert await client.set_internet_access_of(
        RULE, {"Kids Devices": True, "Garden Camera": False, "Shelly Plug": False}
    ) == ["Kids Devices", "Garden Camera"]
    assert sorted(_sources(xml_api) or []) == ["Garden Camera", "Shelly Plug"]
    assert await client.set_internet_access_of(
        RULE, {"Garden Camera": True, "Shelly Plug": True, "Kids Devices": True}
    ) == ["Garden Camera", "Shelly Plug"]
    assert _sources(xml_api) is None
    assert _rule(xml_api)["Status"] == "Disable"
    sets = xml_api.count("set", "FirewallRule")
    assert await client.set_internet_access_of(RULE, {"Kids Devices": True}) == []
    assert xml_api.count("set", "FirewallRule") == sets


@pytest.mark.parametrize("sent", [False, True], ids=["waiting", "sent"])
async def test_home_assistant_stopping_leaves_no_caller_waiting(
    hass: HomeAssistant, xml_api: FakeSophosApi, sent: bool
) -> None:
    """The writer is cancelled when Home Assistant stops, while its change
    waits for the slot or is on its way: every caller gets an answer."""
    await _setup(hass, xml_api)
    xml_api.delay = 0.3
    async with _slot_taken(hass):
        taps = [_tap(hass, KIDS, False), _tap(hass, PLUG, False)]
        await _until_pending(hass, KIDS, PLUG)
        writer = _switch_of(hass, KIDS).access_writer
        task = writer._task
        assert task is not None
        if not sent:
            task.cancel()
    if sent:
        while xml_api.in_flight == 0:
            await asyncio.sleep(0.01)
        task.cancel()
    for tap in taps:
        with pytest.raises(asyncio.CancelledError):
            await tap
    assert not _switch_of(hass, KIDS)._pending
    assert not _switch_of(hass, PLUG)._pending
