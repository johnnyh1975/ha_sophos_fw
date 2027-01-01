"""A switch whose entity ID is changed (review before 1.6.0b1).

Home Assistant then removes the entity object and adds the same one again,
so what the switch remembered about being removed must not stay. Checked for
a switch with its own writer (a firewall rule) and for one that shares it
(*Internet access*, #268).
"""
from __future__ import annotations

import asyncio

import pytest
from homeassistant.const import ATTR_ENTITY_ID, STATE_OFF, STATE_ON
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er

from .fake_sophos import FakeSophosApi
from .test_parental import KIDS, _poll, _sources
from .test_parental_one_write import _setup, _slot_taken

RULE_SWITCH = "switch.myfirewall_switch_fwrule_allow_lan_to_iot"
NEW_ID = "switch.renamed"
SWITCHES = pytest.mark.parametrize("entity_id", [KIDS, RULE_SWITCH], ids=["child", "rule"])


async def _rename(hass: HomeAssistant, entity_id: str) -> None:
    er.async_get(hass).async_update_entity(entity_id, new_entity_id=NEW_ID)
    while hass.states.get(NEW_ID) is None:
        await asyncio.sleep(0.01)


def _tap(hass: HomeAssistant, service: str, entity_id: str) -> asyncio.Task[None]:
    return hass.async_create_task(
        hass.services.async_call("switch", service, {ATTR_ENTITY_ID: entity_id}, blocking=True)
    )


async def _until(hass: HomeAssistant, entity_id: str, state: str) -> None:
    while hass.states.get(entity_id).state != state:
        await asyncio.sleep(0.01)


@SWITCHES
async def test_a_write_after_the_rename_reports_back(
    hass: HomeAssistant, xml_api: FakeSophosApi, entity_id: str
) -> None:
    """Not "pending" until the next poll, minutes later."""
    await _setup(hass, xml_api)
    await _rename(hass, entity_id)
    await _tap(hass, "turn_off", NEW_ID)
    assert hass.states.get(NEW_ID).state == STATE_OFF
    assert hass.states.get(NEW_ID).attributes["pending"] is False


@SWITCHES
async def test_a_dropped_tap_leaves_no_trace(
    hass: HomeAssistant, xml_api: FakeSophosApi, entity_id: str
) -> None:
    """Renamed while the tap waits for the slot: it is dropped, and the
    switch shows what the firewall has. It showed "blocked" for a child that
    was allowed, and no poll put that right."""
    await _setup(hass, xml_api)
    sets = xml_api.count("set", "FirewallRule")
    async with _slot_taken(hass):
        tap = _tap(hass, "turn_off", entity_id)
        await _until(hass, entity_id, STATE_OFF)
        await _rename(hass, entity_id)
    with pytest.raises(asyncio.CancelledError):
        await tap
    await hass.async_block_till_done(wait_background_tasks=True)
    assert xml_api.count("set", "FirewallRule") == sets
    assert hass.states.get(NEW_ID).state == STATE_ON
    assert hass.states.get(NEW_ID).attributes["pending"] is False
    await _poll(hass)
    assert hass.states.get(NEW_ID).state == STATE_ON


async def test_renamed_during_a_write_with_another_tap_waiting(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Blocking is on its way, "allow" waits behind it: the write runs to its
    end (#143), the waiting tap is dropped, and the switch shows the write."""
    await _setup(hass, xml_api)
    xml_api.delay = 0.1
    sets = xml_api.count("set", "FirewallRule")
    block = _tap(hass, "turn_off", KIDS)
    while xml_api.count("set", "FirewallRule") == sets:
        await asyncio.sleep(0.01)
    allow = _tap(hass, "turn_on", KIDS)
    await _until(hass, KIDS, STATE_ON)
    await _rename(hass, KIDS)
    await block
    with pytest.raises(asyncio.CancelledError):
        await allow
    assert hass.states.get(NEW_ID).state == STATE_OFF
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _sources(xml_api) == ["Kids Devices"]
    assert hass.states.get(NEW_ID).state == STATE_OFF
    assert hass.states.get(NEW_ID).attributes["pending"] is False
