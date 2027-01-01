"""The timer when a tap that still waits for its write is dropped (#320).

A reload or a new entity ID drops such a tap. It never went out, so the timer
it replaced has to run on: "allowed for an hour" and a port forward open for
an hour have to end. Checked for a child (*Internet access*, one writer for
all) and for a port forward (a writer of its own).
"""
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

import pytest
from homeassistant.const import STATE_OFF, STATE_ON
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.restore_state import async_get as restore_state
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import async_fire_time_changed

from .conftest import ENTRY_ID
from .fake_sophos import FakeSophosApi
from .test_parental import KIDS, _sources
from .test_parental_one_write import _setup as _setup_children
from .test_parental_one_write import _slot_taken
from .test_parental_timing import _action
from .test_port_forward_switch import B1_FORWARD, B1_LOOPBACK, SERVER_B, _status
from .test_port_forward_timer import _action as _port_action
from .test_port_forward_timer import _setup as _setup_ports
from .test_port_forward_timer import _switch_of
from .test_renamed_switch import NEW_ID, _rename, _tap

HOUR = {"hours": 1}


@dataclass
class _Timed:
    """A switch that was turned on for an hour."""

    entity_id: str
    record: str
    is_on: Callable[[], bool]
    on_for: Callable[[dict[str, int]], Awaitable[None]]


@pytest.fixture(params=["child", "port forward"])
async def timed(
    request: pytest.FixtureRequest, hass: HomeAssistant, xml_api: FakeSophosApi,
    monkeypatch: pytest.MonkeyPatch,
) -> _Timed:
    monkeypatch.setattr(
        "custom_components.sophos_firewall.sophos_client.WRITE_READBACK_INTERVAL", 0
    )
    if request.param == "child":
        await _setup_children(hass, xml_api)
        await _tap(hass, "turn_off", KIDS)  # so that "allowed" is a change

        async def allow(duration: dict[str, int]) -> None:
            await _action(hass, {"entity_id": KIDS, "allowed": True, "duration": duration})

        return _Timed(KIDS, "FirewallRule", lambda: _sources(xml_api) is None, allow)

    await _setup_ports(hass)  # the server is closed in the recording

    async def open_(duration: dict[str, int]) -> None:
        await _port_action(hass, port_forward=_switch_of(hass, SERVER_B), open=True, duration=duration)

    return _Timed(
        _switch_of(hass, SERVER_B), "NATRule",
        lambda: "Enable" in (_status(xml_api, B1_FORWARD), _status(xml_api, B1_LOOPBACK)), open_,
    )


def _until(hass: HomeAssistant, entity_id: str) -> datetime | None:
    state = hass.states.get(entity_id)
    assert state is not None
    return state.attributes["until"]  # type: ignore[no-any-return]


async def _shows(hass: HomeAssistant, entity_id: str, state: str) -> None:
    while hass.states.get(entity_id).state != state:  # type: ignore[union-attr]
        await asyncio.sleep(0.01)


async def _poll(hass: HomeAssistant) -> None:
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    entry.runtime_data.xml.invalidate("firewall_rules", "nat_rules")
    await entry.runtime_data.xml.async_refresh()
    await hass.async_block_till_done(wait_background_tasks=True)


async def _an_hour_later(hass: HomeAssistant) -> None:
    # Without a frozen clock: that would stop asyncio.sleep, too.
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(minutes=61))
    await hass.async_block_till_done(wait_background_tasks=True)


@pytest.mark.parametrize("how", ["reload", "rename"])
async def test_the_running_timer_outlives_a_dropped_tap(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed, how: str,
) -> None:
    await timed.on_for(HOUR)
    ends = _until(hass, timed.entity_id)
    assert ends is not None
    await _poll(hass)
    async with _slot_taken(hass):
        tap = _tap(hass, "turn_off", timed.entity_id)
        await _shows(hass, timed.entity_id, STATE_OFF)
        if how == "rename":
            await _rename(hass, timed.entity_id)
        else:
            reload = hass.async_create_task(hass.config_entries.async_reload(ENTRY_ID))
            await asyncio.sleep(0.05)
    with pytest.raises(asyncio.CancelledError):
        await tap
    if how == "reload":
        assert await reload
    await hass.async_block_till_done(wait_background_tasks=True)
    entity_id = NEW_ID if how == "rename" else timed.entity_id
    assert hass.states.get(entity_id).state == STATE_ON
    assert _until(hass, entity_id) == ends
    assert timed.is_on()
    await _an_hour_later(hass)
    assert not timed.is_on()
    assert _until(hass, entity_id) is None


async def test_the_timer_of_a_dropped_change_goes_with_it(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed
) -> None:
    """ "For an hour" never went out: no end time stays on show."""
    async with _slot_taken(hass):
        change = hass.async_create_task(timed.on_for(HOUR))  # type: ignore[arg-type]
        await _shows(hass, timed.entity_id, STATE_ON)
        await _rename(hass, timed.entity_id)
    with pytest.raises(asyncio.CancelledError):
        await change
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(NEW_ID).state == STATE_OFF
    assert _until(hass, NEW_ID) is None
    assert not timed.is_on()


@pytest.mark.parametrize("fails", [False, True], ids=["written", "refused"])
async def test_dropped_behind_a_timed_change_on_its_way(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed, fails: bool,
) -> None:
    """The write runs to its end (#143). If the firewall takes it, its timer
    counts, not the one of the dropped tap behind it; if not, none does."""
    xml_api.delay = 0.1
    if fails:
        xml_api.reject_sets.add(timed.record)
    reads = xml_api.count("get", timed.record)
    change = hass.async_create_task(timed.on_for(HOUR))  # type: ignore[arg-type]
    while xml_api.count("get", timed.record) == reads:  # the write reads first
        await asyncio.sleep(0.01)
    ends = _until(hass, timed.entity_id)
    tap = _tap(hass, "turn_off", timed.entity_id)
    await _shows(hass, timed.entity_id, STATE_OFF)
    await _rename(hass, timed.entity_id)
    with pytest.raises(asyncio.CancelledError):
        await tap
    if fails:
        with pytest.raises(HomeAssistantError):
            await change
    else:
        await change
    await hass.async_block_till_done(wait_background_tasks=True)
    xml_api.delay = 0
    assert timed.is_on() is not fails
    assert ends is not None
    assert _until(hass, NEW_ID) == (None if fails else ends)
    await _an_hour_later(hass)
    assert not timed.is_on()


async def test_a_refused_change_leaves_no_timer_for_later(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed
) -> None:
    """The timer of a change that the firewall refused must not come back
    when a later tap is dropped."""
    xml_api.reject_sets.add(timed.record)
    with pytest.raises(HomeAssistantError):
        await timed.on_for(HOUR)
    xml_api.reject_sets.clear()
    async with _slot_taken(hass):
        tap = _tap(hass, "turn_on", timed.entity_id)
        await _shows(hass, timed.entity_id, STATE_ON)
        await _rename(hass, timed.entity_id)
    with pytest.raises(asyncio.CancelledError):
        await tap
    assert _until(hass, NEW_ID) is None


async def test_what_is_saved_while_a_tap_waits(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed
) -> None:
    """Home Assistant also saves every 15 minutes and when it stops. A tap
    that never went out doesn't survive that; the timer before it does."""
    await timed.on_for(HOUR)
    ends = _until(hass, timed.entity_id)
    assert ends is not None
    async with _slot_taken(hass):
        tap = _tap(hass, "turn_off", timed.entity_id)
        await _shows(hass, timed.entity_id, STATE_OFF)
        saved = next(
            s for s in restore_state(hass).async_get_stored_states()
            if s.state.entity_id == timed.entity_id
        )
    await tap
    assert saved.extra_data is not None
    assert dt_util.parse_datetime(saved.extra_data.as_dict()["until"]) == ends
    assert _until(hass, timed.entity_id) is None  # written after all


async def test_a_running_timer_survives_a_new_entity_id(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed
) -> None:
    """No tap waits: the next poll ended the timer at once, an hour early."""
    await timed.on_for(HOUR)
    ends = _until(hass, timed.entity_id)
    await _rename(hass, timed.entity_id)
    await _poll(hass)
    assert timed.is_on()
    assert _until(hass, NEW_ID) == ends
    await _an_hour_later(hass)
    assert not timed.is_on()
