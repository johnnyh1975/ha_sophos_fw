"""The write at the end of a timer, refused again and again.

Found while checking taps during the repair notice after Tim's test of #328 on
an XGS. Each retry showed the end state while it was on its way: a port forward
that could not be closed went to "closed" and back. And each one was followed
by a re-read, which set off the next: one every 10 s (Home Assistant's pause
between requested refreshes) until the right was back.
"""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

import pytest
from homeassistant.const import EVENT_STATE_CHANGED, STATE_OFF, STATE_ON
from homeassistant.core import Event, EventStateChangedData, HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError

from custom_components.sophos_firewall import switch as switch_module

from .conftest import ENTRY_ID
from .fake_sophos import FakeSophosApi
from .test_dropped_tap import HOUR, _an_hour_later, _poll, _Timed, _until, timed  # noqa: F401
from .test_renamed_switch import _tap


@pytest.fixture
def tries(xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every <Set> sent, also a refused one."""
    sent: list[str] = []
    real: Callable[[Any, Any], Any] = xml_api._answer  # noqa: SLF001

    def _answer(url: Any, data: Any) -> Any:
        if "<Set" in data["reqxml"]:
            sent.append(data["reqxml"])
        return real(url, data)

    monkeypatch.setattr(xml_api, "_answer", _answer)
    return sent


async def _refused_at_the_end(hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed) -> None:  # noqa: F811
    """Allowed or opened for an hour, which is over; the right is gone."""
    await timed.on_for(HOUR)
    xml_api.set_codes[timed.record] = "599"
    await _an_hour_later(hass)


def _watch(hass: HomeAssistant, entity_id: str) -> list[str]:
    states: list[str] = []

    @callback
    def _note(event: Event[EventStateChangedData]) -> None:
        if event.data["entity_id"] == entity_id and (new := event.data["new_state"]) is not None:
            states.append(new.state)

    hass.bus.async_listen(EVENT_STATE_CHANGED, _note)
    return states


async def test_a_refused_retry_does_not_show_the_end_state(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed, tries: list[str],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(switch_module, "END_RETRY_INTERVAL", 0.0, raising=False)
    await _refused_at_the_end(hass, xml_api, timed)
    states, before = _watch(hass, timed.entity_id), len(tries)
    await _poll(hass)
    assert len(tries) > before
    assert timed.is_on()
    assert states
    assert set(states) == {STATE_ON}


async def test_the_retries_do_not_set_each_other_off(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed, tries: list[str],  # noqa: F811
) -> None:
    """One at the end, one after the re-read that follows; then a pause."""
    await timed.on_for(HOUR)
    xml_api.set_codes[timed.record] = "599"
    before = len(tries)
    await _an_hour_later(hass)
    for _ in range(3):
        await _poll(hass)
    assert len(tries) == before + 2
    assert timed.is_on()
    assert _until(hass, timed.entity_id) is not None


async def test_it_ends_after_the_pause_once_the_right_is_back(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(switch_module, "END_RETRY_INTERVAL", 0.3, raising=False)
    await _refused_at_the_end(hass, xml_api, timed)
    del xml_api.set_codes[timed.record]
    await asyncio.sleep(0.4)
    await _poll(hass)
    assert not timed.is_on()
    assert hass.states.get(timed.entity_id).state == STATE_OFF  # type: ignore[union-attr]
    assert _until(hass, timed.entity_id) is None


async def test_a_tap_does_not_wait_for_the_pause(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed,  # noqa: F811
) -> None:
    await _refused_at_the_end(hass, xml_api, timed)
    with pytest.raises(HomeAssistantError):
        await _tap(hass, "turn_off", timed.entity_id)
    await _poll(hass)
    assert hass.states.get(timed.entity_id).state == STATE_ON  # type: ignore[union-attr]
    del xml_api.set_codes[timed.record]
    await _tap(hass, "turn_off", timed.entity_id)
    assert not timed.is_on()
    assert _until(hass, timed.entity_id) is None


async def test_a_reload_does_not_wait_for_the_pause(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed,  # noqa: F811
) -> None:
    """*Change what Home Assistant may do* reloads the entry: with the right
    back, the end comes at once."""
    await _refused_at_the_end(hass, xml_api, timed)
    del xml_api.set_codes[timed.record]
    assert await hass.config_entries.async_reload(ENTRY_ID)
    await hass.async_block_till_done(wait_background_tasks=True)
    await _an_hour_later(hass)  # the hour is over only for the test's clock
    assert not timed.is_on()


async def test_the_next_timer_starts_without_a_pause(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed, tries: list[str],  # noqa: F811
) -> None:
    """The pause belongs to the timer whose end was refused."""
    await _refused_at_the_end(hass, xml_api, timed)
    await _poll(hass)
    del xml_api.set_codes[timed.record]
    await timed.on_for(HOUR)
    xml_api.set_codes[timed.record] = "599"
    before = len(tries)
    await _an_hour_later(hass)
    await _poll(hass)
    assert len(tries) == before + 2
