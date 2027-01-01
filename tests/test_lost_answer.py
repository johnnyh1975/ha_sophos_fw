"""The timer when nobody knows whether a timed change arrived (#323).

The firewall answers a <Set> only after applying it, so a lost or unusable
answer says nothing (field data, #46). If the read-back fails too, the timer has to stay,
or a child stays allowed and a port forward open for good. If nothing went
out, or the read-back shows that nothing changed, there is nothing to end.
"""
from __future__ import annotations

import asyncio
from typing import Any

import aiohttp
import pytest
from aiohttp.client_reqrep import ConnectionKey
from homeassistant.const import STATE_OFF, STATE_ON
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from pytest_homeassistant_custom_component.test_util.aiohttp import AiohttpClientMockResponse

from custom_components.sophos_firewall.sophos_client import (
    SophosClient,
    SophosError,
    SophosWriteError,
)

from .fake_sophos import HOST, PORT, FakeSophosApi
from .test_dropped_tap import HOUR, _an_hour_later, _poll, _shows, _Timed, _until, timed  # noqa: F401
from .test_nat_write import A1_FORWARD, A1_LOOPBACK, client, session  # noqa: F401
from .test_parental_one_write import _slot_taken
from .test_renamed_switch import _tap


def _lose_the_answer(xml_api: FakeSophosApi, record: str) -> None:
    """The write arrives; its answer and every read-back get lost."""
    xml_api.timeout_sets.add(record)
    xml_api.break_gets_after_set.add(record)


def _all_well(xml_api: FakeSophosApi) -> None:
    for broken in (
        xml_api.timeout_sets, xml_api.break_gets_after_set, xml_api.broken_gets,
        xml_api.reject_sets, xml_api.ignore_sets,
    ):
        broken.clear()
    xml_api.exc = None


def _not_connected() -> aiohttp.ClientConnectorError:
    key = ConnectionKey(HOST, PORT, True, True, None, None, None)
    return aiohttp.ClientConnectorError(key, OSError("No route to host"))


async def test_a_lost_answer_keeps_the_timer(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed,  # noqa: F811
) -> None:
    _lose_the_answer(xml_api, timed.record)
    with pytest.raises(HomeAssistantError):
        await timed.on_for(HOUR)
    _all_well(xml_api)
    await _poll(hass)
    assert timed.is_on()
    assert _until(hass, timed.entity_id) is not None
    await _an_hour_later(hass)
    assert not timed.is_on()


async def test_a_refused_tap_behind_a_lost_answer(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed,  # noqa: F811
) -> None:
    """The tap that waited behind it fails, too: the timer runs on."""
    _lose_the_answer(xml_api, timed.record)
    xml_api.delay = 0.1
    reads = xml_api.count("get", timed.record)
    change = hass.async_create_task(timed.on_for(HOUR))  # type: ignore[arg-type]
    while xml_api.count("get", timed.record) == reads:  # the write reads first
        await asyncio.sleep(0.01)
    tap = _tap(hass, "turn_off", timed.entity_id)
    await _shows(hass, timed.entity_id, STATE_OFF)
    for failed in (change, tap):
        with pytest.raises(HomeAssistantError):
            await failed
    xml_api.delay = 0
    _all_well(xml_api)
    await _poll(hass)
    assert timed.is_on()
    assert _until(hass, timed.entity_id) is not None
    await _an_hour_later(hass)
    assert not timed.is_on()


@pytest.mark.parametrize("answer", ["", "<Response APIVersion=", "<Response/>", "HTTP 502"])
async def test_an_unusable_answer_keeps_the_timer(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed, answer: str,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The change is applied, but the answer doesn't say so. Nothing reads a
    child's rule back then: that happens only after a timeout."""
    real = xml_api._answer  # noqa: SLF001

    def unusable(url: Any, data: Any) -> Any:
        reply = real(url, data)
        if "<Set" not in data["reqxml"]:
            return reply
        status = 502 if answer == "HTTP 502" else 200
        return AiohttpClientMockResponse("post", url, status=status, text=answer)

    monkeypatch.setattr(xml_api, "_answer", unusable)
    sets = len(xml_api.set_operations)
    xml_api.break_gets_after_set.add(timed.record)  # port forwards do read back
    with pytest.raises(HomeAssistantError):
        await timed.on_for(HOUR)
    monkeypatch.setattr(xml_api, "_answer", real)
    _all_well(xml_api)
    assert len(xml_api.set_operations) == sets + 1  # never sent again
    await _poll(hass)
    assert timed.is_on()
    assert _until(hass, timed.entity_id) is not None
    await _an_hour_later(hass)
    assert not timed.is_on()


async def test_only_the_last_change_of_a_write_keeps_its_timer(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed,  # noqa: F811
) -> None:
    """"For an hour" and a plain tap after it wait together and go out as one
    write, with the plain tap's target: the hour must not come back."""
    async with _slot_taken(hass):
        for_an_hour = hass.async_create_task(timed.on_for(HOUR))  # type: ignore[arg-type]
        await _shows(hass, timed.entity_id, STATE_ON)
        for_good = _tap(hass, "turn_on", timed.entity_id)
        while _until(hass, timed.entity_id) is not None:
            await asyncio.sleep(0.01)
        _lose_the_answer(xml_api, timed.record)
    for failed in (for_an_hour, for_good):
        with pytest.raises(HomeAssistantError):
            await failed
    _all_well(xml_api)
    await _poll(hass)
    assert _until(hass, timed.entity_id) is None
    await _an_hour_later(hass)
    assert timed.is_on()


@pytest.mark.parametrize("lost", [TimeoutError(), aiohttp.ServerDisconnectedError()], ids=repr)
async def test_an_unreachable_firewall_leaves_no_timer(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed, lost: Exception,  # noqa: F811
) -> None:
    """The read in front of the write fails, so nothing went out. A "block
    for 30 minutes" that failed must not write "allow" later."""
    sets = xml_api.count("set", timed.record)
    xml_api.exc = lost
    with pytest.raises(HomeAssistantError):
        await timed.on_for(HOUR)
    _all_well(xml_api)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert xml_api.count("set", timed.record) == sets
    assert _until(hass, timed.entity_id) is None


async def test_a_read_back_without_the_change_leaves_no_timer(
    hass: HomeAssistant, xml_api: FakeSophosApi, timed: _Timed,  # noqa: F811
) -> None:
    xml_api.timeout_sets.add(timed.record)
    xml_api.ignore_sets.add(timed.record)
    with pytest.raises(HomeAssistantError):
        await timed.on_for(HOUR)
    _all_well(xml_api)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert not timed.is_on()
    assert _until(hass, timed.entity_id) is None


def _fail_the_set(
    monkeypatch: pytest.MonkeyPatch, xml_api: FakeSophosApi, number: int, exc: Exception
) -> None:
    """The ``number``-th <Set> doesn't get through, nor anything after it."""
    answer = xml_api._answer  # noqa: SLF001
    sets = 0

    def failing(url: Any, data: Any) -> Any:
        nonlocal sets
        sets += "<Set" in data["reqxml"]
        if sets >= number:
            raise exc
        return answer(url, data)

    monkeypatch.setattr(xml_api, "_answer", failing)


@pytest.mark.parametrize(
    ("number", "exc", "maybe"),
    [
        (1, aiohttp.ServerDisconnectedError(), True),  # sent, no answer
        (1, _not_connected(), False),                  # never sent
        (2, _not_connected(), True),                   # the first five rules are changed
    ],
)
async def test_whether_a_failed_write_may_have_arrived(
    client: SophosClient, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch,  # noqa: F811
    number: int, exc: Exception, maybe: bool,
) -> None:
    """Several rules go out five at a time, and no read-back tells more."""
    _fail_the_set(monkeypatch, xml_api, number, exc)
    with pytest.raises(SophosError) as err:
        await client.set_nat_rules_status(
            lambda rules: [name for name, rule in rules.items() if rule.enabled], False
        )
    assert err.value.partial is None
    assert err.value.maybe_written is maybe


async def test_one_refused_rule_of_two_and_no_read_back(
    client: SophosClient, xml_api: FakeSophosApi,  # noqa: F811
) -> None:
    """The refusal is about one rule, and the other one is changed."""
    xml_api.reject_records.add(A1_LOOPBACK)
    xml_api.break_gets_after_set.add("NATRule")
    with pytest.raises(SophosWriteError) as err:
        await client.set_nat_rules_status(lambda _: [A1_FORWARD, A1_LOOPBACK], False)
    assert err.value.partial is None
    assert err.value.maybe_written
