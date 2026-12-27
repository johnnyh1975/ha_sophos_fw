"""A reload while a write runs: the write finishes, one request at a time (#143).

Saving the options reloads the entry. A switch or action write already sent
used to be cancelled, or lost its session, so the caller got an error
although the firewall applied the change (it answers only after applying
it, #46). Now the write runs to its end on its own session, and the
reloaded entry shares the request slot, so it waits for that write.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any
from unittest.mock import patch

import pytest
from homeassistant.components.switch import DOMAIN as SWITCH_DOMAIN
from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import ATTR_ENTITY_ID, CONF_HOST, SERVICE_TURN_ON
from homeassistant.core import HomeAssistant
from pytest_homeassistant_custom_component.test_util.aiohttp import AiohttpClientMocker

from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.request_slot import SLOTS

from .conftest import ENTRY_ID, make_entry, setup_entry
from .fake_sophos import PORT, FakeSophosApi

RULE_SWITCH = "switch.myfirewall_switch_fwrule_block_guest"  # disabled in the fake


def _turn_on(hass: HomeAssistant) -> asyncio.Task[Any]:
    return hass.async_create_task(
        hass.services.async_call(
            SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: RULE_SWITCH}, blocking=True
        )
    )


def _rule(xml_api: FakeSophosApi) -> dict[str, Any]:
    return xml_api.records["FirewallRule"][1]


async def _setup(hass: HomeAssistant) -> Any:
    entry = make_entry(snmp_enabled=False, write_access=True)
    await setup_entry(hass, entry)
    return entry




async def test_reload_during_a_switch_write_lets_it_finish(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _setup(hass)
    old_session = xml_api.session
    xml_api.peak_in_flight = 0
    xml_api.delay = 0.3
    call = _turn_on(hass)
    await asyncio.sleep(0.45)  # read answered at 0.3 s, the <Set> is on its way
    before = len(xml_api.requests)
    reload = hass.async_create_task(hass.config_entries.async_reload(entry.entry_id))
    await call  # the real result, not CancelledError
    assert await reload
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _rule(xml_api)["Status"] == "Enable"
    assert xml_api.count("set", "FirewallRule") == 1
    assert xml_api.peak_in_flight == 1
    # The write was answered before the reloaded entry's first request.
    assert xml_api.requests[before] == ("set", "FirewallRule")
    assert old_session is not None and old_session.closed
    assert entry.state is ConfigEntryState.LOADED
    assert hass.states.get(RULE_SWITCH).state == "on"


async def test_a_timed_out_write_is_read_back_after_the_reload(
    hass: HomeAssistant, xml_api: FakeSophosApi, caplog: pytest.LogCaptureFixture
) -> None:
    entry = await _setup(hass)
    xml_api.delay = 0.3
    xml_api.timeout_sets.add("FirewallRule")
    with patch("custom_components.sophos_firewall.sophos_client.WRITE_READBACK_INTERVAL", 0.05):
        call = _turn_on(hass)
        await asyncio.sleep(0.45)
        reload = hass.async_create_task(hass.config_entries.async_reload(entry.entry_id))
        await call
        assert await reload
        await hass.async_block_till_done(wait_background_tasks=True)
    assert _rule(xml_api)["Status"] == "Enable"
    assert xml_api.count("set", "FirewallRule") == 1  # never resent
    assert "shows it was applied" in caplog.text
    assert xml_api.peak_in_flight == 1


async def test_an_action_keeps_its_session_during_a_reload(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Actions hold their own client; its session now stays open for them."""
    entry = await _setup(hass)
    xml_api.delay = 0.2
    call = hass.async_create_task(
        hass.services.async_call(
            DOMAIN, "block_url",
            {"config_entry_id": ENTRY_ID, "url_group": "HA Blocked Sites", "url": "new.example"},
            blocking=True, return_response=True,
        )
    )
    while not xml_api.in_flight:
        await asyncio.sleep(0.01)
    reload = hass.async_create_task(hass.config_entries.async_reload(entry.entry_id))
    assert (await call) == {"changed": True}
    assert await reload
    await hass.async_block_till_done(wait_background_tasks=True)
    group = next(
        r for r in xml_api.records["WebFilterURLGroup"] if r["Name"] == "HA Blocked Sites"
    )
    assert "new.example" in group["URLlist"]["URL"]
    assert xml_api.peak_in_flight == 1


async def test_reconfigure_to_another_host_keeps_the_slot(
    hass: HomeAssistant, xml_api: FakeSophosApi, aioclient_mock: AiohttpClientMocker
) -> None:
    """IP to the name in the certificate, same firewall (Tim's #172 field
    test): the new entry's first request waits for the write (#143 review)."""
    aioclient_mock.post(
        f"https://firewall.example.test:{PORT}/webconsole/APIController",
        side_effect=xml_api.handle,
    )
    entry = await _setup(hass)
    slot = entry.runtime_data.xml.client.request_slot()
    xml_api.peak_in_flight = 0
    xml_api.delay = 0.3
    call = _turn_on(hass)
    await asyncio.sleep(0.45)
    before = len(xml_api.requests)
    # What Reconfigure does: update the entry's data, then reload it.
    hass.config_entries.async_update_entry(
        entry, data={**entry.data, CONF_HOST: "firewall.example.test"}
    )
    reload = hass.async_create_task(hass.config_entries.async_reload(entry.entry_id))
    await call
    assert await reload
    await hass.async_block_till_done(wait_background_tasks=True)
    assert xml_api.peak_in_flight == 1
    assert xml_api.requests[before] == ("set", "FirewallRule")
    assert entry.runtime_data.xml.client.request_slot() is slot


async def test_a_hung_write_closes_the_session_after_the_bound(
    hass: HomeAssistant, xml_api: FakeSophosApi, caplog: pytest.LogCaptureFixture
) -> None:
    entry = await _setup(hass)
    session = xml_api.session
    assert session is not None
    caplog.set_level(logging.INFO, logger="custom_components.sophos_firewall")
    with patch("custom_components.sophos_firewall.XML_SESSION_CLOSE_WAIT", 0.1):
        async with entry.runtime_data.xml.client.request_slot():  # a write that hangs
            assert await hass.config_entries.async_unload(entry.entry_id)
            await asyncio.sleep(0.05)
            assert not session.closed  # still waiting for the write
            await asyncio.sleep(0.2)
            assert session.closed
    assert caplog.text.count("still running") == 1


async def test_unload_without_a_write_closes_the_session_at_once(
    hass: HomeAssistant, xml_api: FakeSophosApi, caplog: pytest.LogCaptureFixture
) -> None:
    entry = await _setup(hass)
    session = xml_api.session
    assert session is not None
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert session.closed
    assert "still running" not in caplog.text


async def test_removing_the_entry_drops_its_slot(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _setup(hass)
    slot = entry.runtime_data.xml.client.request_slot()
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.runtime_data.xml.client.request_slot() is slot  # kept across a reload
    assert entry.entry_id in hass.data[SLOTS]
    await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.entry_id not in hass.data[SLOTS]


async def test_stopping_during_the_wait_still_closes_the_session(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Home Assistant cancels background tasks when it stops; the close task
    then closes the session itself (#195 review)."""
    entry = await _setup(hass)
    session = xml_api.session
    assert session is not None
    async with entry.runtime_data.xml.client.request_slot():  # a write still running
        assert await hass.config_entries.async_unload(entry.entry_id)
        await asyncio.sleep(0.05)
        closers = [
            task for task in hass._background_tasks
            if task.get_name().startswith(f"{DOMAIN} close session")
        ]
        assert len(closers) == 1
        closers[0].cancel()
        with pytest.raises(asyncio.CancelledError):
            await closers[0]
        assert session.closed
