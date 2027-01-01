"""What a deleted or disabled integration leaves running (#67, #175).

Second independent review of 1.6.0: a server opened for a while stayed open
for good, and a blocked child stayed blocked, without a word.
"""
from __future__ import annotations

from typing import Any

import pytest
from freezegun.api import FrozenDateTimeFactory
from homeassistant.components.select import DOMAIN as SELECT_DOMAIN
from homeassistant.components.switch import DOMAIN as SWITCH_DOMAIN
from homeassistant.config_entries import ConfigEntryDisabler
from homeassistant.const import ATTR_ENTITY_ID
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir

from custom_components.sophos_firewall import setup_journal
from custom_components.sophos_firewall.const import DOMAIN

from .conftest import ENTRY_ID, setup_entry
from .fake_sophos import HOST, FakeSophosApi
from .setup_pages import STRINGS, close, next_page
from .test_account_flow import ADMIN, _open, _own_account
from .test_account_rights import READS
from .test_parental import KIDS, RULE, _add_rule, _entry, _sources
from .test_parental import _switch as _tap
from .test_port_forward_switch import (
    A1_FORWARD,
    B1_FORWARD,
    B1_LOOPBACK,
    NAT,
    SERVER_A,
    SERVER_B,
    _set_status,
    _status,
    _switch,
)
from .test_port_forward_timer import _id, _later, _select, _setup

KINDS = ("left_open", "left_blocked", "left_allowed")
RULE_LINE = f"- Rules and policies > Firewall rules: {RULE}"


def _notices(hass: HomeAssistant) -> dict[str, str]:
    """Text of each notice: what it names."""
    found = {}
    for issue in ir.async_get(hass).issues.values():
        if issue.translation_key in KINDS:
            assert issue.translation_placeholders is not None
            assert issue.translation_placeholders["host"] == HOST
            assert not issue.is_persistent  # its names would be in every diagnostics file
            STRINGS["issues"][issue.translation_key]["description"].format(
                **issue.translation_placeholders
            )
            assert issue.translation_key not in found
            found[issue.translation_key] = issue.translation_placeholders["objects"]
    return found


async def _open_b(hass: HomeAssistant) -> None:
    await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_1h")


async def _delete(hass: HomeAssistant) -> None:
    await hass.config_entries.async_remove(ENTRY_ID)
    await hass.async_block_till_done(wait_background_tasks=True)


async def _disable(hass: HomeAssistant, by: ConfigEntryDisabler | None) -> None:
    await hass.config_entries.async_set_disabled_by(ENTRY_ID, by)
    await hass.async_block_till_done(wait_background_tasks=True)


OPEN_B = "\n".join(
    f"- Rules and policies > NAT rules: {name} ({SERVER_B})" for name in (B1_FORWARD, B1_LOOPBACK)
)


# ── Deleted ──────────────────────────────────────────────────────────────────


async def test_deleting_names_the_server_left_open(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await _setup(hass)
    await _open_b(hass)
    await _delete(hass)
    assert _status(xml_api, B1_FORWARD) == "Enable"
    found = _notices(hass)
    assert set(found) == {"left_open"}
    assert set(found["left_open"].split("\n")) == set(OPEN_B.split("\n"))


async def test_the_notice_comes_back_after_a_restart(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await _setup(hass)
    await _open_b(hass)
    await _delete(hass)
    issues = ir.async_get(hass)
    for issue in list(issues.issues.values()):
        issues.async_delete(issue.domain, issue.issue_id)
    hass.data.pop(setup_journal._JOURNAL)  # noqa: SLF001
    await setup_journal.async_raise_leftovers(hass)
    assert set(_notices(hass)) == {"left_open"}


async def test_deleting_names_the_blocked_child(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    await _tap(hass, KIDS, False)
    await _delete(hass)
    assert _sources(xml_api) == ["Kids Devices"]
    assert _notices(hass) == {"left_blocked": f"{RULE_LINE} (Kids Devices)"}


async def test_deleting_names_the_child_allowed_for_a_while(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    await setup_entry(hass, _entry())
    await _tap(hass, KIDS, False)
    await hass.services.async_call(DOMAIN, "set_internet_access", {
        ATTR_ENTITY_ID: KIDS, "allowed": True, "duration": "00:30:00",
    }, blocking=True)
    await hass.async_block_till_done(wait_background_tasks=True)
    await _delete(hass)
    assert _notices(hass) == {"left_allowed": f"{RULE_LINE} (Kids Devices)"}


async def test_nothing_left_nothing_said(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """Open without a timer, closed again, or a child allowed: that is as
    somebody wanted it."""
    _add_rule(xml_api)
    await setup_entry(hass, _entry(**NAT))
    await _switch(hass, _id(hass, SWITCH_DOMAIN, "natsrv_", SERVER_A), True)
    await _open_b(hass)
    await _switch(hass, _id(hass, SWITCH_DOMAIN, "natsrv_", SERVER_B), False)
    await _tap(hass, KIDS, False)
    await _tap(hass, KIDS, True)
    await _delete(hass)
    assert _status(xml_api, A1_FORWARD) == "Enable"
    assert _notices(hass) == {}


# ── A reload is no end ───────────────────────────────────────────────────────


async def test_a_reload_says_nothing(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    await _setup(hass)
    await _open_b(hass)
    assert await hass.config_entries.async_reload(ENTRY_ID)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _notices(hass) == {}
    await _later(hass, freezer, 61)
    assert _status(xml_api, B1_FORWARD) == "Disable"
    await _delete(hass)
    assert _notices(hass) == {}


async def test_deleted_while_the_firewall_is_unreachable(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Reloaded, but nothing was read since: the timer is still owed."""
    await _setup(hass)
    await _open_b(hass)
    xml_api.broken_tags.add("NATRule")
    assert await hass.config_entries.async_reload(ENTRY_ID)
    await hass.async_block_till_done(wait_background_tasks=True)
    await _delete(hass)
    assert set(_notices(hass)) == {"left_open"}


# ── Disabled ─────────────────────────────────────────────────────────────────


async def test_disabling_says_it_until_it_runs_again(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    await _setup(hass)
    await _open_b(hass)
    await _disable(hass, ConfigEntryDisabler.USER)
    assert set(_notices(hass)) == {"left_open"}
    await _later(hass, freezer, 61)
    assert _status(xml_api, B1_FORWARD) == "Enable"
    await _disable(hass, None)
    assert _notices(hass) == {}
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _status(xml_api, B1_FORWARD) == "Disable"


async def test_disabled_then_deleted_is_said_once(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await _setup(hass)
    await _open_b(hass)
    await _disable(hass, ConfigEntryDisabler.USER)
    await _delete(hass)
    assert set(_notices(hass)) == {"left_open"}


# ── "Remove the integration and its account" ─────────────────────────────────


@pytest.mark.usefixtures("full_admin", "no_waiting")
@pytest.mark.parametrize("late", [False, True])
async def test_the_page_refuses_while_a_server_is_open(
    hass: HomeAssistant, xml_api: FakeSophosApi, late: bool
) -> None:
    """Before the password, and again if somebody opens it meanwhile."""
    await _own_account(
        hass, xml_api, areas={**READS, "Firewall": "Read-Write"}, functions=("rules",),
        write_access=True, **NAT,
    )
    result: Any = None
    if late:
        result = await _open(hass, hass.config_entries.async_get_entry(ENTRY_ID), "remove_account")
        assert not result["errors"]
    await _open_b(hass)
    if late:
        result = await next_page(hass, result, ADMIN)
    else:
        result = await _open(hass, hass.config_entries.async_get_entry(ENTRY_ID), "remove_account")
    assert result["step_id"] == "remove_account"
    assert result["errors"] == {"base": "port_forward_timer_running"}
    assert result["description_placeholders"]["names"] == SERVER_B
    assert hass.config_entries.async_get_entry(ENTRY_ID) is not None
    assert [r["Name"] for r in xml_api.records["User"]].count("homeassistant") == 1
    await _switch(hass, _id(hass, SWITCH_DOMAIN, "natsrv_", SERVER_B), False)
    result = await next_page(hass, result, ADMIN)
    assert result["reason"] == "account_removed"
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.config_entries.async_get_entry(ENTRY_ID) is None
    assert _notices(hass) == {}


@pytest.mark.usefixtures("full_admin", "no_waiting")
async def test_the_page_refuses_while_a_child_is_blocked(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    entry = await _own_account(
        hass, xml_api, areas={**READS, "Firewall": "Read-Write"}, functions=("rules",),
        write_access=True, poll_xml_mac_hosts=True, parental_rule=RULE,
        parental_devices=["Kids Devices"],
    )
    await _tap(hass, KIDS, False)
    result = await _open(hass, entry, "remove_account")
    assert result["errors"] == {"base": "parental_still_blocked"}
    assert result["description_placeholders"]["names"] == "Kids Devices"
    await close(hass, result)
