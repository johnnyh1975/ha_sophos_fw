"""A server that Home Assistant could not close when its time was up (#67).

Second independent review of 1.6.0: only a line in the log said so.
"""
from __future__ import annotations

import pytest
from freezegun.api import FrozenDateTimeFactory
from homeassistant.components.select import DOMAIN as SELECT_DOMAIN
from homeassistant.components.switch import DOMAIN as SWITCH_DOMAIN
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir

from custom_components.sophos_firewall import setup_flow
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.switch import END_RETRY_INTERVAL

from .conftest import ENTRY_ID
from .fake_sophos import HOST, FakeSophosApi
from .setup_pages import STRINGS, default, next_page
from .test_account_flow import ADMIN, _open, _own_account, _scope
from .test_account_rights import READS
from .test_port_forward_switch import (
    A1_FORWARD,
    B1_FORWARD,
    SERVER_A,
    SERVER_B,
    _poll,
    _set_status,
    _status,
    _switch,
)
from .test_port_forward_timer import _id, _later, _select, _setup

ISSUE = f"port_forward_overdue_{ENTRY_ID}"


def _issue(hass: HomeAssistant) -> ir.IssueEntry | None:
    return ir.async_get(hass).async_get_issue(DOMAIN, ISSUE)


async def _overdue(
    hass: HomeAssistant, api: FakeSophosApi, freezer: FrozenDateTimeFactory, code: str = "599"
) -> None:
    """Opened for an hour, which is over; the firewall refuses to close."""
    await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_1h")
    assert _issue(hass) is None
    api.set_codes["NATRule"] = code
    await _later(hass, freezer, 61)


async def test_a_notice_names_the_server(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    await _setup(hass)
    await _overdue(hass, xml_api, freezer)
    assert _status(xml_api, B1_FORWARD) == "Enable"
    issue = _issue(hass)
    assert issue is not None
    assert issue.severity is ir.IssueSeverity.ERROR
    assert not issue.is_persistent
    assert issue.translation_placeholders is not None
    assert issue.translation_placeholders["servers"] == f"- {SERVER_B}"
    assert "599" in issue.translation_placeholders["error"]
    # Code 599: the account may not, so the text says where to give it the right.
    assert issue.translation_key == "port_forward_overdue_not_allowed"
    text = STRINGS["issues"][issue.translation_key]
    assert "{error}" not in text["description"]
    text["title"].format(**issue.translation_placeholders)
    assert SERVER_B in text["description"].format(**issue.translation_placeholders)


@pytest.mark.usefixtures("full_admin", "no_waiting")
async def test_reconfigure_helps_an_account_home_assistant_made(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Its right was taken away on the firewall (Tim's test on an XGS, #328).
    The notice says to go through the pages with the right still ticked; that
    gives it back, and the server is closed."""
    entry = await _own_account(
        hass, xml_api, functions=("rules",), areas={**READS, "Firewall": "Read-Write"},
        write_access=True, poll_xml_nat_rules=True,
    )
    await _overdue(hass, xml_api, freezer)
    issue = _issue(hass)
    assert issue is not None
    assert issue.translation_key == "port_forward_overdue_not_allowed_ha_account"
    profiles = xml_api.records["AdministrationProfile"]
    [profile] = [r for r in profiles if r["Name"] == "Home Assistant"]
    profile["Firewall"] = "Read-Only"

    # The clock stands still here, so a real wait would never end.
    monkeypatch.setattr(setup_flow, "ENTRY_SAVED_AFTER", 0)
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    details = next(v for k, v in result["data_schema"].schema.items() if k == "details")
    assert {str(k) for k in details.schema.schema if default(k) is True} == {"rules"}
    off = {key: False for key in ("backup", "objects", "vpn", "web_filter", "wireless")}
    result = await next_page(hass, result, _scope(mode="switch", details=off))
    assert not result.get("errors")
    del xml_api.set_codes["NATRule"]  # the fake does not tie writes to the profile
    await next_page(hass, result, {})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert "Read-Write" in [
        r.get("Firewall") for r in xml_api.records["AdministrationProfile"]
        if r["Name"].startswith("Home Assistant")
    ]
    # Changing what it may do reloads the integration, which tries at once.
    assert _status(xml_api, B1_FORWARD) == "Disable"
    assert _issue(hass) is None


async def test_another_answer_is_shown(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """Not a missing right: then the answer is all there is to go by."""
    await _setup(hass)
    await _overdue(hass, xml_api, freezer, code="500")
    issue = _issue(hass)
    assert issue is not None and issue.translation_placeholders is not None
    assert issue.translation_key == "port_forward_overdue"
    text = STRINGS["issues"]["port_forward_overdue"]["description"]
    assert "code 500" in text.format(**issue.translation_placeholders)


async def test_it_goes_once_the_server_is_closed(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """By the next try, which follows the first poll after the pause."""
    await _setup(hass)
    await _overdue(hass, xml_api, freezer)
    freezer.tick(END_RETRY_INTERVAL)
    await _poll(hass)
    assert _issue(hass) is not None  # tried again, refused again
    del xml_api.set_codes["NATRule"]
    freezer.tick(END_RETRY_INTERVAL)
    await _poll(hass)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _status(xml_api, B1_FORWARD) == "Disable"
    assert _issue(hass) is None


async def test_it_goes_when_closed_on_the_firewall(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    await _setup(hass)
    await _overdue(hass, xml_api, freezer)
    for rule in xml_api.records["NATRule"]:
        if SERVER_B in rule["Name"] or "SERVER_B1" in rule["Name"]:
            _set_status(xml_api, rule["Name"], "Disable")
    await _poll(hass)
    assert _issue(hass) is None


async def test_it_goes_when_somebody_opens_the_server_for_good(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """A tap ends the timer: then it is open on purpose."""
    await _setup(hass)
    await _overdue(hass, xml_api, freezer)
    del xml_api.set_codes["NATRule"]
    await _switch(hass, _id(hass, SWITCH_DOMAIN, "natsrv_", SERVER_B), True)
    await _poll(hass)
    assert _issue(hass) is None
    assert _status(xml_api, B1_FORWARD) == "Enable"


async def test_a_reload_keeps_it(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """The timer goes on from the restore data and is refused again."""
    await _setup(hass)
    await _overdue(hass, xml_api, freezer)
    actions: list[str] = []
    hass.bus.async_listen(
        ir.EVENT_REPAIRS_ISSUE_REGISTRY_UPDATED,
        lambda event: actions.append(event.data["action"])
        if event.data["issue_id"] == ISSUE else None,
    )
    assert await hass.config_entries.async_reload(ENTRY_ID)
    await hass.async_block_till_done(wait_background_tasks=True)
    freezer.tick(60)
    await _poll(hass)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _issue(hass) is not None
    # Not taken back in between, before the switch has tried again (Tim's
    # review of #328).
    assert "remove" not in actions


async def test_an_account_that_only_reads(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """A server that is open already takes a timer without a write, so the
    missing right shows only when the time is up (reproduced in the review)."""
    await _setup(hass)
    xml_api.set_codes["NATRule"] = "599"
    await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_A), "open_1h")
    await _later(hass, freezer, 61)
    assert _status(xml_api, A1_FORWARD) == "Enable"
    issue = _issue(hass)
    assert issue is not None and issue.translation_placeholders is not None
    assert issue.translation_placeholders["servers"] == f"- {SERVER_A}"
    assert issue.translation_placeholders["host"] == HOST


async def test_it_goes_after_a_reload_without_the_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """Without the switch nobody tries to close the server any more, and the
    notice, which says so, does not stay."""
    await _setup(hass)
    await _overdue(hass, xml_api, freezer)
    er.async_get(hass).async_update_entity(
        _id(hass, SWITCH_DOMAIN, "natsrv_", SERVER_B),
        disabled_by=er.RegistryEntryDisabler.USER,
    )
    assert await hass.config_entries.async_reload(ENTRY_ID)
    await hass.async_block_till_done(wait_background_tasks=True)
    freezer.tick(60)
    await _poll(hass)
    assert _issue(hass) is None
