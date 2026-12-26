"""Setup with a full administrator: Home Assistant creates its own account (#233)."""
from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import Any
from unittest.mock import patch

import pytest
from homeassistant.config_entries import SOURCE_USER, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import async_fire_time_changed

from custom_components.sophos_firewall import setup_flow
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.rights import WriteFunction, may_change
from custom_components.sophos_firewall.setup_flow import own_ipv4

from .conftest import KEYS
from .fake_snmp import FakeSnmpAgent
from .fake_sophos import HOST, PASSWORD, USERNAME, FakeSophosApi
from .setup_pages import ALL, HERE, close, login, names, next_page, scope, through_progress

pytestmark = pytest.mark.usefixtures("full_admin", "no_waiting")


def test_own_address() -> None:
    """The address the route to the firewall starts at; none without a route."""
    with patch.object(setup_flow.socket, "socket") as sock:
        used = sock.return_value.__enter__.return_value
        used.getsockname.return_value = (HERE, 40000)
        assert own_ipv4("fw.example", 4444) == HERE
        used.connect.side_effect = OSError
        assert own_ipv4("fw.example", 4444) is None


# ── The way everything is made for ───────────────────────────────────────────


async def test_creates_the_account_and_forgets_the_administrator(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    result = await login(hass)
    assert result["step_id"] == "scope"
    assert result["description_placeholders"] == {
        "account": "homeassistant", "profile": "Home Assistant",
        "snmp_user": "homeassistant", "zone": "LAN", "old_account": "–",
    }
    assert not [op for op, _tag in xml_api.requests if op != "get"]  # nothing before the go
    result = await next_page(hass, result, scope())
    assert result["step_id"] == "done"
    assert KEYS not in str(result)  # generated passwords are never shown
    result = await next_page(hass, result, {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "MyFirewall"
    assert result["description"] == "own_account"

    entry = result["result"]
    assert entry.data["username"] == "homeassistant"
    assert entry.data["firewall_name"] == "MyFirewall"
    assert entry.data["account"] == {
        "account_name": "homeassistant", "account_profile": "Home Assistant",
        "account_snmp_user": "homeassistant", "functions": [],
    }
    assert PASSWORD not in str({**entry.data, **entry.options})
    assert USERNAME not in entry.data.values()
    assert entry.options["snmp_enabled"]
    assert entry.options["snmp_protocol"] == "v3"
    assert not entry.options["write_access"]
    # It runs with the new account, SNMP included.
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.state is ConfigEntryState.LOADED
    assert entry.runtime_data.xml.last_update_success
    assert not [
        issue for issue in ir.async_get(hass).issues.values()
        if not (issue.translation_key or "").startswith("license_")
    ]


async def test_only_the_chosen_functions(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    chosen = {**dict.fromkeys(ALL, False), "rules": True}
    result = await next_page(
        hass, await login(hass), scope(mode="switch", details=chosen)
    )
    result = await next_page(hass, result, {})
    entry = result["result"]
    assert entry.options["write_access"]
    assert entry.data["account"]["functions"] == ["rules"]
    assert may_change(entry, WriteFunction.RULES)
    assert not may_change(entry, WriteFunction.WEB_FILTER)
    await hass.async_block_till_done(wait_background_tasks=True)
    switches = hass.states.async_entity_ids("switch")
    assert switches
    assert not [name for name in switches if "web_filter" in name]
    # A child's list needs the right for objects: said before it is filled in.
    result = await hass.config_entries.options.async_init(entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "parental_control"}
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "parental_new_rule"}
    )
    assert not result["errors"]
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "parental_rule": "Block"}
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    result = await hass.config_entries.options.async_init(entry.entry_id)
    for step in ("parental_control", "parental_new_list"):
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {"next_step_id": step}
        )
    assert result["errors"] == {"base": "parental_create_not_allowed"}
    assert result["description_placeholders"]["area"] == "Objects"


async def test_view_only_ignores_the_functions(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    result = await next_page(hass, await login(hass), scope())
    await next_page(hass, result, {})
    profile = next(
        p for p in xml_api.records["AdministrationProfile"] if p["Name"] == "Home Assistant"
    )
    assert "Read-Write" not in str(profile)


async def test_taken_names_get_a_number(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.records["User"].append({"Name": "homeassistant", "Username": "homeassistant"})
    result = await login(hass)
    assert result["description_placeholders"]["account"] == "homeassistant-2"
    await close(hass, result)


# ── The other ways ───────────────────────────────────────────────────────────


async def test_without_snmp(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    result = await next_page(hass, await login(hass), scope(way="no_snmp"))
    assert result["step_id"] == "done"
    result = await next_page(hass, result, {})
    assert not result["result"].options["snmp_enabled"]
    assert result["result"].data["account"]["account_snmp_user"] is None
    assert names(xml_api)["SNMPv3User"] == ["nagios"]


async def test_go_on_with_the_administrator(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    before = names(xml_api)
    result = await next_page(hass, await login(hass), scope(way="admin"))
    assert result["step_id"] == "snmp"
    result = await next_page(hass, result, {"next_step_id": "no_snmp"})
    assert result["result"].data["username"] == USERNAME
    assert "account" not in result["result"].data
    assert names(xml_api) == before


async def test_an_account_of_the_user(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    xml_api.records["AdministrationProfile"].append({"Name": "Mine"})
    xml_api.records["User"].append(
        {"Name": "mine", "Username": "mine", "Password": "own-pass1", "Profile": "Mine"}
    )
    result = await next_page(hass, await login(hass), scope(way="own_account"))
    assert result["step_id"] == "own_account"
    result = await next_page(hass, result, {"username": "mine", "password": "wrong"})
    assert result["errors"] == {"base": "invalid_auth"}
    result = await next_page(hass, result, {"username": "mine", "password": "own-pass1"})
    assert result["step_id"] == "snmp"
    result = await next_page(hass, result, {"next_step_id": "no_snmp"})
    assert result["result"].data["username"] == "mine"


# ── What can go wrong ────────────────────────────────────────────────────────


async def test_address_must_be_ipv4(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    result = await next_page(hass, await login(hass), scope(details={"address": "fd00::1"}))
    assert result["step_id"] == "scope"
    assert result["errors"] == {"base": "address_needed"}
    await close(hass, result)


async def test_refused_account_is_taken_back(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    before = names(xml_api)
    xml_api.reject_sets = {"User"}
    result = await next_page(hass, await login(hass), scope())
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "refused"
    assert names(xml_api) == before
    assert not ir.async_get(hass).issues
    xml_api.reject_sets = set()
    result = await next_page(hass, result, {"next_step_id": "look_again"})
    assert result["step_id"] == "scope"
    await close(hass, result)


async def test_what_cannot_be_taken_back_is_named(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.reject_sets = {"User"}
    xml_api.reject_removes = {"AdministrationProfile"}
    result = await next_page(hass, await login(hass), scope())
    assert result["step_id"] == "refused"
    [issue] = ir.async_get(hass).issues.values()
    assert issue.translation_key == "setup_leftover"
    # Home Assistant adds the issues to every diagnostics download.
    assert HOST not in str(issue.to_json())
    assert issue.translation_placeholders == {
        "host": HOST, "objects": "- AdministrationProfile: Home Assistant",
    }
    await close(hass, result)


async def test_firewall_sees_another_address(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    before = names(xml_api)
    xml_api.client_address = "198.51.100.7"
    result = await next_page(hass, await login(hass), scope())
    assert result["step_id"] == "refused_login"
    assert result["description_placeholders"] == {"address": HERE}
    assert names(xml_api) == before
    result = await next_page(hass, result, {"next_step_id": "look_again"})
    result = await next_page(
        hass, result, scope(way="no_snmp", details={"address": "198.51.100.7"})
    )
    assert result["step_id"] == "done"
    await close(hass, result)


async def test_name_taken_since_the_preview(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The preview comes again with the next free name; the other's stays."""
    result = await login(hass)
    xml_api.records["User"].append({"Name": "homeassistant", "Username": "homeassistant"})
    result = await next_page(hass, result, scope())
    assert result["step_id"] == "scope"
    assert result["description_placeholders"]["account"] == "homeassistant-2"
    assert "homeassistant" in names(xml_api)["User"]
    await close(hass, result)


async def test_firewall_stops_answering_while_looking(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.broken_gets = {"AdministrationProfile"}
    result = await login(hass)
    assert result["step_id"] == "user"
    assert result["errors"] == {"base": "cannot_connect"}


async def test_snmp_silent_then_finished_without(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A good account is not thrown away because SNMP is silent."""
    async def silent(*_: str) -> None:
        raise TimeoutError

    monkeypatch.setattr(setup_flow.SetupWork, "_ask_snmp", silent)
    result = await next_page(hass, await login(hass), scope(allow_zone=False))
    assert result["step_id"] == "snmp_missing"
    result = await next_page(hass, result, {"next": "retry", "zone": "LAN"})
    zone = next(z for z in xml_api.records["Zone"] if z["Name"] == "LAN")
    assert zone["ApplianceAccess"]["OtherServices"]["SNMP"] == "Enable"
    assert result["step_id"] == "snmp_missing"
    result = await next_page(hass, result, {"next": "finish", "zone": "none"})
    assert result["step_id"] == "done"
    result = await next_page(hass, result, {})
    options = result["result"].options
    assert not options["snmp_enabled"]
    assert options["snmp_v3_user"] == "homeassistant"  # can be turned on later


async def test_missing_right_is_named(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    result = await login(hass)
    xml_api.fail_tags["WebFilterPolicy"] = "599"
    result = await next_page(hass, result, scope(way="no_snmp"))
    assert result["step_id"] == "done_rights"
    assert "Web & content filter" in result["description_placeholders"]["areas"]
    result = await next_page(hass, result, {})
    assert result["type"] is FlowResultType.CREATE_ENTRY


# ── The dialog is closed ─────────────────────────────────────────────────────


async def test_closing_on_the_last_page_takes_everything_back(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    before = names(xml_api)
    result = await next_page(hass, await login(hass), scope())
    assert names(xml_api) != before
    await close(hass, result)
    assert names(xml_api) == before
    assert xml_api.records["SNMPAgentConfiguration"][0]["EnableAgent"] != "true"


async def test_closing_during_a_write_waits_for_it(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The write under way is not cut off, and what it made goes again."""
    before = names(xml_api)
    result = await login(hass)
    xml_api.delay = 0.05
    result = await hass.config_entries.flow.async_configure(result["flow_id"], scope())
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    while ("set", "AdministrationProfile") not in xml_api.requests and xml_api.in_flight < 2:
        await asyncio.sleep(0.01)
    await close(hass, result)
    assert names(xml_api) == before
    assert xml_api.dropped == 0
    assert xml_api.peak_in_flight == 1


async def test_forgotten_dialog(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    before = names(xml_api)
    result = await next_page(hass, await login(hass), scope(way="no_snmp"))
    assert names(xml_api) != before
    async_fire_time_changed(
        hass, dt_util.utcnow() + timedelta(seconds=setup_flow.FORGOTTEN_AFTER + 1)
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    assert names(xml_api) == before
    result = await next_page(hass, result, {})
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "setup_expired"
