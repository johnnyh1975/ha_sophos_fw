"""Setup with a full administrator: Home Assistant creates its own account (#233)."""
from __future__ import annotations

import asyncio
import json
import re
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from homeassistant.config_entries import SOURCE_USER, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType, section
from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import async_fire_time_changed

from custom_components.sophos_firewall import provisioning, setup_flow, sophos_client
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.rights import WriteFunction, may_change
from custom_components.sophos_firewall.setup_flow import own_ipv4

from .conftest import CONNECTION
from .fake_snmp import FakeSnmpAgent
from .fake_sophos import HOST, PASSWORD, USERNAME, FakeSophosApi

HERE = "192.0.2.10"
MADE = ("User", "AdministrationProfile", "SNMPv3User")
ALL = {function.value: True for function in WriteFunction}
KEYS = "generated-pass1"
STRINGS = json.loads(
    (Path(__file__).parent.parent / "custom_components/sophos_firewall/strings.json").read_text()
)


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(provisioning, "LOGIN_RETRY_AFTER", 0)
    monkeypatch.setattr(provisioning, "SNMP_RETRY_EVERY", 0)
    monkeypatch.setattr(provisioning, "SNMP_ANSWER_WITHIN", 0)
    monkeypatch.setattr(sophos_client, "WRITE_READBACK_INTERVAL", 0)
    monkeypatch.setattr(provisioning, "new_password", lambda: KEYS)
    monkeypatch.setattr(provisioning, "new_snmp_password", lambda: KEYS)


@pytest.fixture
def agent(
    snmp_agent: FakeSnmpAgent, snmp_waits_for_answers: None, xml_api: FakeSophosApi
) -> FakeSnmpAgent:
    """An agent that knows the user the setup creates."""
    snmp_agent.add_v3_user("homeassistant", "sha256", KEYS, "aes", KEYS)
    return snmp_agent


def test_own_address() -> None:
    """The address the route to the firewall starts at; none without a route."""
    with patch.object(setup_flow.socket, "socket") as sock:
        used = sock.return_value.__enter__.return_value
        used.getsockname.return_value = (HERE, 40000)
        assert own_ipv4("fw.example", 4444) == HERE
        used.connect.side_effect = OSError
        assert own_ipv4("fw.example", 4444) is None


def _names(api: FakeSophosApi) -> dict[str, list[str]]:
    return {tag: [rec["Name"] for rec in api.records[tag]] for tag in MADE}


def _scope(**changes: Any) -> dict[str, Any]:
    """What the form sends, with the zone's tick set."""
    details = {**ALL, "address": HERE}
    way = changes.pop("way", "create")
    details.update(changes.pop("details", {}))
    return {"mode": "view", "allow_zone": True, "details": details,
            "other_ways": {"way": way}, **changes}


def _check_texts(result: Any) -> None:
    """Every page has its texts, every field a label, every placeholder a value."""
    config = STRINGS["config"]
    if result["type"] is FlowResultType.SHOW_PROGRESS:
        assert result["progress_action"] in config["progress"]
    if result["type"] is FlowResultType.ABORT:
        assert result["reason"] in config["abort"]
    if result["type"] not in (FlowResultType.FORM, FlowResultType.MENU):
        return
    texts = config["step"][result["step_id"]]
    assert texts["title"]
    used = set(re.findall(r"{(\w+)}", json.dumps(texts)))
    assert used <= set(result["description_placeholders"] or ())
    assert set(result.get("menu_options") or ()) == set(texts.get("menu_options", ()))
    assert set((result.get("errors") or {}).values()) <= set(config["error"])
    if result["type"] is FlowResultType.MENU:
        return
    schema = result["data_schema"]
    for key, value in (schema.schema if schema else {}).items():
        if isinstance(value, section):
            labels = texts["sections"][str(key)]
            assert labels["name"]
            assert {str(field) for field in value.schema.schema} == set(labels["data"])
        else:
            assert texts["data"][str(key)]


async def _next(hass: HomeAssistant, result: Any, data: dict[str, Any] | None = None) -> Any:
    """Submit, then wait through the pages with progress."""
    result = await hass.config_entries.flow.async_configure(result["flow_id"], data)
    return await _through_progress(hass, result)


async def _through_progress(hass: HomeAssistant, result: Any) -> Any:
    _check_texts(result)
    while result["type"] in (FlowResultType.SHOW_PROGRESS, FlowResultType.SHOW_PROGRESS_DONE):
        await hass.async_block_till_done(wait_background_tasks=True)
        result = await hass.config_entries.flow.async_configure(result["flow_id"])
        _check_texts(result)
    return result


async def _login(hass: HomeAssistant, **changes: Any) -> Any:
    """Up to the page after the login."""
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    result = await _next(hass, result, {**CONNECTION, **changes})
    assert result["step_id"] == "certificate"
    return await _next(hass, result, {})


async def _close(hass: HomeAssistant, result: Any) -> None:
    hass.config_entries.flow.async_abort(result["flow_id"])
    await hass.async_block_till_done(wait_background_tasks=True)


# ── The way everything is made for ───────────────────────────────────────────


async def test_creates_the_account_and_forgets_the_administrator(
    hass: HomeAssistant, xml_api: FakeSophosApi, agent: FakeSnmpAgent
) -> None:
    result = await _login(hass)
    assert result["step_id"] == "scope"
    assert result["description_placeholders"] == {
        "account": "homeassistant", "profile": "Home Assistant",
        "snmp_user": "homeassistant", "zone": "LAN",
    }
    assert not [op for op, _tag in xml_api.requests if op != "get"]  # nothing before the go
    result = await _next(hass, result, _scope())
    assert result["step_id"] == "done"
    assert KEYS not in str(result)  # generated passwords are never shown
    result = await _next(hass, result, {})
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
    hass: HomeAssistant, xml_api: FakeSophosApi, agent: FakeSnmpAgent
) -> None:
    chosen = {**dict.fromkeys(ALL, False), "rules": True}
    result = await _next(
        hass, await _login(hass), _scope(mode="switch", details=chosen)
    )
    result = await _next(hass, result, {})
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
    hass: HomeAssistant, xml_api: FakeSophosApi, agent: FakeSnmpAgent
) -> None:
    result = await _next(hass, await _login(hass), _scope())
    await _next(hass, result, {})
    profile = next(
        p for p in xml_api.records["AdministrationProfile"] if p["Name"] == "Home Assistant"
    )
    assert "Read-Write" not in str(profile)


async def test_taken_names_get_a_number(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.records["User"].append({"Name": "homeassistant", "Username": "homeassistant"})
    result = await _login(hass)
    assert result["description_placeholders"]["account"] == "homeassistant-2"
    await _close(hass, result)


# ── The other ways ───────────────────────────────────────────────────────────


async def test_without_snmp(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    result = await _next(hass, await _login(hass), _scope(way="no_snmp"))
    assert result["step_id"] == "done"
    result = await _next(hass, result, {})
    assert not result["result"].options["snmp_enabled"]
    assert result["result"].data["account"]["account_snmp_user"] is None
    assert _names(xml_api)["SNMPv3User"] == ["nagios"]


async def test_go_on_with_the_administrator(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    before = _names(xml_api)
    result = await _next(hass, await _login(hass), _scope(way="admin"))
    assert result["step_id"] == "snmp"
    result = await _next(hass, result, {"next_step_id": "no_snmp"})
    assert result["result"].data["username"] == USERNAME
    assert "account" not in result["result"].data
    assert _names(xml_api) == before


async def test_an_account_of_the_user(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    xml_api.records["AdministrationProfile"].append({"Name": "Mine"})
    xml_api.records["User"].append(
        {"Name": "mine", "Username": "mine", "Password": "own-pass1", "Profile": "Mine"}
    )
    result = await _next(hass, await _login(hass), _scope(way="own_account"))
    assert result["step_id"] == "own_account"
    result = await _next(hass, result, {"username": "mine", "password": "wrong"})
    assert result["errors"] == {"base": "invalid_auth"}
    result = await _next(hass, result, {"username": "mine", "password": "own-pass1"})
    assert result["step_id"] == "snmp"
    result = await _next(hass, result, {"next_step_id": "no_snmp"})
    assert result["result"].data["username"] == "mine"


# ── What can go wrong ────────────────────────────────────────────────────────


async def test_address_must_be_ipv4(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    result = await _next(hass, await _login(hass), _scope(details={"address": "fd00::1"}))
    assert result["step_id"] == "scope"
    assert result["errors"] == {"base": "address_needed"}
    await _close(hass, result)


async def test_refused_account_is_taken_back(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    before = _names(xml_api)
    xml_api.reject_sets = {"User"}
    result = await _next(hass, await _login(hass), _scope())
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "refused"
    assert _names(xml_api) == before
    assert not ir.async_get(hass).issues
    xml_api.reject_sets = set()
    result = await _next(hass, result, {"next_step_id": "look_again"})
    assert result["step_id"] == "scope"
    await _close(hass, result)


async def test_what_cannot_be_taken_back_is_named(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.reject_sets = {"User"}
    xml_api.reject_removes = {"AdministrationProfile"}
    result = await _next(hass, await _login(hass), _scope())
    assert result["step_id"] == "refused"
    [issue] = ir.async_get(hass).issues.values()
    assert issue.translation_key == "setup_leftover"
    # Home Assistant adds the issues to every diagnostics download.
    assert HOST not in str(issue.to_json())
    assert issue.translation_placeholders == {
        "host": HOST, "objects": "- AdministrationProfile: Home Assistant",
    }
    await _close(hass, result)


async def test_firewall_sees_another_address(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    before = _names(xml_api)
    xml_api.client_address = "198.51.100.7"
    result = await _next(hass, await _login(hass), _scope())
    assert result["step_id"] == "refused_login"
    assert result["description_placeholders"] == {"address": HERE}
    assert _names(xml_api) == before
    result = await _next(hass, result, {"next_step_id": "look_again"})
    result = await _next(
        hass, result, _scope(way="no_snmp", details={"address": "198.51.100.7"})
    )
    assert result["step_id"] == "done"
    await _close(hass, result)


async def test_name_taken_since_the_preview(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The preview comes again with the next free name; the other's stays."""
    result = await _login(hass)
    xml_api.records["User"].append({"Name": "homeassistant", "Username": "homeassistant"})
    result = await _next(hass, result, _scope())
    assert result["step_id"] == "scope"
    assert result["description_placeholders"]["account"] == "homeassistant-2"
    assert "homeassistant" in _names(xml_api)["User"]
    await _close(hass, result)


async def test_firewall_stops_answering_while_looking(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.broken_gets = {"AdministrationProfile"}
    result = await _login(hass)
    assert result["step_id"] == "user"
    assert result["errors"] == {"base": "cannot_connect"}


async def test_snmp_silent_then_finished_without(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A good account is not thrown away because SNMP is silent."""
    async def silent(*_: str) -> None:
        raise TimeoutError

    monkeypatch.setattr(setup_flow.SetupWork, "_ask_snmp", silent)
    result = await _next(hass, await _login(hass), _scope(allow_zone=False))
    assert result["step_id"] == "snmp_missing"
    result = await _next(hass, result, {"next": "retry", "zone": "LAN"})
    zone = next(z for z in xml_api.records["Zone"] if z["Name"] == "LAN")
    assert zone["ApplianceAccess"]["OtherServices"]["SNMP"] == "Enable"
    assert result["step_id"] == "snmp_missing"
    result = await _next(hass, result, {"next": "finish", "zone": "none"})
    assert result["step_id"] == "done"
    result = await _next(hass, result, {})
    options = result["result"].options
    assert not options["snmp_enabled"]
    assert options["snmp_v3_user"] == "homeassistant"  # can be turned on later


async def test_missing_right_is_named(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    result = await _login(hass)
    xml_api.fail_tags["WebFilterPolicy"] = "599"
    result = await _next(hass, result, _scope(way="no_snmp"))
    assert result["step_id"] == "done_rights"
    assert "Web & content filter" in result["description_placeholders"]["areas"]
    result = await _next(hass, result, {})
    assert result["type"] is FlowResultType.CREATE_ENTRY


# ── The dialog is closed ─────────────────────────────────────────────────────


async def test_closing_on_the_last_page_takes_everything_back(
    hass: HomeAssistant, xml_api: FakeSophosApi, agent: FakeSnmpAgent
) -> None:
    before = _names(xml_api)
    result = await _next(hass, await _login(hass), _scope())
    assert _names(xml_api) != before
    await _close(hass, result)
    assert _names(xml_api) == before
    assert xml_api.records["SNMPAgentConfiguration"][0]["EnableAgent"] != "true"


async def test_closing_during_a_write_waits_for_it(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The write under way is not cut off, and what it made goes again."""
    before = _names(xml_api)
    result = await _login(hass)
    xml_api.delay = 0.05
    result = await hass.config_entries.flow.async_configure(result["flow_id"], _scope())
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    while ("set", "AdministrationProfile") not in xml_api.requests and xml_api.in_flight < 2:
        await asyncio.sleep(0.01)
    await _close(hass, result)
    assert _names(xml_api) == before
    assert xml_api.dropped == 0
    assert xml_api.peak_in_flight == 1


async def test_forgotten_dialog(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    before = _names(xml_api)
    result = await _next(hass, await _login(hass), _scope(way="no_snmp"))
    assert _names(xml_api) != before
    async_fire_time_changed(
        hass, dt_util.utcnow() + timedelta(seconds=setup_flow.FORGOTTEN_AFTER + 1)
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _names(xml_api) == before
    result = await _next(hass, result, {})
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "setup_expired"
