"""Setup with a full administrator: Home Assistant creates its own account (#233)."""
from __future__ import annotations

import asyncio
import contextlib
from datetime import timedelta
from typing import Any
from unittest.mock import patch

import pytest
from homeassistant.config_entries import SOURCE_USER, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir
from homeassistant.setup import async_setup_component
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import async_fire_time_changed
from pytest_homeassistant_custom_component.typing import ClientSessionGenerator

from custom_components.sophos_firewall import setup_flow, setup_journal
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.rights import WriteFunction, may_change
from custom_components.sophos_firewall.setup_flow import own_ipv4

from .conftest import CONNECTION, KEYS
from .fake_snmp import FakeSnmpAgent
from .fake_sophos import HOST, PASSWORD, USERNAME, FakeSophosApi
from .setup_pages import (
    ALL,
    HERE,
    close,
    close_during,
    default,
    first_page,
    login,
    names,
    next_page,
    scope,
    to_snmp,
    pick,
)

def leftovers(hass: HomeAssistant) -> list[ir.IssueEntry]:
    return [
        issue for issue in ir.async_get(hass).issues.values()
        if (issue.translation_key or "").endswith("_leftover")
    ]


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
        "snmp_user": "homeassistant", "snmp_filled": "–",
        "old_account": "–", "old_profile": "–",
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
        "snmp_rule": "Home Assistant SNMP", "snmp_host": "Home Assistant",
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
    assert result["step_id"] == "parental_needs_rights"
    assert result["description_placeholders"] == {"functions": "- IP host groups and MAC lists"}


async def test_starting_a_backup_takes_a_tick_of_its_own(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Nobody needs it to watch or switch the firewall (review of #251)."""
    result = await login(hass)
    details = next(v for k, v in result["data_schema"].schema.items() if k == "details")
    ticked = {str(k) for k in details.schema.schema if default(k) is True}
    assert ticked == {"rules", "objects", "web_filter"}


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
    result = await to_snmp(hass, result)
    result = await next_page(hass, result, {"next_step_id": "no_snmp"})
    assert result["result"].data["username"] == USERNAME
    assert "account" not in result["result"].data
    assert names(xml_api) == before


async def test_an_account_of_the_user(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    xml_api.records["AdministrationProfile"].append({
        "Name": "Mine",
        **dict.fromkeys(("Firewall", "Objects", "Network", "WebFilter"), "Read-Only"),
    })
    xml_api.records["User"].append(
        {"Name": "mine", "Username": "mine", "Password": "own-pass1", "Profile": "Mine"}
    )
    result = await next_page(hass, await login(hass), scope(way="own_account"))
    assert result["step_id"] == "own_account"
    result = await next_page(hass, result, {"username": "mine", "password": "wrong"})
    assert result["errors"] == {"base": "invalid_auth"}
    result = await next_page(hass, result, {"username": "mine", "password": "own-pass1"})
    result = await to_snmp(hass, result)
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
    # Another wrong one: the page names what was entered, not what was found.
    result = await next_page(hass, result, {"next_step_id": "look_again"})
    result = await next_page(hass, result, scope(details={"address": "198.51.100.8"}))
    assert result["description_placeholders"] == {"address": "198.51.100.8"}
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


async def test_says_which_snmp_settings_it_fills_in(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    """Before and after: only what is empty (#303, factory XGS)."""
    agent = xml_api.records["SNMPAgentConfiguration"][0]
    agent |= {"Name": "", "ContactPerson": ""}
    filled = "Name `SophosFirewall`, ContactPerson `Unspecified`"
    result = await login(hass)
    assert result["description_placeholders"]["snmp_filled"] == filled
    # Refused: nothing is filled in yet, and the next try still says so.
    xml_api.reject_sets = {"SNMPAgentConfiguration"}
    result = await next_page(hass, result, scope())
    assert result["step_id"] == "snmp_refused"
    xml_api.reject_sets = set()
    result = await pick(hass, result, "snmp_retry")
    assert result["step_id"] == "done"
    assert result["description_placeholders"]["snmp_filled"] == filled
    await close(hass, result)


async def test_no_snmp_setting_named_when_none_was_filled_in(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Refused and finished without SNMP; then with an agent that runs."""
    agent = xml_api.records["SNMPAgentConfiguration"][0]
    agent["Name"] = ""
    xml_api.reject_sets = {"SNMPAgentConfiguration"}
    result = await next_page(hass, await login(hass), scope())
    result = await pick(hass, result, "snmp_finish")
    assert result["step_id"] == "done"
    assert result["description_placeholders"]["snmp_filled"] == "–"
    await close(hass, result)
    agent["EnableAgent"] = "true"  # left alone, whatever its fields say
    result = await login(hass)
    assert result["description_placeholders"]["snmp_filled"] == "–"
    await close(hass, result)


async def test_refused_snmp_agent_does_not_blame_the_zone(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    """#303: no zone to pick, and a retry keeps the rule that was allowed."""
    xml_api.reject_sets = {"SNMPAgentConfiguration"}
    result = await next_page(hass, await login(hass), scope())
    assert result["step_id"] == "snmp_refused"
    assert "SNMPAgentConfiguration" in result["description_placeholders"]["error"]
    assert result["menu_options"] == ["snmp_finish", "snmp_retry"]
    xml_api.reject_sets = set()
    result = await pick(hass, result, "snmp_retry")
    assert result["step_id"] == "done"
    assert xml_api.snmp_open(HERE)
    await close(hass, result)


async def test_no_zone_to_pick_when_ours_allows_snmp(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#303: the others can only be wrong then."""
    async def silent(*_: str) -> None:
        raise TimeoutError

    monkeypatch.setattr(setup_flow.SetupWork, "_ask_snmp", silent)
    zone = next(z for z in xml_api.records["Zone"] if z["Name"] == "LAN")
    zone["ApplianceAccess"] = {"OtherServices": {"SNMP": "Enable"}}
    result = await next_page(hass, await login(hass), scope(), confirm=False)
    assert result["step_id"] == "snmp_silent"
    assert result["menu_options"] == ["snmp_finish", "snmp_retry"]
    result = await pick(hass, result, "snmp_finish")
    assert result["step_id"] == "done"
    await close(hass, result)


async def test_snmp_silent_then_finished_without(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A good account is not thrown away because SNMP is silent."""
    async def silent(*_: str) -> None:
        raise TimeoutError

    monkeypatch.setattr(setup_flow.SetupWork, "_ask_snmp", silent)
    result = await next_page(hass, await login(hass), scope())
    assert result["step_id"] == "snmp_silent"
    assert xml_api.snmp_open(HERE)
    result = await pick(hass, result, "snmp_finish")
    assert result["step_id"] == "done"
    shown = result["description_placeholders"]
    assert (shown["snmp_user"], shown["snmp_rule"]) == ("–", "–")
    # Nothing of it stays: not the user, not the agent, not the rule.
    assert not xml_api.records["LocalServiceACL"]
    assert "Home Assistant" not in str(xml_api.records["IPHost"])
    assert xml_api.records["SNMPAgentConfiguration"][0]["EnableAgent"] == "false"
    assert names(xml_api)["SNMPv3User"] == ["nagios"]
    result = await next_page(hass, result, {})
    assert not result["result"].options["snmp_enabled"]
    assert "snmp_v3_user" not in result["result"].options
    account = result["result"].data["account"]
    assert account["account_snmp_user"] is None
    assert "snmp_rule" not in account
    await hass.async_block_till_done(wait_background_tasks=True)
    assert not leftovers(hass)


# ── SNMP where it is closed (#325) ───────────────────────────────────────────


async def test_asks_before_allowing_snmp(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    """A page of its own; yes lets in this address and nobody else."""
    result = await next_page(hass, await login(hass), scope(), confirm=False)
    assert result["step_id"] == "snmp_closed"
    assert result["menu_options"] == ["snmp_allow", "snmp_leave"]
    assert result["description_placeholders"] == {"zone": "LAN", "address": HERE}
    assert not [op for op, _ in xml_api.requests if op == "set"]
    result = await pick(hass, result, "snmp_allow")
    assert result["step_id"] == "done"
    assert result["description_placeholders"]["snmp_rule"] == (
        "`Home Assistant SNMP`, `Home Assistant`"
    )
    result = await next_page(hass, result, {})
    account = result["result"].data["account"]
    assert account["snmp_rule"] == "Home Assistant SNMP"
    assert account["snmp_host"] == "Home Assistant"
    assert xml_api.snmp_open(HERE)
    assert not xml_api.snmp_open("192.0.2.11")
    assert ("set", "Zone") not in xml_api.requests
    await hass.async_block_till_done(wait_background_tasks=True)
    assert not leftovers(hass)


async def test_no_system_values_leaves_snmp_alone(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    result = await next_page(hass, await login(hass), scope(), confirm=False)
    result = await pick(hass, result, "snmp_leave")
    assert result["step_id"] == "done"
    assert not {"SNMPv3User", "SNMPAgentConfiguration", "LocalServiceACL", "IPHost"} & {
        tag for op, tag in xml_api.requests if op == "set"
    }
    result = await next_page(hass, result, {})
    assert not result["result"].options["snmp_enabled"]


async def test_zone_unknown_tries_first_and_asks_then(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    """Behind another router: no rule without the zone the user names."""
    there = "203.0.113.9"
    xml_api.client_address = there
    lan = next(z for z in xml_api.records["Zone"] if z["Name"] == "LAN")
    page = scope(details={"address": there})
    result = await next_page(hass, await login(hass), page, confirm=False)
    assert result["step_id"] == "snmp_unsure"
    result = await pick(hass, result, "snmp_try")
    assert result["step_id"] == "snmp_missing"
    assert ("set", "LocalServiceACL") not in xml_api.requests
    assert result["menu_options"] == ["snmp_finish", "snmp_zone", "snmp_retry"]
    result = await pick(hass, result, "snmp_zone")
    assert result["step_id"] == "snmp_zone"
    [(field, select)] = result["data_schema"].schema.items()
    assert default(field) is None  # a wrong one would be of no use
    assert "WAN" not in select.config["options"]
    result = await next_page(hass, result, {"zone": "LAN"})
    assert result["step_id"] == "done"
    [rule] = xml_api.records["LocalServiceACL"]
    assert rule["SourceZone"] == "LAN"
    assert xml_api.snmp_open(there)
    assert "ApplianceAccess" not in lan
    await close(hass, result)
    assert not xml_api.records["LocalServiceACL"]


async def test_zone_of_the_address_that_was_entered(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In a container: the zone follows the address the firewall sees."""
    monkeypatch.setattr(setup_flow, "own_ipv4", lambda *_: "172.30.33.2")
    result = await next_page(
        hass, await login(hass), scope(details={"address": "198.51.100.7"}), confirm=False
    )
    assert result["step_id"] == "snmp_closed"
    assert result["description_placeholders"]["zone"] == "IoT"
    await close(hass, result)


async def test_somebody_elses_snmp_user_stays_theirs(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    """Taken since the preview: ours gets the next name, and says so."""
    result = await login(hass)
    xml_api.records["SNMPv3User"].append({"Username": "homeassistant", "Name": "homeassistant"})
    result = await next_page(hass, result, scope())
    assert result["step_id"] == "done"
    assert result["description_placeholders"]["snmp_user"] == "homeassistant-2"
    await close(hass, result)
    assert names(xml_api)["SNMPv3User"] == ["nagios", "homeassistant"]


async def test_snmp_that_cannot_be_taken_back_is_named(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def silent(*_: str) -> None:
        raise TimeoutError

    monkeypatch.setattr(setup_flow.SetupWork, "_ask_snmp", silent)
    xml_api.reject_removes = {"SNMPv3User"}
    result = await next_page(hass, await login(hass), scope())
    result = await pick(hass, result, "snmp_finish")
    result = await next_page(hass, result, {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)
    [issue] = leftovers(hass)
    assert issue.translation_placeholders["objects"] == "- SNMPv3User: homeassistant"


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
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], first_page(scope(way="no_snmp"))
    )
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
    assert not hass.config_entries.flow.async_progress()
    # It doesn't stand in the way of the next one.
    result = await login(hass)
    assert result["step_id"] == "scope"
    assert result["description_placeholders"]["account"] == "homeassistant"
    await close(hass, result)


@pytest.mark.parametrize("page", ["certificate", "scope"])
async def test_a_password_does_not_wait_forever(
    hass: HomeAssistant, xml_api: FakeSophosApi, page: str
) -> None:
    """Also on the pages before anything is created."""
    if page == "scope":
        result = await login(hass)
    else:
        result = await hass.config_entries.flow.async_init(
            DOMAIN, context={"source": SOURCE_USER}
        )
        result = await next_page(hass, result, CONNECTION)
    assert result["step_id"] == page
    flow = hass.config_entries.flow._progress[result["flow_id"]]  # noqa: SLF001
    assert PASSWORD in str(vars(flow))
    async_fire_time_changed(
        hass, dt_util.utcnow() + timedelta(seconds=setup_flow.FORGOTTEN_AFTER + 1)
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    assert not hass.config_entries.flow.async_progress()
    assert PASSWORD not in str(vars(flow))


async def test_closing_during_the_login(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The firewall answers a closed dialog: nothing starts any more."""
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    result = await next_page(hass, result, CONNECTION)
    xml_api.delay = 0.1
    with patch.object(setup_flow, "SetupWork") as work:
        await close_during(hass, result, {})
        await hass.async_block_till_done(wait_background_tasks=True)
    work.assert_not_called()


async def test_submitting_twice(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    result = await next_page(hass, await login(hass), scope(way="no_snmp"))
    flow = hass.config_entries.flow
    await asyncio.gather(
        *(flow.async_configure(result["flow_id"], {}) for _ in range(2)), return_exceptions=True
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    [entry] = hass.config_entries.async_entries(DOMAIN)
    assert entry.data["username"] in names(xml_api)["User"]
    assert not leftovers(hass)


async def test_a_new_setup_waits_for_the_clean_up(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    result = await next_page(hass, await login(hass), scope(way="no_snmp"))
    xml_api.delay = 0.02
    xml_api.peak_in_flight = 0
    hass.config_entries.flow.async_abort(result["flow_id"])
    result = await login(hass)
    # Its names are free again, and never two requests ran at once.
    assert result["description_placeholders"]["account"] == "homeassistant"
    assert xml_api.peak_in_flight == 1
    xml_api.delay = 0
    await close(hass, result)


# ── What the browser and the disk get to see ─────────────────────────────────


async def test_generated_passwords_never_reach_the_browser(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent,
    hass_client: ClientSessionGenerator, hass_storage: dict[str, Any],
) -> None:
    """Home Assistant sends a finished setup's options back, but not its data."""
    assert await async_setup_component(hass, "config", {})
    result = await next_page(hass, await login(hass), scope())
    assert KEYS not in str(hass_storage[f"{DOMAIN}.setup"])
    client = await hass_client()
    answer = await client.post(
        f"/api/config/config_entries/flow/{result['flow_id']}", json={}
    )
    text = await answer.text()
    assert '"create_entry"' in text
    assert KEYS not in text
    await hass.async_block_till_done(wait_background_tasks=True)
    [entry] = hass.config_entries.async_entries(DOMAIN)
    assert "setup_secrets" not in entry.data
    assert entry.options["snmp_v3_auth_key"] == entry.options["snmp_v3_priv_key"] == KEYS
    assert entry.runtime_data.snmp is not None


async def _restart(hass: HomeAssistant) -> None:
    """Forget what is only in memory, as far as the setup is concerned."""
    hass.data.pop(setup_journal._JOURNAL, None)  # noqa: SLF001
    for issue in list(leftovers(hass)):
        ir.async_delete_issue(hass, DOMAIN, issue.issue_id)


async def test_home_assistant_stops_during_the_setup(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """It cancels the work halfway; the next setup says what is there."""
    result = await login(hass)
    xml_api.delay = 0.05
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], first_page(scope(way="no_snmp"))
    )
    while ("set", "User") not in xml_api.requests:
        await asyncio.sleep(0.01)
    for task in list(hass._background_tasks):  # noqa: SLF001
        task.cancel("Home Assistant is stopping")
    xml_api.delay = 0
    with contextlib.suppress(asyncio.CancelledError):
        await hass.async_block_till_done(wait_background_tasks=True)
    await _restart(hass)
    await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    [issue] = leftovers(hass)
    assert issue.translation_placeholders["objects"].splitlines() == [
        "- User: homeassistant", "- AdministrationProfile: Home Assistant",
    ]
    assert HOST not in str(issue.to_json())
    # Once ignored it stays away, and the record goes.
    ir.async_ignore_issue(hass, DOMAIN, issue.issue_id, True)
    hass.data.pop(setup_journal._JOURNAL)  # noqa: SLF001
    await setup_journal.async_raise_leftovers(hass)
    assert not setup_journal._journal(hass).records  # noqa: SLF001


async def test_a_stop_right_after_the_setup_is_no_leftover(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    result = await next_page(hass, await login(hass), scope())
    with patch.object(setup_flow.SetupWork, "settle"):  # never gets to it
        await next_page(hass, result, {})
        await hass.async_block_till_done(wait_background_tasks=True)
    await _restart(hass)
    await setup_journal.async_raise_leftovers(hass)
    assert not leftovers(hass)


async def test_an_open_setup_is_no_leftover(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    result = await next_page(hass, await login(hass), scope(way="no_snmp"))
    other = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert not leftovers(hass)
    # And a second one for the same firewall is refused, in words.
    other = await next_page(hass, other, CONNECTION)
    assert other["reason"] == "already_in_progress"
    await close(hass, result)


async def test_a_look_that_fails_unexpectedly(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    with patch.object(setup_flow, "survey", side_effect=RuntimeError("bug")):
        result = await login(hass)
    assert result["step_id"] == "user"
    await close(hass, result)


async def test_only_599_means_no_administrator(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Any other error would store the administrator without a word."""
    xml_api.fail_tags["User"] = "500"
    result = await login(hass)
    assert result["step_id"] == "user"
    assert result["errors"] == {"base": "cannot_connect"}
    await close(hass, result)


async def test_no_version_is_no_news(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """The check of the connection has nothing to say then either (#250)."""
    xml_api.api_version = ""
    result = await next_page(hass, await login(hass), scope(way="no_snmp"))
    assert result["step_id"] == "done"
    await close(hass, result)
