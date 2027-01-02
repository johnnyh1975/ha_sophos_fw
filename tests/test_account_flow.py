"""An account of our own for a firewall that is already set up (#233)."""
from __future__ import annotations

import asyncio
import contextlib
from datetime import timedelta
from typing import Any
from unittest.mock import patch

import pytest
from homeassistant import config_entries
from homeassistant.config_entries import SOURCE_REAUTH, ConfigEntryState, OperationNotAllowed
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType, UnknownFlow
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_fire_time_changed,
)

from custom_components.sophos_firewall import setup_flow
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.issues import (
    ISSUE_CERTIFICATE_PINNED,
    ISSUE_FULL_ADMIN,
    async_raise_issue,
    issue_id,
)
from custom_components.sophos_firewall.sophos_client import SophosClient, SophosTimeoutError

from .conftest import KEYS, in_sections, make_entry, setup_entry, start_reconfigure
from .fake_snmp import FakeSnmpAgent
from .fake_sophos import HOST, PASSWORD, USERNAME, FakeSophosApi
from .setup_pages import (
    ALL,
    HERE,
    STRINGS,
    check_texts,
    close,
    close_during,
    default,
    names,
    next_page,
    pick,
)
from .test_port_forward_switch import SERVER_B

pytestmark = pytest.mark.usefixtures("full_admin", "no_waiting")

ADMIN = {"username": USERNAME, "password": PASSWORD}
SNMP_KEYS = {
    "snmp_protocol": "v3", "snmp_v3_user": "homeassistant",
    "snmp_v3_auth_protocol": "sha256", "snmp_v3_auth_key": KEYS,
    "snmp_v3_priv_protocol": "aes", "snmp_v3_priv_key": KEYS,
}


def _scope(**changes: Any) -> dict[str, Any]:
    """What the page for an existing entry sends."""
    details = {**ALL, "address": HERE, "syslog_transport": "udp", "syslog_port": 5140,
               **changes.pop("details", {})}
    return {"mode": "view", "snmp": False, "syslog": False, "details": details, **changes}


def _leftovers(hass: HomeAssistant) -> list[ir.IssueEntry]:
    return [
        issue for issue in ir.async_get(hass).issues.values()
        if issue.translation_key == "account_leftover"
    ]


async def _settle(hass: HomeAssistant) -> None:
    await hass.async_block_till_done(wait_background_tasks=True)


async def _own_account(
    hass: HomeAssistant, api: FakeSophosApi, *, functions: tuple[str, ...] = (),
    areas: dict[str, str] | None = None, **options: Any,
) -> MockConfigEntry:
    """An entry the setup made, with its objects on the firewall."""
    api.records["AdministrationProfile"].append({"Name": "Home Assistant", **(areas or {})})
    api.records["User"].append({
        "Name": "homeassistant", "Username": "homeassistant", "Password": "old-pass1",
        "Profile": "Home Assistant",
    })
    api.records["SNMPv3User"].append({"Name": "homeassistant"})
    entry = make_entry(**{"snmp_enabled": False, **options})
    entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(entry, data={
        **entry.data, "username": "homeassistant", "password": "old-pass1",
        "account": {
            "account_name": "homeassistant", "account_profile": "Home Assistant",
            "account_snmp_user": "homeassistant", "functions": list(functions),
        },
    })
    await hass.config_entries.async_setup(entry.entry_id)
    await _settle(hass)
    assert entry.state is ConfigEntryState.LOADED
    return entry


async def _open(hass: HomeAssistant, entry: MockConfigEntry, page: str) -> Any:
    result = await start_reconfigure(hass, entry, page)
    check_texts(result)
    return result


# ── The menu ─────────────────────────────────────────────────────────────────


async def test_menu_fits_the_account(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await entry.start_reconfigure_flow(hass)
    texts = STRINGS["config"]["step"]["reconfigure"]
    assert result["menu_options"] == ["reconfigure_connection", "new_account", "add_snmp"]
    await close(hass, result)
    hass.config_entries.async_update_entry(entry, data={**entry.data, "account": {
        "account_name": USERNAME, "account_profile": "Home Assistant",
        "account_snmp_user": None, "functions": [],
    }})
    await _settle(hass)
    other = await entry.start_reconfigure_flow(hass)
    assert other["menu_options"] == [
        "reconfigure_connection", "change_account", "add_snmp", "remove_account",
    ]
    assert set(texts["menu_options"]) == set(texts["menu_option_descriptions"]) == {
        *result["menu_options"], *other["menu_options"], "syslog_off", "netflow_off",
    }
    await close(hass, other)


# ── A first account of our own ───────────────────────────────────────────────


async def test_existing_entry_gets_its_own_account(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The administrator is replaced; entities, options and the old login on
    the firewall stay, and never two requests run at once."""
    entry = make_entry(snmp_enabled=False, write_access=True, poll_dhcp=False)
    await setup_entry(hass, entry)
    await _settle(hass)
    notice = ir.async_get(hass).async_get_issue(DOMAIN, issue_id(ISSUE_FULL_ADMIN, entry))
    assert notice is not None
    texts = STRINGS["issues"][ISSUE_FULL_ADMIN]
    assert (texts["title"] + texts["description"]).format(**notice.translation_placeholders)
    registry = er.async_get(hass)
    before = {e.entity_id for e in er.async_entries_for_config_entry(registry, entry.entry_id)}

    result = await _open(hass, entry, "new_account")
    assert result["step_id"] == "admin_login"
    result = await next_page(hass, result, ADMIN)
    assert result["step_id"] == "scope_existing"
    assert result["description_placeholders"]["old_account"] == USERNAME
    defaults = {str(key): key.default() for key in result["data_schema"].schema
                if str(key) != "details"}
    assert defaults["mode"] == "switch"  # as it is today
    assert defaults["snmp"] is True      # there is none yet
    result = await next_page(hass, result, _scope(mode="switch"))
    assert result["step_id"] == "done"
    assert entry.data["username"] == USERNAME  # until Submit
    result = await next_page(hass, result, {})
    assert result["reason"] == "account_changed"
    await _settle(hass)

    assert entry.data["username"] == "homeassistant"
    assert entry.data["account"]["functions"] == sorted(ALL)
    assert PASSWORD not in str({**entry.data, **entry.options})
    assert entry.options["write_access"]
    assert entry.options["poll_dhcp"] is False
    assert entry.state is ConfigEntryState.LOADED
    assert USERNAME in str(xml_api.records["User"])
    after = {e.entity_id for e in er.async_entries_for_config_entry(registry, entry.entry_id)}
    assert after == before
    assert ir.async_get(hass).async_get_issue(DOMAIN, issue_id(ISSUE_FULL_ADMIN, entry)) is None
    assert not _leftovers(hass)
    assert xml_api.peak_in_flight == 1


async def test_snmp_is_added_or_kept(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await next_page(hass, await _open(hass, entry, "new_account"), ADMIN)
    result = await next_page(hass, result, _scope(snmp=True))
    await next_page(hass, result, {})
    await _settle(hass)
    assert entry.options["snmp_enabled"]
    assert entry.options["snmp_v3_user"] == "homeassistant"
    # Next time SNMP works already: it is not preselected, and stays.
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    snmp = next(key for key in result["data_schema"].schema if key == "snmp_again")
    assert snmp.default() is False
    result = await next_page(hass, result, _scope())  # nothing asked about SNMP
    assert result["description_placeholders"]["snmp_user"] == "homeassistant"  # not "–"
    result = await next_page(hass, result, {})
    assert result["reason"] in STRINGS["config"]["abort"]
    await _settle(hass)
    assert entry.data["username"] == "homeassistant-2"
    assert entry.data["account"]["account_snmp_user"] == "homeassistant"
    assert entry.options["snmp_v3_user"] == "homeassistant"
    assert "homeassistant" in names(xml_api)["SNMPv3User"]
    assert not _leftovers(hass)


async def test_silent_new_snmp_does_not_replace_the_working_one(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    entry = await _own_account(hass, xml_api, snmp_enabled=True, **SNMP_KEYS)
    setup_agent.drop_all = True
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    result = await next_page(hass, result, _scope(snmp=True))
    assert result["step_id"] == "snmp_silent"
    result = await pick(hass, result, "snmp_finish")
    setup_agent.drop_all = False
    await next_page(hass, result, {})
    await _settle(hass)
    assert entry.data["username"] == "homeassistant-2"
    assert entry.options["snmp_enabled"]
    assert entry.options["snmp_v3_user"] == "homeassistant"
    assert entry.data["account"]["account_snmp_user"] == "homeassistant"
    assert "homeassistant" in names(xml_api)["SNMPv3User"]
    assert "homeassistant-2" not in names(xml_api)["SNMPv3User"]


async def _add_snmp(hass: HomeAssistant, entry: MockConfigEntry) -> Any:
    result = await _open(hass, entry, "add_snmp")
    assert result["step_id"] == "snmp_login"
    return await next_page(hass, result, ADMIN)


async def test_system_values_later(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    """#325: only SNMP is set up, and the login of the user's own stays."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    await _settle(hass)
    result = await _add_snmp(hass, entry)
    assert result["step_id"] == "snmp_closed"
    result = await pick(hass, result, "snmp_allow")
    assert result["reason"] == "snmp_set_up"
    await _settle(hass)
    assert entry.data["username"] == USERNAME
    assert entry.data["account"] == {
        "account_name": None, "account_profile": None, "functions": [],
        "account_snmp_user": "homeassistant",
        "snmp_rule": "Home Assistant SNMP", "snmp_host": "Home Assistant",
    }
    assert entry.options["snmp_enabled"]
    assert entry.options["snmp_v3_user"] == "homeassistant"
    assert xml_api.snmp_open(HERE)
    assert names(xml_api)["User"] == ["admin"]
    assert not _leftovers(hass)
    menu = await entry.start_reconfigure_flow(hass)
    assert "add_snmp" not in menu["menu_options"]
    await close(hass, menu)


async def test_system_values_later_after_all_not(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    """No, or given up after a try: the entry stays as it is."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    await _settle(hass)
    before = (dict(entry.data), dict(entry.options))
    result = await pick(hass, await _add_snmp(hass, entry), "snmp_leave")
    assert result["reason"] == "server_unchanged"
    setup_agent.drop_all = True
    result = await pick(hass, await _add_snmp(hass, entry), "snmp_allow")
    assert result["step_id"] == "snmp_silent"
    result = await pick(hass, result, "snmp_finish")
    assert result["reason"] == "server_unchanged"
    await _settle(hass)
    assert (dict(entry.data), dict(entry.options)) == before
    assert not xml_api.records["LocalServiceACL"]
    assert names(xml_api)["SNMPv3User"] == ["nagios"]


async def test_system_values_later_from_a_container(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only the user knows the address the firewall sees."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    await _settle(hass)
    monkeypatch.setattr(setup_flow, "own_ipv4", lambda *_: "172.30.33.2")
    result = await _add_snmp(hass, entry)
    assert result["step_id"] == "snmp_only"
    result = await next_page(hass, result, {"address": "fd00::1"})
    assert result["errors"] == {"base": "address_needed"}
    result = await next_page(hass, result, {"address": HERE}, confirm=False)
    assert result["step_id"] == "snmp_closed"
    assert result["description_placeholders"]["address"] == HERE
    await close(hass, result)


async def _with_rule(
    hass: HomeAssistant, api: FakeSophosApi, agent: FakeSnmpAgent
) -> MockConfigEntry:
    """An entry of ours that needs its exception rule."""
    entry = await _own_account(hass, api)
    result = await pick(hass, await _add_snmp(hass, entry), "snmp_allow")
    assert result["reason"] == "snmp_set_up"
    await _settle(hass)
    assert entry.data["account"]["account_name"] == "homeassistant"
    assert names(api)["SNMPv3User"] == ["nagios", "homeassistant-2"]  # the unused one went
    return entry


async def test_the_rule_stays_with_a_new_account(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    """Nothing is asked twice, and the rule goes with the last account."""
    entry = await _with_rule(hass, xml_api, setup_agent)
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    result = await next_page(hass, result, _scope(snmp=True), confirm=False)
    assert result["step_id"] == "done"
    assert "Home Assistant SNMP" in result["description_placeholders"]["snmp_rule"]
    await next_page(hass, result, {})
    await _settle(hass)
    assert entry.data["username"] == "homeassistant-2"
    assert entry.data["account"]["snmp_rule"] == "Home Assistant SNMP"
    assert xml_api.snmp_open(HERE)
    assert not _leftovers(hass)
    result = await next_page(hass, await _open(hass, entry, "remove_account"), ADMIN)
    assert result["reason"] == "account_removed"
    await _settle(hass)
    assert not xml_api.records["LocalServiceACL"]
    assert "Home Assistant" not in str(xml_api.records["IPHost"])
    assert not _leftovers(hass)


async def test_the_rule_follows_a_new_address(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    """Allowed once, so not asked again; the old address is shut out."""
    entry = await _with_rule(hass, xml_api, setup_agent)
    xml_api.client_address = there = "192.0.2.77"
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    result = await next_page(
        hass, result, _scope(snmp=True, details={"address": there}), confirm=False
    )
    assert result["step_id"] == "done"
    await next_page(hass, result, {})
    await _settle(hass)
    assert xml_api.snmp_open(there)
    assert not xml_api.snmp_open(HERE)
    [rule] = xml_api.records["LocalServiceACL"]
    assert entry.data["account"]["snmp_rule"] == rule["RuleName"]
    assert not _leftovers(hass)


# ── Other rights, another password ───────────────────────────────────────────


async def test_other_rights_replace_the_account(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _own_account(hass, xml_api, functions=("rules",), write_access=True)
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    details = next(v for k, v in result["data_schema"].schema.items() if k == "details")
    assert {str(k) for k in details.schema.schema if default(k) is True} == {"rules"}
    result = await next_page(
        hass, result, _scope(mode="switch", details={"rules": False, "vpn": False})
    )
    assert "homeassistant" in names(xml_api)["User"]  # the old one works until Submit
    await next_page(hass, result, {})
    await _settle(hass)
    assert entry.data["account"] == {
        "account_name": "homeassistant-2", "account_profile": "Home Assistant 2",
        "account_snmp_user": "homeassistant",
        "functions": ["backup", "objects", "web_filter", "wireless"],
    }
    left = names(xml_api)
    assert "homeassistant" not in left["User"]
    assert "Home Assistant" not in left["AdministrationProfile"]
    assert "homeassistant" in left["SNMPv3User"]  # still belongs to the account
    assert entry.runtime_data.xml.last_update_success
    assert xml_api.peak_in_flight == 1
    assert not _leftovers(hass)


async def test_old_account_that_stays_is_named(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _own_account(hass, xml_api)
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    result = await next_page(hass, result, _scope())
    xml_api.reject_removes = {"User"}
    await next_page(hass, result, {})
    await _settle(hass)
    assert entry.data["username"] == "homeassistant-2"
    [issue] = _leftovers(hass)
    assert "- User: homeassistant" in issue.translation_placeholders["objects"]
    assert HOST not in str(issue.to_json())  # it goes into diagnostics
    texts = STRINGS["issues"]["account_leftover"]
    assert (texts["title"] + texts["description"]).format(**issue.translation_placeholders)


async def test_closed_dialog_changes_nothing(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = await _own_account(hass, xml_api)
    data, before = dict(entry.data), names(xml_api)
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    result = await next_page(hass, result, _scope())
    assert result["step_id"] == "done"
    await close(hass, result)
    assert dict(entry.data) == data
    assert names(xml_api) == before
    assert entry.state is ConfigEntryState.LOADED


async def test_refused_account_offers_only_another_try(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _own_account(hass, xml_api)
    xml_api.reject_sets = {"User"}
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    result = await next_page(hass, result, _scope())
    assert result["step_id"] == "refused"
    assert result["menu_options"] == ["look_again"]
    await close(hass, result)
    assert entry.data["username"] == "homeassistant"


# ── The administrator's login ────────────────────────────────────────────────


@pytest.mark.parametrize("page", ["change_account", "remove_account"])
async def test_needs_a_full_administrator(
    hass: HomeAssistant, xml_api: FakeSophosApi, page: str
) -> None:
    entry = await _own_account(hass, xml_api)
    before = names(xml_api)
    result = await _open(hass, entry, page)
    result = await next_page(hass, result, {**ADMIN, "password": "wrong"})
    assert result["errors"] == {"base": "invalid_auth"}
    xml_api.fail_tags["User"] = "599"
    result = await next_page(hass, result, ADMIN)
    assert result["errors"] == {"base": "admin_needed"}
    await close(hass, result)
    assert names(xml_api) == before
    assert hass.config_entries.async_get_entry(entry.entry_id) is entry


@pytest.mark.parametrize(
    ("breaks", "error"),
    [
        (lambda api: setattr(api, "exc", TimeoutError()), "cannot_connect"),
        (lambda api: api.fail_tags.__setitem__("User", "599"), "admin_needed"),
    ],
)
async def test_login_that_breaks_during_the_look(
    hass: HomeAssistant, xml_api: FakeSophosApi, breaks: Any, error: str
) -> None:
    entry = await _own_account(hass, xml_api)
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    # Back at the preview: "look again" after a refusal reads once more.
    xml_api.reject_sets = {"User"}
    result = await next_page(hass, result, _scope())
    breaks(xml_api)
    result = await next_page(hass, result, {"next_step_id": "look_again"})
    assert result["step_id"] == "change_login"
    assert result["errors"] == {"base": error}
    await close(hass, result)


async def test_refused_account_is_made_anew(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """Nobody knows the password of our own account: an administrator helps.

    The account was deleted on the firewall, so the new one gets its name
    again, and must not be removed as the old one.
    """
    entry = await _own_account(hass, xml_api)
    xml_api.records["User"] = [r for r in xml_api.records["User"] if r["Name"] != "homeassistant"]
    entry.async_start_reauth(hass)
    await _settle(hass)
    [flow] = hass.config_entries.flow.async_progress_by_handler(DOMAIN)
    assert flow["context"]["source"] == SOURCE_REAUTH
    assert flow["step_id"] == "reauth_account"
    result = await hass.config_entries.flow.async_configure(flow["flow_id"])
    check_texts(result)
    result = await next_page(hass, result, ADMIN)
    snmp = next(key for key in result["data_schema"].schema if key == "snmp")
    assert snmp.default() is True  # the address of the old SNMP user may be wrong too
    result = await next_page(hass, result, _scope())
    result = await next_page(hass, result, {})
    assert result["reason"] == "reauth_successful"
    await _settle(hass)
    assert entry.data["username"] == "homeassistant"
    assert entry.data["account"]["account_profile"] == "Home Assistant 2"
    left = names(xml_api)
    assert "homeassistant" in left["User"]
    assert "Home Assistant" not in left["AdministrationProfile"]
    assert entry.state is ConfigEntryState.LOADED
    assert entry.runtime_data.xml.last_update_success
    assert not _leftovers(hass)


# ── Removing ─────────────────────────────────────────────────────────────────


async def test_remove_takes_the_account_and_the_entry(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _own_account(hass, xml_api)
    result = await next_page(hass, await _open(hass, entry, "remove_account"), ADMIN)
    assert result["reason"] == "account_removed"
    await _settle(hass)
    assert hass.config_entries.async_get_entry(entry.entry_id) is None
    left = names(xml_api)
    assert "homeassistant" not in left["User"] + left["SNMPv3User"]
    assert "Home Assistant" not in left["AdministrationProfile"]
    assert "nagios" in left["SNMPv3User"]
    assert not _leftovers(hass)
    assert not hass.config_entries.flow.async_progress()


async def test_remove_names_what_stays(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = await _own_account(hass, xml_api)
    xml_api.reject_removes = {"User"}
    await next_page(hass, await _open(hass, entry, "remove_account"), ADMIN)
    await _settle(hass)
    assert hass.config_entries.async_get_entry(entry.entry_id) is None
    [issue] = _leftovers(hass)
    assert "- User: homeassistant" in issue.translation_placeholders["objects"]


async def test_dialog_closed_while_removing(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = await _own_account(hass, xml_api)
    xml_api.delay = 0.02
    result = await _open(hass, entry, "remove_account")
    result = await hass.config_entries.flow.async_configure(result["flow_id"], ADMIN)
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    await close(hass, result)
    await _settle(hass)
    assert hass.config_entries.async_get_entry(entry.entry_id) is None
    assert "homeassistant" not in names(xml_api)["User"]


async def test_deleted_entry_names_its_account(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """Without an administrator the account can't be removed: say so."""
    entry = await _own_account(hass, xml_api)
    await hass.config_entries.async_remove(entry.entry_id)
    await _settle(hass)
    [issue] = _leftovers(hass)
    assert issue.translation_placeholders["objects"].splitlines() == [
        "- SNMPv3User: homeassistant", "- User: homeassistant",
        "- AdministrationProfile: Home Assistant",
    ]


# ── Around it ────────────────────────────────────────────────────────────────


async def test_other_login_by_hand_forgets_our_account(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _own_account(hass, xml_api)
    result = await _open(hass, entry, "reconfigure_connection")
    connection = {"host": HOST, "port": 4444, "verify_ssl": False}
    await next_page(hass, result, {**connection, **ADMIN})
    await _settle(hass)
    assert entry.data["username"] == USERNAME
    assert "account" not in entry.data
    assert len(_leftovers(hass)) == 1
    assert ir.async_get(hass).async_get_issue(DOMAIN, issue_id(ISSUE_FULL_ADMIN, entry))


async def test_allow_changes_needs_the_rights(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = await _own_account(hass, xml_api)
    flow = hass.config_entries.options
    result = await flow.async_init(entry.entry_id)
    result = await flow.async_configure(result["flow_id"], {"next_step_id": "write_access"})
    result = await flow.async_configure(result["flow_id"], {"write_access": True})
    assert result["step_id"] == "write_needs_rights"
    assert result["menu_options"] == ["write_access_firewall", "back"]
    result = await flow.async_configure(result["flow_id"], {"next_step_id": "back"})
    assert result["step_id"] == "init"  # nothing was changed


async def test_allow_changes_says_first_that_the_account_may_only_read(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Before the box is ticked, not after (#67, test on an XGS). Left as it
    is, the page goes back to the menu."""
    entry = await _own_account(hass, xml_api)
    await _settle(hass)
    flow = hass.config_entries.options
    result = await flow.async_init(entry.entry_id)
    result = await flow.async_configure(result["flow_id"], {"next_step_id": "write_access"})
    assert result["errors"] == {"base": "write_needs_rights"}
    result = await flow.async_configure(result["flow_id"], {"write_access": False})
    assert result["step_id"] == "init"
    flow.async_abort(result["flow_id"])


async def test_allow_changes_says_nothing_to_an_account_that_may_write(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _own_account(hass, xml_api, functions=("rules",))
    await _settle(hass)
    flow = hass.config_entries.options
    result = await flow.async_init(entry.entry_id)
    result = await flow.async_configure(result["flow_id"], {"next_step_id": "write_access"})
    assert not result["errors"]
    flow.async_abort(result["flow_id"])


async def test_the_other_fields_of_the_page_are_kept(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Protected port forwards chosen on the page that leads to the rights."""
    entry = await _own_account(hass, xml_api)
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "protected_port_forwards": ["npm", "old"]}
    )
    await _settle(hass)
    flow = hass.config_entries.options
    result = await flow.async_init(entry.entry_id)
    for page in (
        {"next_step_id": "write_access"},
        {"write_access": True, "protected_port_forwards": ["npm"]},
        {"next_step_id": "back"}, {"next_step_id": "save"},
    ):
        result = await flow.async_configure(result["flow_id"], in_sections(result, page))
    await _settle(hass)
    assert not entry.options["write_access"]
    assert entry.options["protected_port_forwards"] == ["npm"]


async def test_allow_changes_goes_on_where_the_rights_are(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Up to the switches, in one dialog."""
    monkeypatch.setattr(config_entries, "FlowType", object(), raising=False)
    entry = await _own_account(hass, xml_api)
    options, flow = hass.config_entries.options, hass.config_entries.flow
    result = await options.async_init(entry.entry_id)
    for page in ({"next_step_id": "write_access"}, {"write_access": True},
                 {"next_step_id": "write_access_firewall"}):
        result = await options.async_configure(result["flow_id"], page)
    assert not entry.options["write_access"]
    result = await flow.async_configure(result["next_flow"][1])
    assert result["step_id"] == "change_login"
    result = await next_page(hass, result, ADMIN)
    chosen = result["data_schema"].schema
    assert next(k for k in chosen if k == "mode").default() == "switch"
    result = await next_page(hass, result, _scope(mode="switch"))
    await next_page(hass, result, {})
    await _settle(hass)
    assert entry.options["write_access"]
    assert entry.data["account"]["functions"]


async def test_unreadable_rights_raise_no_notice(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The firewall goes silent between the first reads and the question."""
    entry = make_entry(snmp_enabled=False)
    with patch.object(
        SophosClient, "may_read_accounts", side_effect=SophosTimeoutError("no answer")
    ):
        await setup_entry(hass, entry)
        await _settle(hass)
    assert entry.state is ConfigEntryState.LOADED
    assert ir.async_get(hass).async_get_issue(DOMAIN, issue_id(ISSUE_FULL_ADMIN, entry)) is None


# ── Hardening ────────────────────────────────────────────────────────────────


async def test_the_certificate_comes_before_the_administrators_password(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """An entry from before 1.5.0 pinned the first certificate it met: nobody
    compared it, so the password must not go there unasked."""
    entry = await _own_account(hass, xml_api)
    async_raise_issue(hass, entry, ISSUE_CERTIFICATE_PINNED, fingerprint="AA", command="x")
    result = await _open(hass, entry, "change_account")
    sent = len(xml_api.requests)
    result = await next_page(hass, result, ADMIN)
    assert result["step_id"] == "certificate"
    assert len(xml_api.requests) == sent
    result = await next_page(hass, result, {})
    assert result["step_id"] == "scope_rights"
    assert ir.async_get(hass).async_get_issue(
        DOMAIN, issue_id(ISSUE_CERTIFICATE_PINNED, entry)
    ) is None
    await close(hass, result)
    # From now on it is confirmed.
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    assert result["step_id"] == "scope_rights"
    await close(hass, result)


async def test_another_certificate_is_shown_and_stored(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _own_account(hass, xml_api)
    result = await _open(hass, entry, "change_account")
    xml_api.certificate_sha256 = "ab" * 32
    result = await next_page(hass, result, ADMIN)
    assert result["step_id"] == "certificate"
    result = await next_page(hass, result, {})
    result = await next_page(hass, result, _scope())
    await next_page(hass, result, {})
    await _settle(hass)
    assert entry.data["certificate_sha256"] == "ab" * 32
    assert entry.state is ConfigEntryState.LOADED


async def test_verification_turned_on_drops_the_pin(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _own_account(hass, xml_api)
    async_raise_issue(hass, entry, ISSUE_CERTIFICATE_PINNED, fingerprint="AA", command="x")
    xml_api.certificate_verifies = True
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    assert result["step_id"] == "certificate_trusted"
    result = await next_page(hass, result, {"verify_ssl": True})
    result = await next_page(hass, result, _scope())
    await next_page(hass, result, {})
    await _settle(hass)
    assert entry.data["verify_ssl"]
    assert "certificate_sha256" not in entry.data


async def test_unreachable_at_the_certificate(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = await _own_account(hass, xml_api)
    async_raise_issue(hass, entry, ISSUE_CERTIFICATE_PINNED, fingerprint="AA", command="x")
    result = await _open(hass, entry, "remove_account")
    xml_api.handshake_fails = True
    result = await next_page(hass, result, ADMIN)
    assert result["step_id"] == "remove_account"
    assert result["errors"] == {"base": "cannot_connect"}
    # The password is not sent back to the browser.
    assert PASSWORD not in str([key.description for key in result["data_schema"].schema])
    await close(hass, result)


@pytest.mark.parametrize("page", ["change_account", "remove_account"])
async def test_closed_during_the_administrators_login(
    hass: HomeAssistant, xml_api: FakeSophosApi, page: str
) -> None:
    """Above all it must not remove the account and the entry."""
    entry = await _own_account(hass, xml_api)
    before = names(xml_api)
    result = await _open(hass, entry, page)
    xml_api.delay = 0.1
    await close_during(hass, result, ADMIN)
    xml_api.delay = 0
    await _settle(hass)
    assert hass.config_entries.async_get_entry(entry.entry_id) is entry
    assert entry.state is ConfigEntryState.LOADED
    assert names(xml_api) == before
    assert "account" in entry.data


async def test_given_up_login_dialog_asks_again(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _own_account(hass, xml_api)
    entry.async_start_reauth(hass)
    await _settle(hass)
    [flow] = hass.config_entries.flow.async_progress_by_handler(DOMAIN)
    result = await hass.config_entries.flow.async_configure(flow["flow_id"])
    result = await next_page(hass, result, ADMIN)
    assert result["step_id"] == "scope_existing"
    async_fire_time_changed(
        hass, dt_util.utcnow() + timedelta(seconds=setup_flow.FORGOTTEN_AFTER + 1)
    )
    await _settle(hass)
    [again] = hass.config_entries.flow.async_progress_by_handler(DOMAIN)
    assert again["flow_id"] != flow["flow_id"]
    assert again["step_id"] == "reauth_account"


async def test_options_opened_before_do_not_come_back(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Saving an older dialog keeps what Reconfigure stored meanwhile."""
    entry = await _own_account(hass, xml_api)
    flow = hass.config_entries.options
    options = await flow.async_init(entry.entry_id)
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    result = await next_page(hass, result, _scope(mode="switch"))
    await next_page(hass, result, {})
    await _settle(hass)
    assert entry.options["write_access"]
    options = await flow.async_configure(options["flow_id"], {"next_step_id": "save"})
    await _settle(hass)
    assert entry.options["write_access"]
    options = await flow.async_init(entry.entry_id)
    dialog = flow._progress[options["flow_id"]]  # noqa: SLF001
    dialog._before = {"write_access": False, "gone": 1, "poll_nat": True}  # noqa: SLF001
    dialog._working = {"write_access": False, "poll_nat": False, "new": 2}  # noqa: SLF001
    assert dialog._merged() == {  # noqa: SLF001
        **entry.options, "poll_nat": False, "new": 2,
    }
    # A page submitted as shown stores its defaults in the dialog; they are no
    # change and must not replace what was stored meanwhile.
    dialog._before = {}  # noqa: SLF001
    dialog._working = {"write_access": False, "poll_nat": False}  # noqa: SLF001
    assert dialog._merged() == {**entry.options, "poll_nat": False}  # noqa: SLF001
    flow.async_abort(options["flow_id"])


async def test_firewall_deleted_while_the_dialog_is_open(
    hass: HomeAssistant, xml_api: FakeSophosApi, caplog: pytest.LogCaptureFixture
) -> None:
    entry = await _own_account(hass, xml_api)
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    result = await next_page(hass, result, _scope())
    assert result["step_id"] == "done"
    await hass.config_entries.async_remove(entry.entry_id)
    with contextlib.suppress(UnknownFlow):  # some versions end the dialog themselves
        result = await next_page(hass, result, {})
        assert result["reason"] == "entry_removed"
    await _settle(hass)
    assert "homeassistant-2" not in names(xml_api)["User"]
    assert "Error removing" not in caplog.text


async def test_firewall_deleted_while_its_account_is_removed(
    hass: HomeAssistant, xml_api: FakeSophosApi, caplog: pytest.LogCaptureFixture
) -> None:
    entry = await _own_account(hass, xml_api)
    result = await _open(hass, entry, "remove_account")
    xml_api.delay = 0.02
    result = await hass.config_entries.flow.async_configure(result["flow_id"], ADMIN)
    await hass.config_entries.async_remove(entry.entry_id)
    await _settle(hass)
    assert "homeassistant" not in names(xml_api)["User"]
    assert "Error removing" not in caplog.text
    assert not _leftovers(hass)


async def test_remove_while_the_entry_is_being_set_up(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Home Assistant refuses to unload it then; the account goes all the same."""
    entry = await _own_account(hass, xml_api)
    result = await _open(hass, entry, "remove_account")
    unload = hass.config_entries.async_unload
    refusals = [OperationNotAllowed]

    async def busy(entry_id: str, **kwargs: Any) -> bool:
        if refusals:
            raise refusals.pop()
        return await unload(entry_id, **kwargs)

    with patch.object(hass.config_entries, "async_unload", busy):
        result = await next_page(hass, result, ADMIN)
    assert result["reason"] == "account_removed"
    assert not refusals
    await _settle(hass)
    assert "homeassistant" not in names(xml_api)["User"]
    assert hass.config_entries.async_get_entry(entry.entry_id) is None


async def test_other_login_by_hand_keeps_the_snmp_user_in_use(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    entry = await _own_account(hass, xml_api, **{**SNMP_KEYS, "snmp_enabled": True})
    result = await _open(hass, entry, "reconfigure_connection")
    await next_page(hass, result, {"host": HOST, "port": 4444, "verify_ssl": False, **ADMIN})
    await _settle(hass)
    [issue] = _leftovers(hass)
    assert issue.translation_placeholders["objects"].splitlines() == [
        "- User: homeassistant", "- AdministrationProfile: Home Assistant",
    ]
    # It is no account of ours, but its SNMP user still is.
    result = await entry.start_reconfigure_flow(hass)
    assert result["menu_options"] == ["reconfigure_connection", "new_account"]
    await close(hass, result)
    result = await next_page(hass, await _open(hass, entry, "new_account"), ADMIN)
    result = await next_page(hass, result, _scope())
    await next_page(hass, result, {})
    await _settle(hass)
    assert entry.data["account"]["account_snmp_user"] == "homeassistant"
    assert entry.data["account"]["account_name"] == "homeassistant-2"


async def test_a_stop_while_the_old_account_goes(
    hass: HomeAssistant, xml_api: FakeSophosApi, hass_storage: dict[str, Any]
) -> None:
    entry = await _own_account(hass, xml_api)
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    result = await next_page(hass, result, _scope())
    xml_api.delay = 0.05
    await hass.config_entries.flow.async_configure(result["flow_id"], {})
    while ("remove", "User") not in xml_api.requests:
        await asyncio.sleep(0.01)
    [record] = hass_storage[f"{DOMAIN}.setup"]["data"].values()
    assert record["text"] == "account_leftover"
    assert record["objects"] == [
        ["User", "homeassistant"], ["AdministrationProfile", "Home Assistant"],
    ]
    xml_api.delay = 0
    await _settle(hass)
    assert hass_storage[f"{DOMAIN}.setup"]["data"] == {}


# ── Port forwards that are open for a while ──────────────────────────────────


@pytest.mark.parametrize("scope", [
    {"mode": "view"}, {"mode": "switch", "details": {"rules": False}},
])
async def test_the_rules_right_stays_while_a_forward_is_open_for_a_while(
    hass: HomeAssistant, xml_api: FakeSophosApi, scope: dict[str, Any]
) -> None:
    """Without the right the switch goes, and with it the timer that closes
    the server: it would stay open to the internet (#287)."""
    entry = await _own_account(
        hass, xml_api, functions=("rules",), areas={"Firewall": "Read-Write"},
        write_access=True, poll_xml_nat_rules=True,
    )
    select = er.async_get(hass).async_get_entity_id(
        "select", DOMAIN, f"{entry.entry_id}_natmode_{SERVER_B}"
    )
    assert select is not None

    async def choose(option: str) -> None:
        await hass.services.async_call(
            "select", "select_option", {"entity_id": select, "option": option}, blocking=True
        )
        await _settle(hass)

    await choose("open_1h")
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    result = await next_page(hass, result, _scope(**scope))
    assert (result["step_id"], result["errors"]) == (
        "scope_rights", {"base": "port_forward_timer_running"}
    )
    assert result["description_placeholders"]["names"] == SERVER_B
    assert "{names}" in STRINGS["config"]["error"]["port_forward_timer_running"]
    assert "homeassistant-2" not in str(xml_api.records["User"])  # nothing was created
    # Once it is closed, the right may go.
    await choose("closed")
    result = await next_page(hass, result, _scope(**scope))
    assert result["step_id"] == "done"
    await close(hass, result)
