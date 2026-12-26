"""An account of our own for a firewall that is already set up (#233)."""
from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest
from homeassistant.config_entries import SOURCE_REAUTH, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.issues import ISSUE_FULL_ADMIN, issue_id
from custom_components.sophos_firewall.sophos_client import SophosClient, SophosTimeoutError

from .conftest import KEYS, make_entry, setup_entry, start_reconfigure
from .fake_snmp import FakeSnmpAgent
from .fake_sophos import HOST, PASSWORD, USERNAME, FakeSophosApi
from .setup_pages import ALL, HERE, STRINGS, check_texts, close, names, next_page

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
    return {"mode": "view", "snmp": False, "syslog": False, "allow_zone": True, "details": details, **changes}


def _leftovers(hass: HomeAssistant) -> list[ir.IssueEntry]:
    return [
        issue for issue in ir.async_get(hass).issues.values()
        if issue.translation_key == "account_leftover"
    ]


async def _settle(hass: HomeAssistant) -> None:
    await hass.async_block_till_done(wait_background_tasks=True)


async def _own_account(
    hass: HomeAssistant, api: FakeSophosApi, *, functions: tuple[str, ...] = (),
    **options: Any,
) -> MockConfigEntry:
    """An entry the setup made, with its objects on the firewall."""
    api.records["AdministrationProfile"].append({"Name": "Home Assistant"})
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
    assert result["menu_options"] == ["reconfigure_connection", "new_account"]
    await close(hass, result)
    hass.config_entries.async_update_entry(entry, data={**entry.data, "account": {
        "account_name": "homeassistant", "account_profile": "Home Assistant",
        "account_snmp_user": None, "functions": [],
    }})
    await _settle(hass)
    other = await entry.start_reconfigure_flow(hass)
    assert other["menu_options"] == ["reconfigure_connection", "change_account", "remove_account"]
    assert set(texts["menu_options"]) == set(texts["menu_option_descriptions"]) == {
        *result["menu_options"], *other["menu_options"],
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
    assert result["reason"] == "reconfigure_successful"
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
    snmp = next(key for key in result["data_schema"].schema if key == "snmp")
    assert snmp.default() is False
    page = _scope()
    del page["allow_zone"]  # the zone allows SNMP by now
    result = await next_page(hass, result, page)
    await next_page(hass, result, {})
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
    assert result["step_id"] == "snmp_missing"
    result = await next_page(hass, result, {"next": "finish", "zone": "none"})
    setup_agent.drop_all = False
    await next_page(hass, result, {})
    await _settle(hass)
    assert entry.data["username"] == "homeassistant-2"
    assert entry.options["snmp_enabled"]
    assert entry.options["snmp_v3_user"] == "homeassistant"
    assert entry.data["account"]["account_snmp_user"] == "homeassistant"
    assert "homeassistant" in names(xml_api)["SNMPv3User"]
    assert "homeassistant-2" not in names(xml_api)["SNMPv3User"]


# ── Other rights, another password ───────────────────────────────────────────


async def test_other_rights_replace_the_account(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _own_account(hass, xml_api, functions=("rules",), write_access=True)
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    details = next(v for k, v in result["data_schema"].schema.items() if k == "details")
    assert {str(k) for k in details.schema.schema if k.default() is True} == {"rules"}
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
    assert result["step_id"] == "admin_login"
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
    assert result["errors"] == {"base": "write_needs_rights"}
    assert "write_needs_rights" in STRINGS["options"]["error"]
    result = await flow.async_configure(result["flow_id"], {"write_access": False})
    assert result["type"] is FlowResultType.MENU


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
