"""Setup with a login that is kept: what it may read decides the page (#233)."""
from __future__ import annotations

from datetime import timedelta
from typing import Any
from unittest.mock import patch

import pytest
from homeassistant.config_entries import SOURCE_RECONFIGURE
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import async_fire_time_changed

from custom_components.sophos_firewall import setup_flow
from custom_components.sophos_firewall.connection_check import async_check
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.sophos_client import (
    SophosAPIError,
    SophosClient,
    SophosConnectionError,
)

from .conftest import CONNECTION
from .fake_sophos import PASSWORD, USERNAME, FakeSophosApi
from .setup_pages import close, login, names, next_page, pick, scope, to_snmp
from .test_account_flow import _scope

AREAS = {"Firewall": "firewall", "Objects": "objects", "Network": "network", "WebFilter": "webfilter"}
MINE = {CONF_USERNAME: "mine", CONF_PASSWORD: "own-pass1"}
ADMIN = {CONF_USERNAME: USERNAME, CONF_PASSWORD: PASSWORD}
OTHER_CERTIFICATE = "7a" * 32
READS, CLOSED, UNKNOWN = "✅", "❌", "❓"

pytestmark = pytest.mark.usefixtures("no_waiting")


def _account(api: FakeSophosApi, *closed: str) -> dict[str, Any]:
    """An account made by hand; returns its profile, to give more rights."""
    profile = {"Name": "Mine", **{a: "None" if a in closed else "Read-Only" for a in AREAS}}
    api.records["AdministrationProfile"].append(profile)
    api.records["User"].append(
        {"Name": "mine", "Username": "mine", "Password": "own-pass1", "Profile": "Mine"}
    )
    api.fail_tags.pop("User", None)  # the profile decides
    return profile


def _marked(result: Any, mark: str) -> set[str]:
    return {key for key, value in result["description_placeholders"].items() if value == mark}


def _held(hass: HomeAssistant, result: Any) -> Any:
    return hass.config_entries.flow._progress[result["flow_id"]]  # noqa: SLF001


async def _finish(hass: HomeAssistant, result: Any) -> Any:
    assert result["step_id"] == "snmp"
    result = await pick(hass, result, "no_snmp")
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)
    return result


async def _reconfigure(hass: HomeAssistant, entry: Any) -> Any:
    return await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_RECONFIGURE, "entry_id": entry.entry_id}
    )


async def _without(hass: HomeAssistant, api: FakeSophosApi, *closed: str) -> Any:
    """An entry whose account can't read some areas, which were left out."""
    _account(api, *closed)
    result = await pick(hass, await login(hass, **MINE), "go_without")
    return (await _finish(hass, await to_snmp(hass, result)))["result"]


# ── The account fits ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("option", "writes", "text"),
    [("view_only", False, "kept_login"), ("view_and_switch", True, "kept_login_switching")],
)
async def test_view_or_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi, option: str, writes: bool, text: str
) -> None:
    _account(xml_api)
    before = names(xml_api)
    result = await login(hass, **MINE)
    assert result["step_id"] == "login_scope"
    assert result["description_placeholders"] == {"account": "mine"}
    result = await _finish(hass, await to_snmp(hass, result, option))
    entry = result["result"]
    assert result["description"] == text
    assert result["description_placeholders"]["account"] == "mine"
    assert entry.options["write_access"] is writes
    assert "left_out_areas" not in entry.options
    assert entry.data["username"] == "mine"
    assert names(xml_api) == before
    assert {op for op, _tag in xml_api.requests} == {"get"}


async def test_an_account_of_our_own_after_all(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    _account(xml_api)
    result = await pick(hass, await login(hass, **MINE), "admin_login")
    assert result["step_id"] == "admin_login"
    result = await next_page(hass, result, MINE)
    assert result["errors"] == {"base": "admin_needed"}
    assert "own-pass1" not in str([key.description for key in result["data_schema"].schema])
    result = await next_page(hass, result, ADMIN)
    assert result["step_id"] == "scope"
    result = await next_page(hass, result, scope(way="no_snmp"))
    result = await next_page(hass, result, {})
    assert result["result"].data["username"] == "homeassistant"
    assert "mine" in names(xml_api)["User"]  # stays as it is
    await hass.async_block_till_done(wait_background_tasks=True)


@pytest.mark.usefixtures("full_admin")
async def test_keeping_the_administrator_has_a_page_of_its_own(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """It may do everything, and an account of our own was just declined."""
    result = await next_page(hass, await login(hass), scope(way="admin"))
    assert result["step_id"] == "login_scope_admin"
    assert result["menu_options"] == ["view_only", "view_and_switch"]
    await close(hass, result)


# ── Rights are missing ───────────────────────────────────────────────────────


async def test_rights_given_meanwhile(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    profile = _account(xml_api, "Network", "WebFilter")
    result = await login(hass, **MINE)
    assert result["step_id"] == "login_rights"
    assert _marked(result, CLOSED) == {"network", "webfilter"}
    assert _marked(result, READS) == {"firewall", "objects"}
    result = await pick(hass, result, "check_again")
    assert result["step_id"] == "login_still_closed"
    profile["Network"] = "Read-Only"
    result = await pick(hass, result, "check_again")
    assert _marked(result, CLOSED) == {"webfilter"}
    profile["WebFilter"] = "Read-Only"
    result = await pick(hass, result, "check_again")
    assert result["step_id"] == "login_scope"
    result = await _finish(hass, await to_snmp(hass, result))
    assert result["result"].options["poll_xml_interfaces"] is True


async def test_going_on_without(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """What was left out is neither read nor reminded of."""
    _account(xml_api, "Network", "Objects")
    result = await pick(hass, await login(hass, **MINE), "go_without")
    assert result["step_id"] == "login_scope_partial"
    result = await _finish(hass, await to_snmp(hass, result))
    entry = result["result"]
    assert result["description"] == "kept_login_partial"
    assert entry.options["left_out_areas"] == ["objects", "network"]
    assert entry.options["poll_xml_interfaces"] is False
    assert entry.options["poll_xml_dhcp"] is False
    assert entry.options["poll_xml_fw_rules"] is True
    assert not [i for i in ir.async_get(hass).issues.values() if i.domain == DOMAIN]
    assert (await async_check(hass, entry)).areas == []


async def test_left_out_and_then_kept_as_administrator(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """What was left out for one login does not count for the next."""
    _account(xml_api, "Network")
    result = await pick(hass, await login(hass, **MINE), "go_without")
    result = await next_page(hass, await pick(hass, result, "admin_login"), ADMIN)
    result = await next_page(hass, result, scope(way="admin"))
    entry = (await _finish(hass, await to_snmp(hass, result)))["result"]
    assert "left_out_areas" not in entry.options
    assert entry.options["poll_xml_interfaces"] is True


# ── Left out, and wanted later ───────────────────────────────────────────────


async def test_turned_on_in_the_options(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """An area counts as left out until some of its data is wanted."""
    entry = await _without(hass, xml_api, "Network", "Objects")
    flow = hass.config_entries.options
    result = await flow.async_init(entry.entry_id)
    result = await flow.async_configure(result["flow_id"], {"next_step_id": "data"})
    sections = {
        str(name): {str(key): key.default() for key in part.schema.schema}
        for name, part in result["data_schema"].schema.items()
    }
    sections["network"]["poll_xml_dhcp"] = True
    result = await flow.async_configure(result["flow_id"], sections)
    await flow.async_configure(result["flow_id"], {"next_step_id": "save"})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["left_out_areas"] == ["objects"]
    assert (await async_check(hass, entry)).areas == ["Network"]  # the right is still missing


async def test_an_account_of_our_own_later(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """It may read everything, so everything is read again."""
    entry = await _without(hass, xml_api, "Network", "Objects")
    result = await _reconfigure(hass, entry)
    result = await next_page(hass, result, {"next_step_id": "new_account"})
    result = await next_page(hass, result, ADMIN)
    assert result["step_id"] == "scope_existing"
    asked = {str(key) for key in result["data_schema"].schema}
    result = await next_page(
        hass, result, {k: v for k, v in _scope().items() if k in asked}
    )
    result = await next_page(hass, result, {})
    assert result["type"] is FlowResultType.ABORT
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.data["username"] == "homeassistant"
    assert "left_out_areas" not in entry.options
    assert entry.options["poll_xml_interfaces"] is True
    assert entry.options["poll_xml_mac_hosts"] is False  # its default


@pytest.mark.parametrize(("username", "left_out"), [("mine", ["network"]), (USERNAME, None)])
async def test_another_login_under_connection(
    hass: HomeAssistant, xml_api: FakeSophosApi, username: str, left_out: list[str] | None
) -> None:
    """Another account may have other rights; the same one keeps what was chosen."""
    entry = await _without(hass, xml_api, "Network")
    result = await _reconfigure(hass, entry)
    result = await next_page(hass, result, {"next_step_id": "reconfigure_connection"})
    result = await next_page(
        hass, result, {**CONNECTION, **(MINE if username == "mine" else ADMIN)}
    )
    assert result["reason"] == "reconfigure_successful"
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options.get("left_out_areas") == left_out
    assert entry.options["poll_xml_interfaces"] is (left_out is None)


# ── Nothing can be read ──────────────────────────────────────────────────────


async def test_an_account_that_reads_nothing(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    profile = _account(xml_api, *AREAS)
    result = await login(hass, **MINE)
    assert result["step_id"] == "login_blind"
    assert "go_without" not in result["menu_options"]
    result = await pick(hass, result, "check_again")
    assert result["step_id"] == "login_still_closed"
    assert _marked(result, CLOSED) == set(AREAS.values())
    assert "go_without" not in result["menu_options"]
    result = await pick(hass, result, "other_login")
    assert result["step_id"] == "user"
    assert "own-pass1" not in str([key.description for key in result["data_schema"].schema])
    profile.update(dict.fromkeys(AREAS, "Read-Only"))
    result = await next_page(hass, result, {**CONNECTION, **MINE})
    assert result["step_id"] == "login_scope"
    await close(hass, result)


# ── Answers that say neither yes nor no ──────────────────────────────────────


async def test_another_refusal_than_for_a_right(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """No claim that all is well, and nothing left out."""
    _account(xml_api)
    xml_api.fail_tags["Zone"] = "541"
    result = await login(hass, **MINE)
    assert result["step_id"] == "login_scope_unknown"
    result = await _finish(hass, await to_snmp(hass, result))
    assert "left_out_areas" not in result["result"].options


async def test_a_type_without_an_answer(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    _account(xml_api, "Objects")
    read_types = SophosClient.read_types

    async def some(client: SophosClient) -> Any:
        return {tag: a for tag, a in (await read_types(client)).items() if tag != "Zone"}

    monkeypatch.setattr(SophosClient, "read_types", some)
    result = await login(hass, **MINE)
    assert _marked(result, UNKNOWN) == {"network"}
    assert _marked(result, CLOSED) == {"objects"}
    await close(hass, result)


async def test_the_check_is_refused(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A firewall that doesn't take the combined request is set up all the same."""

    async def refused(_self: SophosClient) -> None:
        raise SophosAPIError("no")

    _account(xml_api)
    monkeypatch.setattr(SophosClient, "read_types", refused)
    result = await login(hass, **MINE)
    assert result["step_id"] == "login_scope_unknown"
    await close(hass, result)


# ── The certificate changes, and passwords don't stay ────────────────────────


async def _later(hass: HomeAssistant) -> None:
    async_fire_time_changed(
        hass, dt_util.utcnow() + timedelta(seconds=setup_flow.FORGOTTEN_AFTER + 1)
    )
    await hass.async_block_till_done(wait_background_tasks=True)


async def test_other_certificate_at_the_administrators_login(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """It is confirmed first, and the login is tested like without the change."""
    _account(xml_api)
    result = await pick(hass, await login(hass, **MINE), "admin_login")
    xml_api.certificate_sha256 = OTHER_CERTIFICATE
    result = await next_page(hass, result, MINE)
    assert result["step_id"] == "certificate"
    result = await next_page(hass, result, {})
    assert result["step_id"] == "admin_login"
    assert result["errors"] == {"base": "admin_needed"}
    result = await next_page(hass, result, ADMIN)  # the certificate is not asked again
    assert result["step_id"] == "scope"
    await close(hass, result)


async def test_unreachable_at_the_administrators_login(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _account(xml_api)
    result = await pick(hass, await login(hass, **MINE), "admin_login")
    xml_api.certificate_sha256 = OTHER_CERTIFICATE
    with patch(
        "custom_components.sophos_firewall.certificate.async_read_fingerprint",
        side_effect=SophosConnectionError("gone"),
    ):
        result = await next_page(hass, result, ADMIN)
    assert result["step_id"] == "admin_login"
    assert result["errors"] == {"base": "cannot_connect"}
    assert PASSWORD not in str([key.description for key in result["data_schema"].schema])
    assert PASSWORD not in str(vars(_held(hass, result)))
    await close(hass, result)


async def test_other_certificate_at_the_next_check(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Shown to confirm; the error would point to an entry that isn't there."""
    _account(xml_api, "Network")
    result = await login(hass, **MINE)
    xml_api.certificate_sha256 = OTHER_CERTIFICATE
    result = await pick(hass, result, "check_again")
    assert result["step_id"] == "certificate"
    result = await next_page(hass, result, {})
    assert result["step_id"] == "login_rights"
    await close(hass, result)


async def test_the_administrators_password_does_not_wait_for_the_certificate(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _account(xml_api)
    result = await pick(hass, await login(hass, **MINE), "admin_login")
    xml_api.certificate_sha256 = OTHER_CERTIFICATE
    result = await next_page(hass, result, ADMIN)
    assert result["step_id"] == "certificate"
    flow = _held(hass, result)
    assert PASSWORD in str(vars(flow))
    await _later(hass)
    assert PASSWORD not in str(vars(flow))


async def test_nor_after_the_check_failed(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _account(xml_api, "Network")
    result = await login(hass, **MINE)
    with patch.object(SophosClient, "read_types", side_effect=SophosConnectionError("gone")):
        result = await pick(hass, result, "check_again")
    assert result["step_id"] == "user"
    assert result["errors"] == {"base": "cannot_connect"}
    xml_api.certificate_sha256 = OTHER_CERTIFICATE
    result = await next_page(hass, result, {**CONNECTION, **ADMIN})
    assert result["step_id"] == "certificate"
    flow = _held(hass, result)
    assert PASSWORD in str(vars(flow))
    await _later(hass)
    assert PASSWORD not in str(vars(flow))


async def test_the_page_with_the_list_can_stay_open(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """As it says: the user is changing the profile on the firewall meanwhile."""
    _account(xml_api, "Network")
    result = await login(hass, **MINE)
    await _later(hass)
    result = await pick(hass, result, "check_again")
    assert result["step_id"] == "login_still_closed"
    await close(hass, result)


# ── Second review ────────────────────────────────────────────────────────────


async def test_an_almost_administrator_is_not_kept(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """It may read the accounts, but not what creating one takes. The page said
    that this login is not stored, so it goes back to it."""
    _account(xml_api)
    xml_api.records["AdministrationProfile"].append({
        "Name": "Nearly", **dict.fromkeys(AREAS, "Read-Only"),
        "Identity": {"AdministratorUsers": "Read-Only"},
    })
    xml_api.records["User"].append(
        {"Name": "nearly", "Username": "nearly", "Password": "nearly-pass1", "Profile": "Nearly"}
    )
    result = await pick(hass, await login(hass, **MINE), "admin_login")
    xml_api.fail_tags["AdministrationProfile"] = "599"
    result = await next_page(hass, result, {"username": "nearly", "password": "nearly-pass1"})
    assert result["step_id"] == "admin_login"
    assert result["errors"] == {"base": "admin_needed"}
    flow = _held(hass, result)
    assert flow._connection["username"] == "mine"  # noqa: SLF001
    assert "nearly-pass1" not in str(vars(flow))
    xml_api.fail_tags.pop("AdministrationProfile")
    result = await next_page(hass, result, ADMIN)
    assert result["step_id"] == "scope"
    await close(hass, result)


@pytest.mark.usefixtures("full_admin")
async def test_the_page_for_an_administrator_ends_with_its_login(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    result = await login(hass)
    _account(xml_api)
    xml_api.certificate_sha256 = OTHER_CERTIFICATE
    with patch(
        "custom_components.sophos_firewall.certificate.async_read_fingerprint",
        side_effect=SophosConnectionError("gone"),
    ):
        result = await next_page(hass, result, scope(way="admin"))
    assert result["step_id"] == "user"
    result = await next_page(hass, result, {**CONNECTION, **MINE})
    result = await next_page(hass, result, {})
    assert result["step_id"] == "login_scope"
    await close(hass, result)


async def test_not_without_everything_that_is_read_by_default(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """MAC hosts are off by default: with them alone, nothing would appear."""
    _account(xml_api, "Firewall", "Network", "WebFilter")
    result = await login(hass, **MINE)
    assert _marked(result, READS) == {"objects"}
    assert "go_without" not in result["menu_options"]
    await close(hass, result)
