"""Setup with a login that is kept: what it may read decides the page (#233)."""
from __future__ import annotations

from typing import Any

import pytest
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir

from custom_components.sophos_firewall.connection_check import async_check
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.sophos_client import SophosAPIError, SophosClient

from .conftest import CONNECTION
from .fake_sophos import PASSWORD, USERNAME, FakeSophosApi
from .setup_pages import close, login, login_page, names, next_page, scope, to_snmp

AREAS = ("Firewall", "Objects", "Network", "WebFilter")
MINE = {CONF_USERNAME: "mine", CONF_PASSWORD: "own-pass1"}
AGAIN, WITHOUT, OTHER = "again", "without", "other"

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


def _rights(answer: str) -> dict[str, Any]:
    return {"next": answer, "other_ways": {"create_account": False}}


def _fields(result: Any) -> list[str]:
    return [str(key) for key in result["data_schema"].schema]


async def _finish(hass: HomeAssistant, result: Any) -> Any:
    assert result["step_id"] == "snmp"
    result = await next_page(hass, result, {"next_step_id": "no_snmp"})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)
    return result


# ── The account fits ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("mode", "writes", "text"),
    [("view", False, "without_snmp"), ("switch", True, "without_snmp_switching")],
)
async def test_view_or_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi, mode: str, writes: bool, text: str
) -> None:
    _account(xml_api)
    before = names(xml_api)
    result = await login(hass, **MINE)
    assert result["step_id"] == "login_scope"
    assert result["description_placeholders"] == {"account": "mine"}
    result = await _finish(hass, await to_snmp(hass, result, mode=mode))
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
    result = await next_page(hass, await login(hass, **MINE), login_page(create_account=True))
    assert result["step_id"] == "admin_login"
    result = await next_page(hass, result, {**MINE})
    assert result["errors"] == {"base": "admin_needed"}
    assert "own-pass1" not in str([key.description for key in result["data_schema"].schema])
    result = await next_page(hass, result, {"username": USERNAME, "password": PASSWORD})
    assert result["step_id"] == "scope"
    result = await next_page(hass, result, scope(way="no_snmp"))
    result = await next_page(hass, result, {})
    assert result["result"].data["username"] == "homeassistant"
    assert "mine" in names(xml_api)["User"]  # stays as it is
    await hass.async_block_till_done(wait_background_tasks=True)


async def test_other_certificate_at_the_administrators_login(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Its password only goes to a firewall whose certificate was confirmed."""
    _account(xml_api)
    result = await next_page(hass, await login(hass, **MINE), login_page(create_account=True))
    xml_api.certificate_sha256 = "7a" * 32
    result = await next_page(hass, result, {"username": USERNAME, "password": PASSWORD})
    assert result["step_id"] == "certificate"
    result = await next_page(hass, result, {})
    assert result["step_id"] == "scope"
    await close(hass, result)


# ── Rights are missing ───────────────────────────────────────────────────────


async def test_rights_given_meanwhile(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    profile = _account(xml_api, "Network", "WebFilter")
    result = await login(hass, **MINE)
    assert result["step_id"] == "login_rights"
    assert _fields(result) == ["network", "webfilter", "next", "other_ways"]
    assert not result["errors"]
    result = await next_page(hass, result, _rights(AGAIN))
    assert result["step_id"] == "login_rights"
    assert result["errors"] == {"base": "still_closed"}
    profile["Network"] = "Read-Only"
    result = await next_page(hass, result, _rights(AGAIN))
    assert _fields(result) == ["webfilter", "next", "other_ways"]
    profile["WebFilter"] = "Read-Only"
    result = await next_page(hass, result, _rights(AGAIN))
    result = await _finish(hass, await to_snmp(hass, result))
    assert result["result"].options["poll_xml_interfaces"] is True


async def test_going_on_without(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """What was left out is neither read nor reminded of."""
    _account(xml_api, "Network", "Objects")
    result = await next_page(hass, await login(hass, **MINE), _rights(WITHOUT))
    assert result["step_id"] == "login_scope_partial"
    result = await next_page(hass, result, login_page())
    entry = (await _finish(hass, result))["result"]
    assert entry.options["left_out_areas"] == ["objects", "network"]
    assert entry.options["poll_xml_interfaces"] is False
    assert entry.options["poll_xml_dhcp"] is False
    assert entry.options["poll_xml_fw_rules"] is True
    assert not [i for i in ir.async_get(hass).issues.values() if i.domain == DOMAIN]
    assert (await async_check(hass, entry)).areas == []
    # Turned on later without the right: now it is wanted, so it is reported.
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "poll_xml_dhcp": True}
    )
    assert (await async_check(hass, entry)).areas == ["Network"]


async def test_from_missing_rights_to_an_account_of_our_own(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _account(xml_api, "Network")
    result = await next_page(
        hass, await login(hass, **MINE), {"next": AGAIN, "other_ways": {"create_account": True}}
    )
    assert result["step_id"] == "admin_login"
    await close(hass, result)


# ── Nothing can be read ──────────────────────────────────────────────────────


async def test_an_account_that_reads_nothing(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    profile = _account(xml_api, *AREAS)
    result = await login(hass, **MINE)
    assert result["step_id"] == "login_blind"
    result = await next_page(hass, result, {"next": AGAIN})
    assert result["errors"] == {"base": "still_closed"}
    result = await next_page(hass, result, {"next": OTHER})
    assert result["step_id"] == "user"
    assert "own-pass1" not in str([key.description for key in result["data_schema"].schema])
    profile.update(dict.fromkeys(AREAS, "Read-Only"))
    result = await next_page(hass, result, {**CONNECTION, **MINE})
    if result["step_id"] == "certificate":
        result = await next_page(hass, result, {})
    await close(hass, await to_snmp(hass, result))


# ── What can go wrong ────────────────────────────────────────────────────────


async def test_answers_nobody_knows(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """Another refusal than for lack of a right: no claim that all is well."""
    _account(xml_api)
    xml_api.fail_tags["Zone"] = "541"
    result = await login(hass, **MINE)
    assert result["step_id"] == "login_scope_partial"
    result = await _finish(hass, await next_page(hass, result, login_page()))
    assert "left_out_areas" not in result["result"].options


async def test_the_check_is_refused(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A firewall that doesn't take the combined request is set up all the same."""
    async def refused(_self: SophosClient) -> None:
        raise SophosAPIError("no")

    _account(xml_api)
    monkeypatch.setattr(SophosClient, "read_types", refused)
    result = await login(hass, **MINE)
    assert result["step_id"] == "login_scope_partial"
    await close(hass, result)
