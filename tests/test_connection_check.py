"""*Check the connection*: options, diagnostics, after a firmware update (#233)."""
from __future__ import annotations

from typing import Any

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir

from custom_components.sophos_firewall.connection_check import async_check, last_check
from custom_components.sophos_firewall.const import DOMAIN, SNMP_V3
from custom_components.sophos_firewall.diagnostics import async_get_config_entry_diagnostics
from custom_components.sophos_firewall.issues import ISSUE_AFTER_UPDATE, issue_id

from .conftest import make_entry, setup_entry
from .fake_snmp import FakeSnmpAgent, OctetString
from .fake_sophos import HOST, FakeSophosApi
from .setup_pages import STRINGS, check_texts, close, login, next_page, scope

OID_FIRMWARE = "1.3.6.1.4.1.2604.5.1.1.3.0"


async def _settle(hass: HomeAssistant) -> None:
    await hass.async_block_till_done(wait_background_tasks=True)


async def _pages(hass: HomeAssistant, entry: Any) -> list[Any]:
    """Run the check in the options and turn its pages up to the menu."""
    flow = hass.config_entries.options
    result = await flow.async_init(entry.entry_id)
    result = await flow.async_configure(result["flow_id"], {"next_step_id": "check"})
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    check_texts(result, "options")
    await _settle(hass)
    pages = []
    result = await flow.async_configure(result["flow_id"])
    while result["type"] is FlowResultType.FORM:
        check_texts(result, "options")
        pages.append(result)
        result = await flow.async_configure(result["flow_id"], {})
    assert result["step_id"] == "init"
    flow.async_abort(result["flow_id"])
    return pages


def _issue(hass: HomeAssistant, entry: Any) -> ir.IssueEntry | None:
    return ir.async_get(hass).async_get_issue(DOMAIN, issue_id(ISSUE_AFTER_UPDATE, entry))


async def test_everything_works(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry()
    await setup_entry(hass, entry)
    await _settle(hass)
    before = len(xml_api.requests)
    [page] = await _pages(hass, entry)
    assert page["step_id"] == "check_ok"
    assert page["description_placeholders"]["version"] == "2200.1"
    assert page["description_placeholders"]["rules"] == str(len(xml_api.records["FirewallRule"]))
    assert {op for op, _tag in xml_api.requests[before:]} == {"get"}  # reads only
    assert xml_api.peak_in_flight == 1


async def test_without_snmp_and_without_the_entry_loaded(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    entry.add_to_hass(hass)
    [page] = await _pages(hass, entry)
    assert page["step_id"] == "check_ok_no_snmp"


async def test_every_finding_gets_its_page(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry(poll_xml_nat_rules=True)
    await setup_entry(hass, entry)
    xml_api.fail_tags.update({"Interface": "599", "DHCPServer": "599", "NATRule": "571"})
    xml_api.api_version = "2300.1"
    snmp_agent.drop_all = True
    pages = await _pages(hass, entry)
    assert [page["step_id"] for page in pages] == [
        "check_rights", "check_unread", "check_snmp_silent", "check_untested",
    ]
    places = pages[0]["description_placeholders"]
    assert places["areas"] == "- Network"
    assert places["types"] == "- NATRule (571)"
    assert places["interfaces"] == "0"


@pytest.mark.parametrize(
    ("breaks", "error"),
    [
        (lambda api: setattr(api, "auth_failures_left", 99), "invalid_auth"),
        (lambda api: setattr(api, "access_code", "534"), "api_access_denied"),
        (lambda api: setattr(api, "certificate_sha256", "7a" * 32), "certificate_changed"),
        (lambda api: setattr(api, "exc", TimeoutError()), "cannot_connect"),
        (lambda api: setattr(api, "exc", ValueError("odd")), "unknown"),
    ],
)
async def test_no_connection(
    hass: HomeAssistant, xml_api: FakeSophosApi, breaks: Any, error: str
) -> None:
    entry = make_entry()
    entry.add_to_hass(hass)
    breaks(xml_api)
    [page] = await _pages(hass, entry)
    assert page["step_id"] == "check_failed"
    assert page["errors"] == {"base": error}


async def test_snmp_refuses_the_user(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent,
    snmp_waits_for_answers: None,
) -> None:
    entry = make_entry(
        snmp_protocol=SNMP_V3, snmp_v3_user="nobody",
        snmp_v3_auth_protocol="sha256", snmp_v3_auth_key="wrong-pass1",
        snmp_v3_priv_protocol="aes", snmp_v3_priv_key="wrong-pass1",
    )
    entry.add_to_hass(hass)
    [page] = await _pages(hass, entry)
    assert page["step_id"] == "check_snmp_login"


async def test_zone_without_snmp_is_named(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """The name of the zone goes into the dialog, not into the diagnostics."""
    snmp_agent.drop_all = True
    entry = make_entry()
    entry.add_to_hass(hass)
    [page] = await _pages(hass, entry)
    assert page["step_id"] == "check_snmp_zone"
    assert page["description_placeholders"]["zone"] == "LAN"
    check = last_check(hass, entry)
    assert check is not None
    assert "zone" not in {key for key, value in check.as_diagnostics().items() if value == "LAN"}
    assert "LAN" not in str(check.as_diagnostics())


@pytest.mark.parametrize("there, code, step", [
    (True, None, "check_snmp_silent"),  # the rule is right: something else
    (False, None, "check_snmp_zone"),  # somebody removed it
    (False, "599", "check_snmp_silent"),  # not readable: nothing to say about it
])
async def test_exception_rule_that_is_gone(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent,
    there: bool, code: str | None, step: str,
) -> None:
    snmp_agent.drop_all = True
    if there:
        xml_api.records["IPHost"].append({
            "Name": "Home Assistant", "IPFamily": "IPv4", "HostType": "IP",
            "IPAddress": "192.0.2.10",
        })
        xml_api.records.setdefault("LocalServiceACL", []).append({
            "RuleName": "Home Assistant SNMP", "SourceZone": "LAN",
            "Hosts": {"Host": "Home Assistant"}, "Services": {"Service": "SNMP"},
            "Action": "accept",
        })
    if code:
        xml_api.fail_tags["LocalServiceACL"] = code
    entry = make_entry()
    entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(entry, data={
        **entry.data, "account": {"snmp_rule": "Home Assistant SNMP"},
    })
    [page] = await _pages(hass, entry)
    assert page["step_id"] == step


async def test_diagnostics_carry_the_last_check(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    await _settle(hass)
    assert (await async_get_config_entry_diagnostics(hass, entry))["connection_check"] is None
    await async_check(hass, entry)
    shown = (await async_get_config_entry_diagnostics(hass, entry))["connection_check"]
    assert shown["api_version"] == "2200.1"
    assert shown["tested_version"] is True
    rules = shown["types"]["FirewallRule"]
    assert rules["count"] == len(xml_api.records["FirewallRule"])
    assert "Name" in rules["fields"]
    # Field names only: no rule, host or zone by name, no address.
    text = str(shown)
    assert HOST not in text
    for tag in ("FirewallRule", "IPHost", "MACHost"):
        for record in xml_api.records[tag]:
            assert f"'{record['Name']}'" not in text


# ── After a firmware update ──────────────────────────────────────────────────


async def test_update_that_breaks_something(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry()
    await setup_entry(hass, entry)
    await _settle(hass)
    assert last_check(hass, entry) is None  # the first version is only noted
    xml_api.fail_tags["Interface"] = "599"
    await _update_firmware(hass, entry, snmp_agent, "23.0.0 GA-Build100")
    issue = _issue(hass, entry)
    assert issue is not None
    assert issue.translation_placeholders["version"] == "SFOS 23.0.0 GA-Build100"
    texts = STRINGS["issues"][ISSUE_AFTER_UPDATE]
    assert (texts["title"] + texts["description"]).format(**issue.translation_placeholders)
    # Once per update, not with every poll.
    checked = last_check(hass, entry)
    await entry.runtime_data.xml.async_refresh()
    await _settle(hass)
    assert last_check(hass, entry) is checked
    # The next check without a finding clears it.
    del xml_api.fail_tags["Interface"]
    await async_check(hass, entry)
    assert _issue(hass, entry) is None


async def test_update_that_breaks_nothing(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry()
    await setup_entry(hass, entry)
    await _settle(hass)
    await _update_firmware(hass, entry, snmp_agent, "22.0.4 MR-4-Build600")
    assert last_check(hass, entry) is not None
    assert _issue(hass, entry) is None


async def test_update_while_home_assistant_was_off(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The version is kept over a reload; without SNMP it is the API's."""
    entry = make_entry(snmp_enabled=False, poll_xml_nat_rules=True)
    await setup_entry(hass, entry)
    await _settle(hass)
    assert await hass.config_entries.async_unload(entry.entry_id)
    xml_api.api_version = "2300.1"
    xml_api.fail_tags["NATRule"] = "571"
    assert await hass.config_entries.async_setup(entry.entry_id)
    await _settle(hass)
    issue = _issue(hass, entry)
    assert issue is not None
    assert issue.translation_placeholders["version"] == "API 2300.1"
    await hass.config_entries.async_remove(entry.entry_id)
    await _settle(hass)
    assert _issue(hass, entry) is None
    assert last_check(hass, entry) is None


async def _update_firmware(
    hass: HomeAssistant, entry: Any, agent: FakeSnmpAgent, version: str
) -> None:
    agent.set(OID_FIRMWARE, OctetString(version.encode()))
    entry.runtime_data.snmp.invalidate("device")
    await entry.runtime_data.snmp.async_refresh()
    await _settle(hass)


# ── The setup ────────────────────────────────────────────────────────────────


@pytest.mark.usefixtures("full_admin", "no_waiting")
async def test_setup_names_an_untested_version(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.api_version = "2300.1"
    result = await next_page(hass, await login(hass), scope(way="no_snmp"))
    assert result["step_id"] == "untested"
    assert result["description_placeholders"] == {"version": "2300.1"}
    result = await next_page(hass, result, {})
    assert result["step_id"] == "done"  # nothing is blocked
    await close(hass, result)
