"""Certificate pinning in the flows (#151): the certificate step of setup and
reconfigure, the error for a changed certificate, and the one-time pin of
entries set up before pinning existed.

The TLS handshakes are the xml_api fixture's (FakeSophosApi.certificate_*);
tests/test_certificate.py runs the real ones against a real TLS server.
"""
from __future__ import annotations

import dataclasses
import json
from typing import Any

import pytest
from homeassistant.config_entries import SOURCE_USER, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir
from homeassistant.setup import async_setup_component
from pytest_homeassistant_custom_component.typing import ClientSessionGenerator

from custom_components.sophos_firewall.certificate import compare_command, format_fingerprint
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.issues import ISSUE_CERTIFICATE_PINNED, issue_id

from .conftest import CONNECTION, make_entry, setup_entry
from .fake_sophos import CERTIFICATE_SHA256, HOST, PORT, FakeSophosApi

# The pages after a full administrator's login: test_setup_flow.py.
pytestmark = pytest.mark.usefixtures("restricted_login")

PIN = "certificate_sha256"
NEW_CERTIFICATE = "7a" * 32
SHOWN = format_fingerprint(CERTIFICATE_SHA256)
COMMAND = compare_command(HOST, PORT)


async def _submit_user(hass: HomeAssistant, user_input: dict[str, Any]) -> dict[str, Any]:
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    return await hass.config_entries.flow.async_configure(result["flow_id"], user_input)


async def _configure(hass: HomeAssistant, result: dict[str, Any], data: dict[str, Any]) -> dict[str, Any]:
    return await hass.config_entries.flow.async_configure(result["flow_id"], data)


async def _no_snmp(hass: HomeAssistant, result: dict[str, Any]) -> dict[str, Any]:
    assert result["step_id"] == "snmp", result
    return await _configure(hass, result, {"next_step_id": "no_snmp"})


def test_fingerprint_is_shown_as_sfos_shows_it() -> None:
    """Upper-case pairs with colons, as under Certificates on SFOS (#151)."""
    assert format_fingerprint("ab01" + "cd" * 30) == "AB:01:" + ":".join(["CD"] * 30)


@pytest.mark.parametrize(
    ("host", "address"), [("fw.example", "fw.example:4444"), ("fd00::1", "[fd00::1]:4444")]
)
def test_command_to_compare_the_certificate(host: str, address: str) -> None:
    """For firewalls that don't show the fingerprint (SFOS 22.0.3)."""
    assert compare_command(host, 4444) == (
        f"openssl s_client -connect {address} </dev/null 2>/dev/null"
        " | openssl x509 -noout -fingerprint -sha256"
    )


# ── Setup ─────────────────────────────────────────────────────────────────────


async def test_setup_shows_the_certificate_before_any_login(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    result = await _submit_user(hass, CONNECTION)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "certificate"
    assert result["description_placeholders"] == {"host": HOST, "fingerprint": SHOWN, "command": COMMAND}
    assert xml_api.requests == []  # no credentials sent yet
    result = await _no_snmp(hass, await _configure(hass, result, {}))
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["result"].data[PIN] == CERTIFICATE_SHA256


async def test_setup_with_verification_reads_no_certificate(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    result = await _no_snmp(hass, await _submit_user(hass, {**CONNECTION, "verify_ssl": True}))
    assert PIN not in result["result"].data
    assert xml_api.certificate_reads == 0


@pytest.mark.parametrize(("verify", "pinned"), [(True, False), (False, True)])
async def test_trusted_certificate_recommends_verification(
    hass: HomeAssistant, xml_api: FakeSophosApi, verify: bool, pinned: bool
) -> None:
    """Verification first: a certificate Home Assistant trusts is verified,
    unless the user turns that off and pins it (#151)."""
    xml_api.certificate_verifies = True
    result = await _submit_user(hass, CONNECTION)
    assert result["step_id"] == "certificate_trusted"
    assert result["description_placeholders"]["fingerprint"] == SHOWN
    result = await _no_snmp(hass, await _configure(hass, result, {"verify_ssl": verify}))
    data = result["result"].data
    assert data["verify_ssl"] is verify
    assert (PIN in data) is pinned


async def test_unreachable_firewall_keeps_what_was_typed(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.handshake_fails = True
    result = await _submit_user(hass, CONNECTION)
    assert result["step_id"] == "user"
    assert result["errors"] == {"base": "cannot_connect"}
    assert {
        str(key): key.description["suggested_value"]
        for key in result["data_schema"].schema
        if key.description
    } == CONNECTION


async def test_retry_after_a_wrong_password_does_not_ask_again(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    result = await _submit_user(hass, {**CONNECTION, "password": "wrong"})
    result = await _configure(hass, result, {})
    assert result["errors"] == {"base": "invalid_auth"}
    result = await _configure(hass, result, CONNECTION)
    assert result["step_id"] == "snmp"  # same certificate: no second confirmation
    assert xml_api.certificate_reads == 2  # but it was read again


async def test_retry_with_another_certificate_asks_again(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    result = await _submit_user(hass, {**CONNECTION, "password": "wrong"})
    result = await _configure(hass, result, {})
    xml_api.certificate_sha256 = NEW_CERTIFICATE
    result = await _configure(hass, result, CONNECTION)
    assert result["step_id"] == "certificate"
    assert result["description_placeholders"]["fingerprint"] == format_fingerprint(NEW_CERTIFICATE)


async def test_certificate_changed_before_the_login_shows_the_new_one(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Changed between the step and the login: the step again, with the
    certificate presented now, not an error that points to Reconfigure."""
    result = await _submit_user(hass, CONNECTION)
    xml_api.certificate_sha256 = NEW_CERTIFICATE
    result = await _configure(hass, result, {})
    assert result["step_id"] == "certificate"
    assert result["description_placeholders"]["fingerprint"] == format_fingerprint(NEW_CERTIFICATE)
    result = await _no_snmp(hass, await _configure(hass, result, {}))
    assert result["result"].data[PIN] == NEW_CERTIFICATE


# ── Reconfigure ───────────────────────────────────────────────────────────────


async def _reconfigure(
    hass: HomeAssistant, entry: Any, **changes: Any
) -> dict[str, Any]:
    result = await entry.start_reconfigure_flow(hass)
    result = await _configure(hass, result, {**CONNECTION, **changes})
    await hass.async_block_till_done()  # the reload after a successful reconfigure
    return result


async def test_reconfigure_with_the_same_certificate_keeps_the_pin(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await _reconfigure(hass, entry)
    assert result["reason"] == "reconfigure_successful"
    assert entry.data[PIN] == CERTIFICATE_SHA256


async def test_reconfigure_shows_a_changed_certificate(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """A replaced certificate: reconfigure is where the user confirms it."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    xml_api.certificate_sha256 = NEW_CERTIFICATE
    result = await _reconfigure(hass, entry)
    assert result["step_id"] == "certificate"
    result = await _configure(hass, result, {})
    assert result["reason"] == "reconfigure_successful"
    assert entry.data[PIN] == NEW_CERTIFICATE
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED


async def test_reconfigure_shows_a_certificate_that_changed_again(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    xml_api.certificate_sha256 = NEW_CERTIFICATE
    result = await _reconfigure(hass, entry)
    xml_api.certificate_sha256 = "3c" * 32
    result = await _configure(hass, result, {})
    assert result["step_id"] == "certificate"
    assert result["description_placeholders"]["fingerprint"] == format_fingerprint("3c" * 32)
    assert entry.data[PIN] == CERTIFICATE_SHA256


async def test_reconfigure_with_verification_drops_the_pin(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await _reconfigure(hass, entry, verify_ssl=True)
    assert result["reason"] == "reconfigure_successful"
    assert entry.data["verify_ssl"] is True
    assert PIN not in entry.data


async def test_reconfigure_turning_verification_off_shows_the_certificate(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(
        entry, data={**CONNECTION, "verify_ssl": True}
    )
    await setup_entry(hass, entry)
    result = await _reconfigure(hass, entry)
    assert result["step_id"] == "certificate"
    result = await _configure(hass, result, {})
    await hass.async_block_till_done()
    assert result["reason"] == "reconfigure_successful"
    assert entry.data[PIN] == CERTIFICATE_SHA256
    assert entry.data["verify_ssl"] is False


async def test_reconfigure_errors_show_the_form_without_the_password(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    xml_api.certificate_sha256 = NEW_CERTIFICATE
    result = await _reconfigure(hass, entry, password="wrong")
    result = await _configure(hass, result, {})
    assert result["step_id"] == "reconfigure"
    assert result["errors"] == {"base": "invalid_auth"}
    suggested = {
        str(key): key.description["suggested_value"]
        for key in result["data_schema"].schema
        if key.description and "suggested_value" in key.description
    }
    assert "password" not in suggested
    assert suggested["host"] == HOST
    assert entry.data[PIN] == CERTIFICATE_SHA256  # nothing stored

    xml_api.handshake_fails = True
    result = await _configure(hass, result, CONNECTION)
    assert result["step_id"] == "reconfigure"
    assert result["errors"] == {"base": "cannot_connect"}


# ── A changed certificate ─────────────────────────────────────────────────────


async def test_reauth_names_a_changed_certificate(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    xml_api.certificate_sha256 = NEW_CERTIFICATE
    result = await entry.start_reauth_flow(hass)
    result = await _configure(hass, result, {"password": CONNECTION["password"]})
    assert result["errors"] == {"base": "certificate_changed"}


# ── Entries from before pinning: trust on first use ───────────────────────────


def _old_entry(hass: HomeAssistant, **data: Any) -> Any:
    """An entry as 1.4.x stored it: no pin."""
    entry = make_entry(snmp_enabled=False)
    entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(entry, data={**CONNECTION, **data})
    return entry


async def test_old_entry_is_pinned_once_with_a_notice(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = _old_entry(hass)
    await setup_entry(hass, entry)
    assert entry.state is ConfigEntryState.LOADED
    assert entry.data[PIN] == CERTIFICATE_SHA256
    issue = ir.async_get(hass).async_get_issue(DOMAIN, issue_id(ISSUE_CERTIFICATE_PINNED, entry))
    assert issue is not None
    assert issue.severity is ir.IssueSeverity.WARNING
    assert issue.translation_placeholders == {"title": HOST, "host": HOST, "fingerprint": SHOWN, "command": COMMAND}

    ir.async_get(hass).async_delete(DOMAIN, issue.issue_id)
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert xml_api.certificate_reads == 1  # pinned once, not on every start
    assert ir.async_get(hass).async_get_issue(DOMAIN, issue.issue_id) is None


def _restart_issue_registry(hass: HomeAssistant) -> None:
    """Load the issues as Home Assistant does at its start.

    Only a persistent issue comes back whole; any other keeps its id and
    whether it was ignored, and is inactive until it is raised again
    (IssueRegistry._async_load, HA 2025.8 and 2026.12).
    """
    registry = ir.async_get(hass)
    for key, issue in list(registry.issues.items()):
        if not issue.is_persistent:
            registry.issues[key] = dataclasses.replace(
                issue, active=False, data=None, is_fixable=None, severity=None,
                translation_key=None, translation_placeholders=None,
            )


async def _downloaded_issues(
    hass: HomeAssistant, hass_client: ClientSessionGenerator, entry: Any
) -> tuple[str, list[dict[str, Any]]]:
    """The issues in the file the user downloads, as text and parsed.

    Home Assistant adds them itself, after our diagnostics.py."""
    assert await async_setup_component(hass, "diagnostics", {})
    await hass.async_block_till_done()
    client = await hass_client()
    response = await client.get(f"/api/diagnostics/config_entry/{entry.entry_id}")
    assert response.status == 200
    issues = json.loads(await response.text())["issues"]
    return json.dumps(issues), issues


async def test_diagnostics_download_hides_the_address_of_the_notice(
    hass: HomeAssistant, xml_api: FakeSophosApi, hass_client: ClientSessionGenerator
) -> None:
    """Seen in a file downloaded with 1.5.0rc1: the notice brought the
    firewall's address and fingerprint, which SECURITY.md says are left out."""
    entry = _old_entry(hass)
    await setup_entry(hass, entry)
    text, issues = await _downloaded_issues(hass, hass_client, entry)
    assert [issue["issue_id"] for issue in issues] == [issue_id(ISSUE_CERTIFICATE_PINNED, entry)]
    assert HOST not in text
    assert SHOWN not in text


async def test_update_from_a_beta_hides_the_address_of_the_stored_notice(
    hass: HomeAssistant, xml_api: FakeSophosApi, hass_client: ClientSessionGenerator
) -> None:
    """1.5.0b1 to rc1 stored the notice with the address, ignored or not."""
    entry = make_entry(snmp_enabled=False)
    notice = issue_id(ISSUE_CERTIFICATE_PINNED, entry)
    ir.async_create_issue(
        hass, DOMAIN, notice, is_fixable=False, is_persistent=True,
        severity=ir.IssueSeverity.WARNING, translation_key=ISSUE_CERTIFICATE_PINNED,
        translation_placeholders={"title": HOST, "host": HOST, "fingerprint": SHOWN, "command": COMMAND},
    )
    ir.async_ignore_issue(hass, DOMAIN, notice, True)
    await setup_entry(hass, entry)
    text, issues = await _downloaded_issues(hass, hass_client, entry)
    assert HOST not in text
    assert SHOWN not in text
    assert issues[0]["dismissed_version"] is not None  # still ignored


@pytest.mark.parametrize("ignored", [False, True])
async def test_notice_survives_a_restart(
    hass: HomeAssistant, xml_api: FakeSophosApi, ignored: bool
) -> None:
    """Raised once, but shown until the user ignores it (review of #151)."""
    entry = _old_entry(hass)
    await setup_entry(hass, entry)
    notice = issue_id(ISSUE_CERTIFICATE_PINNED, entry)
    if ignored:
        ir.async_ignore_issue(hass, DOMAIN, notice, True)
    _restart_issue_registry(hass)
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    issue = ir.async_get(hass).async_get_issue(DOMAIN, notice)
    assert issue is not None
    assert issue.active
    assert (issue.dismissed_version is not None) is ignored
    assert issue.translation_placeholders == {"title": HOST, "host": HOST, "fingerprint": SHOWN, "command": COMMAND}
    assert xml_api.certificate_reads == 1


async def test_a_pin_confirmed_at_setup_shows_no_notice(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    assert entry.data[PIN] == CERTIFICATE_SHA256
    assert ir.async_get(hass).issues == {}


async def test_first_pin_does_not_log_the_fingerprint(
    hass: HomeAssistant, xml_api: FakeSophosApi, caplog: pytest.LogCaptureFixture
) -> None:
    """Diagnostics redact the fingerprint; a posted debug log must not carry it (#170)."""
    caplog.set_level("DEBUG", logger="custom_components.sophos_firewall")
    entry = _old_entry(hass)
    await setup_entry(hass, entry)
    assert entry.data[PIN] == CERTIFICATE_SHA256
    assert "Pinned the certificate" in caplog.text
    assert CERTIFICATE_SHA256 not in caplog.text
    assert SHOWN not in caplog.text


async def test_confirming_another_certificate_removes_the_first_notice(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The notice shows the first pin; once another one is in use it would mislead."""
    entry = _old_entry(hass)
    await setup_entry(hass, entry)
    notice = issue_id(ISSUE_CERTIFICATE_PINNED, entry)
    assert ir.async_get(hass).async_get_issue(DOMAIN, notice) is not None
    xml_api.certificate_sha256 = NEW_CERTIFICATE
    result = await _reconfigure(hass, entry)
    await _configure(hass, result, {})
    await hass.async_block_till_done()
    assert entry.data[PIN] == NEW_CERTIFICATE
    assert ir.async_get(hass).async_get_issue(DOMAIN, notice) is None


async def test_old_entry_with_verification_is_not_pinned(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = _old_entry(hass, verify_ssl=True)
    await setup_entry(hass, entry)
    assert PIN not in entry.data
    assert xml_api.certificate_reads == 0


async def test_old_entry_retries_while_the_firewall_is_unreachable(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = _old_entry(hass)
    xml_api.handshake_fails = True
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.SETUP_RETRY
    assert PIN not in entry.data
    assert xml_api.requests == []  # no login without a pin
