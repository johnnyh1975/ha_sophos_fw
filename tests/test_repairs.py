"""A changed certificate (#151): the XML API goes unused, a fixable repair
issue shows both fingerprints, and its flow pins the new certificate."""
from __future__ import annotations

from typing import Any

import pytest
from homeassistant.components.repairs import repairs_flow_manager
from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import STATE_UNAVAILABLE
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir
from homeassistant.setup import async_setup_component

from custom_components.sophos_firewall.certificate import compare_command, format_fingerprint
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.issues import (
    ISSUE_CERTIFICATE_CHANGED,
    ISSUE_CERTIFICATE_PINNED,
    async_raise_issue,
    issue_id,
)
from custom_components.sophos_firewall.repairs import async_create_fix_flow

from .conftest import CONNECTION, make_entry, setup_entry, start_reconfigure
from .fake_sophos import CERTIFICATE_SHA256, HOST, PORT, FakeSophosApi

PIN = "certificate_sha256"
NEW_CERTIFICATE = "7a" * 32


def _issue(hass: HomeAssistant, entry: Any) -> ir.IssueEntry | None:
    return ir.async_get(hass).async_get_issue(DOMAIN, issue_id(ISSUE_CERTIFICATE_CHANGED, entry))


def _xml_states(hass: HomeAssistant, entry: Any) -> set[str]:
    """States of the entry's entities that read the XML API."""
    return {
        hass.states.get(e.entity_id).state  # type: ignore[union-attr]
        for e in er.async_entries_for_config_entry(er.async_get(hass), entry.entry_id)
        if not e.disabled_by and hass.states.get(e.entity_id) is not None
        and e.domain == "switch"
    }


async def _changed(hass: HomeAssistant, xml_api: FakeSophosApi) -> Any:
    """A loaded entry whose firewall then presents a new certificate."""
    entry = make_entry(snmp_enabled=False, write_access=True)
    await setup_entry(hass, entry)
    assert _xml_states(hass, entry) - {STATE_UNAVAILABLE}
    xml_api.certificate_sha256 = NEW_CERTIFICATE
    sent = len(xml_api.requests)
    xml = entry.runtime_data.xml
    xml.invalidate(*(endpoint.key for endpoint in xml._endpoints))  # all due now
    await xml.async_refresh()
    await hass.async_block_till_done()
    assert len(xml_api.requests) == sent  # no request, so no credentials, left
    return entry


async def _start_fix(hass: HomeAssistant, entry: Any) -> dict[str, Any]:
    assert await async_setup_component(hass, "repairs", {})
    issue = _issue(hass, entry)
    assert issue is not None
    return await repairs_flow_manager(hass).async_init(  # type: ignore[union-attr]
        DOMAIN, data={"issue_id": issue.issue_id}
    )


async def _submit(hass: HomeAssistant, result: dict[str, Any], data: dict[str, Any]) -> dict[str, Any]:
    return await repairs_flow_manager(hass).async_configure(  # type: ignore[union-attr]
        result["flow_id"], data
    )


async def test_changed_certificate_makes_entities_unavailable_with_a_repair(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _changed(hass, xml_api)
    assert _xml_states(hass, entry) == {STATE_UNAVAILABLE}
    issue = _issue(hass, entry)
    assert issue is not None
    assert issue.is_fixable
    assert issue.severity is ir.IssueSeverity.ERROR
    assert issue.data == {"entry_id": entry.entry_id}
    assert issue.translation_placeholders == {
        "title": HOST, "host": HOST,
        "pinned": format_fingerprint(CERTIFICATE_SHA256),
        "presented": format_fingerprint(NEW_CERTIFICATE),
    }


async def test_repair_pins_the_new_certificate(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _changed(hass, xml_api)
    result = await _start_fix(hass, entry)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "confirm"
    assert result["description_placeholders"] == {
        "host": HOST,
        "pinned": format_fingerprint(CERTIFICATE_SHA256),
        "presented": format_fingerprint(NEW_CERTIFICATE),
        "command": compare_command(HOST, PORT),
    }
    result = await _submit(hass, result, {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)  # reload + first refresh
    assert entry.data[PIN] == NEW_CERTIFICATE
    assert entry.state is ConfigEntryState.LOADED
    assert STATE_UNAVAILABLE not in _xml_states(hass, entry)
    assert _issue(hass, entry) is None


@pytest.mark.parametrize(("verify", "pinned"), [(True, False), (False, True)])
async def test_repair_recommends_verification_for_a_trusted_certificate(
    hass: HomeAssistant, xml_api: FakeSophosApi, verify: bool, pinned: bool
) -> None:
    """A renewed certificate from a public CA (Let's Encrypt): verify it."""
    entry = await _changed(hass, xml_api)
    xml_api.certificate_verifies = True
    result = await _start_fix(hass, entry)
    assert [str(key) for key in result["data_schema"].schema] == ["verify_ssl"]
    await _submit(hass, result, {"verify_ssl": verify})
    await hass.async_block_till_done()
    assert entry.data["verify_ssl"] is verify
    assert (PIN in entry.data) is pinned
    assert entry.state is ConfigEntryState.LOADED


async def test_repair_shows_a_certificate_that_changed_again(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Never pin a certificate the user has not seen."""
    entry = await _changed(hass, xml_api)
    result = await _start_fix(hass, entry)
    xml_api.certificate_sha256 = "3c" * 32
    result = await _submit(hass, result, {})
    assert result["type"] is FlowResultType.FORM
    assert result["description_placeholders"]["presented"] == format_fingerprint("3c" * 32)
    assert entry.data[PIN] == CERTIFICATE_SHA256
    result = await _submit(hass, result, {})
    await hass.async_block_till_done()
    assert entry.data[PIN] == "3c" * 32


async def test_repair_aborts_while_the_firewall_is_unreachable(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _changed(hass, xml_api)
    xml_api.handshake_fails = True
    result = await _start_fix(hass, entry)
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "cannot_connect"
    assert entry.data[PIN] == CERTIFICATE_SHA256


async def test_changed_certificate_at_startup_is_repaired_too(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Changed while Home Assistant was off: setup retries, the repair
    pins the new certificate and starts the entry."""
    xml_api.certificate_sha256 = NEW_CERTIFICATE
    entry = make_entry(snmp_enabled=False)
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.SETUP_RETRY
    result = await _start_fix(hass, entry)
    await _submit(hass, result, {})
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED
    assert _issue(hass, entry) is None


async def test_reconfigure_with_the_new_certificate_clears_the_repair(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The error text points to Reconfigure: confirming the certificate
    there clears the issue too, once the XML API answers again."""
    entry = await _changed(hass, xml_api)
    assert _issue(hass, entry) is not None
    result = await start_reconfigure(hass, entry)
    result = await hass.config_entries.flow.async_configure(result["flow_id"], CONNECTION)
    assert result["step_id"] == "certificate"
    await hass.config_entries.flow.async_configure(result["flow_id"], {})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.data[PIN] == NEW_CERTIFICATE
    assert _issue(hass, entry) is None


async def test_repair_removes_the_notice_of_the_first_pin(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _changed(hass, xml_api)
    async_raise_issue(hass, entry, ISSUE_CERTIFICATE_PINNED, fingerprint="old")
    result = await _start_fix(hass, entry)
    await _submit(hass, result, {})
    await hass.async_block_till_done()
    notice = issue_id(ISSUE_CERTIFICATE_PINNED, entry)
    assert ir.async_get(hass).async_get_issue(DOMAIN, notice) is None


async def test_fix_flow_needs_its_entry(hass: HomeAssistant) -> None:
    with pytest.raises(ValueError, match="No config entry"):
        await async_create_fix_flow(hass, "certificate_changed_gone", {"entry_id": "gone"})
