"""Repair issues: raised for problems only the user can fix, cleared on recovery."""
from __future__ import annotations

from datetime import timedelta

import pytest
from freezegun.api import FrozenDateTimeFactory
from homeassistant.config_entries import ConfigEntryDisabler, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from pytest_homeassistant_custom_component.common import async_fire_time_changed

from custom_components.sophos_firewall.const import DOMAIN

from .conftest import ENTRY_ID, make_entry, setup_entry
from .fake_snmp import FakeSnmpAgent
from .fake_sophos import HOST, FakeSophosApi

ACCESS = f"api_access_denied_{ENTRY_ID}"
SNMP = f"snmp_unreachable_{ENTRY_ID}"


def _issue(hass: HomeAssistant, issue_id: str) -> ir.IssueEntry | None:
    return ir.async_get(hass).async_get_issue(DOMAIN, issue_id)


async def _tick(hass: HomeAssistant, freezer: FrozenDateTimeFactory, seconds: float) -> None:
    freezer.tick(timedelta(seconds=seconds))
    async_fire_time_changed(hass)
    await hass.async_block_till_done(wait_background_tasks=True)


async def _refresh_snmp(hass: HomeAssistant, entry) -> None:
    """SNMP timeouts run on the loop clock, so no freezer here (see test_coordinator)."""
    snmp = entry.runtime_data.snmp
    snmp.invalidate(*(ep.key for ep in snmp.endpoints))
    await snmp.async_refresh()
    await hass.async_block_till_done()


# ── API access denied (532/534) ───────────────────────────────────────────────


async def test_access_denied_at_setup_raises_issue_until_fixed(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.access_code = "534"
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    assert entry.state is ConfigEntryState.SETUP_RETRY
    issue = _issue(hass, ACCESS)
    assert issue is not None
    assert issue.translation_key == "api_access_denied"
    assert issue.severity is ir.IssueSeverity.ERROR
    assert not issue.is_fixable
    assert issue.translation_placeholders == {"title": HOST, "host": HOST, "code": "534"}

    xml_api.access_code = None
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED
    assert _issue(hass, ACCESS) is None


async def test_access_revoked_while_running(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False))
    assert _issue(hass, ACCESS) is None
    xml_api.access_code = "532"
    await _tick(hass, freezer, 30)
    assert _issue(hass, ACCESS).translation_placeholders["code"] == "532"
    xml_api.access_code = None
    await _tick(hass, freezer, 30)
    assert _issue(hass, ACCESS) is None


async def test_unreachable_firewall_is_no_issue(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory, xml_api: FakeSophosApi
) -> None:
    """A transient outage only makes entities unavailable."""
    await setup_entry(hass, make_entry(snmp_enabled=False))
    xml_api.exc = TimeoutError()
    await _tick(hass, freezer, 30)
    assert ir.async_get(hass).issues == {}


# ── SNMP never answering ──────────────────────────────────────────────────────


@pytest.fixture
def no_snmp_issue_delay(monkeypatch: pytest.MonkeyPatch) -> None:
    """Drop the 10-minute condition, leaving only the attempt count.

    SNMP timeouts run on the loop clock, which the freezer would stop, so the
    time cannot be advanced in SNMP failure tests.
    """
    from custom_components.sophos_firewall import coordinator

    monkeypatch.setattr(coordinator, "SNMP_ISSUE_AFTER_SECONDS", 0)


async def test_snmp_issue_waits_for_the_agent_to_boot(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """After a power outage the agent answers minutes after the XML API:
    failed attempts within the first 10 minutes raise no issue."""
    snmp_agent.drop_all = True
    entry = make_entry()
    await setup_entry(hass, entry)
    for _ in range(3):
        await _refresh_snmp(hass, entry)
    assert _issue(hass, SNMP) is None


@pytest.mark.usefixtures("no_snmp_issue_delay")
async def test_snmp_never_answering_raises_issue_after_three_attempts(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    snmp_agent.drop_all = True
    entry = make_entry()
    await setup_entry(hass, entry)  # attempt 1 (background first refresh)
    await _refresh_snmp(hass, entry)  # attempt 2
    assert _issue(hass, SNMP) is None
    await _refresh_snmp(hass, entry)  # attempt 3
    issue = _issue(hass, SNMP)
    assert issue is not None
    assert issue.translation_key == "snmp_unreachable"
    assert issue.severity is ir.IssueSeverity.WARNING  # SNMP is optional
    assert issue.translation_placeholders == {"title": HOST, "host": HOST}

    snmp_agent.drop_all = False
    await _refresh_snmp(hass, entry)
    assert _issue(hass, SNMP) is None


@pytest.mark.usefixtures("no_snmp_issue_delay")
async def test_snmp_v3_never_answering_names_the_v3_user(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """An SNMPv3 entry gets the SNMPv3 text, not the community text (1.4.0b1/b2
    known issues). The user's encryption password was changed on the firewall:
    SFOS then does not answer at all (field data, #57)."""
    snmp_agent.add_v3_user("ha", "sha256", "authpass1", "aes", "privpass-new")
    entry = make_entry(
        snmp_protocol="v3", snmp_v3_user="ha", snmp_v3_auth_protocol="sha256",
        snmp_v3_auth_key="authpass1", snmp_v3_priv_protocol="aes",
        snmp_v3_priv_key="privpass1",
    )
    await setup_entry(hass, entry)
    for _ in range(2):
        await _refresh_snmp(hass, entry)
    issue = _issue(hass, SNMP)  # same issue id as with v2c: never both
    assert issue is not None
    assert issue.translation_key == "snmp_unreachable_v3"
    assert issue.severity is ir.IssueSeverity.WARNING
    assert issue.translation_placeholders == {"title": HOST, "host": HOST}


async def test_rejected_snmp_v3_credentials_are_not_called_silence(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A wrong SNMPv3 authentication password gets an answer, "Wrong SNMP PDU
    digest" (field data, 1.4.0b3 test, #129): the error says the agent rejects
    the credentials, not that it is silent. A silent agent keeps the old text."""
    from custom_components.sophos_firewall import snmp_client

    # The rejection is an answer: wait for it as long as a busy runner needs
    # (conftest's 1 s was too short on the HA 2025.8 runner, #193). The
    # agent's two answers (engine discovery, report) take longer than
    # conftest's 1.5 s budget here.
    monkeypatch.setattr(snmp_client, "SNMP_TIMEOUT", 10)  # as snmp_waits_for_answers
    monkeypatch.setattr(snmp_client, "SNMP_OPERATION_BUDGET", 15)
    snmp_agent.add_v3_user("ha", "sha256", "authpass-new", "aes", "privpass1")
    entry = make_entry(
        snmp_protocol="v3", snmp_v3_user="ha", snmp_v3_auth_protocol="sha256",
        snmp_v3_auth_key="authpass1", snmp_v3_priv_protocol="aes",
        snmp_v3_priv_key="privpass1",
    )
    await setup_entry(hass, entry)
    snmp_agent.reply_delay = 0.8
    await _refresh_snmp(hass, entry)
    snmp = entry.runtime_data.snmp
    assert snmp.last_exception.translation_key == "snmp_credentials_rejected"
    assert "Wrong SNMP PDU digest" in snmp.last_exception.translation_placeholders["error"]

    # The silent case waits out the timeout: back to conftest's short one.
    snmp_agent.reply_delay = 0
    monkeypatch.setattr(snmp_client, "SNMP_TIMEOUT", 1)
    monkeypatch.setattr(snmp_client, "SNMP_OPERATION_BUDGET", 1.5)
    # drop_all acts after the USM check, so first let the credentials match.
    snmp_agent.add_v3_user("ha", "sha256", "authpass1", "aes", "privpass1")
    snmp_agent.drop_all = True
    await _refresh_snmp(hass, entry)
    assert snmp.last_exception.translation_key == "snmp_unreachable"


@pytest.mark.usefixtures("no_snmp_issue_delay")
async def test_entry_from_before_1_4_keeps_the_community_text(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """Entries set up before 1.4 store no snmp_protocol and use v2c."""
    snmp_agent.drop_all = True
    entry = make_entry()
    assert "snmp_protocol" not in entry.options
    await setup_entry(hass, entry)
    for _ in range(2):
        await _refresh_snmp(hass, entry)
    assert _issue(hass, SNMP).translation_key == "snmp_unreachable"


@pytest.mark.usefixtures("no_snmp_issue_delay")
async def test_snmp_outage_after_success_is_no_issue(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry()
    await setup_entry(hass, entry)
    snmp_agent.drop_all = True
    for _ in range(3):
        await _refresh_snmp(hass, entry)
    assert _issue(hass, SNMP) is None


@pytest.mark.usefixtures("no_snmp_issue_delay")
async def test_turning_snmp_off_clears_its_issue(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    snmp_agent.drop_all = True
    entry = make_entry()
    await setup_entry(hass, entry)
    for _ in range(2):
        await _refresh_snmp(hass, entry)
    assert _issue(hass, SNMP) is not None

    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "snmp_enabled": False}
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.state is ConfigEntryState.LOADED
    assert _issue(hass, SNMP) is None


async def test_removing_the_entry_clears_its_issues(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.access_code = "534"
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    assert _issue(hass, ACCESS) is not None
    await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert _issue(hass, ACCESS) is None


async def test_disabling_a_retrying_entry_clears_its_issue(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Review finding: a disabled entry kept "keeps retrying". Setup failed,
    so Home Assistant never calls async_unload_entry on disable."""
    xml_api.access_code = "534"
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    assert entry.state is ConfigEntryState.SETUP_RETRY
    assert _issue(hass, ACCESS) is not None
    await hass.config_entries.async_reload(entry.entry_id)  # a retry: still one watcher
    await hass.async_block_till_done()

    await hass.config_entries.async_set_disabled_by(
        entry.entry_id, ConfigEntryDisabler.USER
    )
    await hass.async_block_till_done()
    assert _issue(hass, ACCESS) is None


async def test_disabling_a_loaded_entry_clears_its_issues(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent,
    no_snmp_issue_delay: None,
) -> None:
    snmp_agent.drop_all = True
    entry = make_entry()
    await setup_entry(hass, entry)
    for _ in range(2):
        await _refresh_snmp(hass, entry)
    assert _issue(hass, SNMP) is not None
    await hass.config_entries.async_set_disabled_by(
        entry.entry_id, ConfigEntryDisabler.USER
    )
    await hass.async_block_till_done()
    assert _issue(hass, SNMP) is None


async def test_reloading_keeps_the_issue(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Only disabling clears: a reload with access still denied keeps it."""
    xml_api.access_code = "534"
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert _issue(hass, ACCESS) is not None
