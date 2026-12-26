"""Repair issues: raised for problems only the user can fix, cleared on recovery."""
from __future__ import annotations

from datetime import timedelta

import pytest
from freezegun.api import FrozenDateTimeFactory
from homeassistant.config_entries import ConfigEntryDisabler, ConfigEntryState
from homeassistant.const import STATE_UNAVAILABLE
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_fire_time_changed,
)

from custom_components.sophos_firewall.const import DOMAIN, EMPTY_CONFIRMATIONS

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


# ── Missing rights (599 for an object type, #233) ─────────────────────────────

RIGHTS = f"missing_rights_{ENTRY_ID}"


async def _poll_xml(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    """Read everything again, as the next polls would."""
    xml = entry.runtime_data.xml
    xml.invalidate(*(ep.key for ep in xml.endpoints))
    await xml.async_refresh()
    await hass.async_block_till_done()


async def test_missing_rights_are_one_issue_until_granted(
    hass: HomeAssistant, xml_api: FakeSophosApi, caplog: pytest.LogCaptureFixture
) -> None:
    """The answer to a restricted account, measured on SFOS 22.0.3 (#151)."""
    xml_api.fail_tags = {"FirewallRule": "599", "Interface": "599", "DHCPServer": "599"}
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.state is ConfigEntryState.LOADED
    issue = _issue(hass, RIGHTS)
    assert issue is not None
    assert issue.severity is ir.IssueSeverity.WARNING
    assert not issue.is_fixable
    assert issue.translation_placeholders == {
        "title": HOST, "host": HOST, "areas": "- Network\n- Rules and policies",
    }
    warnings = [r.getMessage() for r in caplog.records if "may not read" in r.getMessage()]
    assert len(warnings) == 3
    assert any("FirewallRule" in w and "'Rules and policies'" in w for w in warnings)

    xml_api.fail_tags = {"Interface": "599"}
    await _poll_xml(hass, entry)
    issue = _issue(hass, RIGHTS)
    assert issue is not None and issue.translation_placeholders is not None
    assert issue.translation_placeholders["areas"] == "- Network"

    xml_api.fail_tags = {}
    await _poll_xml(hass, entry)
    assert _issue(hass, RIGHTS) is None


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_right_taken_away_makes_entities_unavailable(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Read as "no rules" it left them "unknown" without a reason."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    await hass.async_block_till_done(wait_background_tasks=True)
    rules = [
        state.entity_id for state in hass.states.async_all("binary_sensor")
        if "_fwrule_" in state.entity_id and state.state != STATE_UNAVAILABLE
    ]
    assert rules
    xml_api.fail_tags = {"FirewallRule": "599"}
    for _ in range(EMPTY_CONFIRMATIONS + 1):
        await _poll_xml(hass, entry)
    for entity_id in rules:
        state = hass.states.get(entity_id)
        assert state is not None and state.state == STATE_UNAVAILABLE, entity_id


async def test_closed_admin_settings_are_no_missing_right(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The smallest profile keeps System closed on purpose (#151)."""
    xml_api.fail_tags = {"AdminSettings": "599"}
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.state is ConfigEntryState.LOADED
    assert _issue(hass, RIGHTS) is None


async def test_missing_right_is_asked_again_at_the_tiers_interval(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory, xml_api: FakeSophosApi
) -> None:
    """Not on every run like an outage: each request takes the firewall seconds."""
    xml_api.fail_tags = {"FirewallRule": "599"}
    await setup_entry(hass, make_entry(snmp_enabled=False))
    await hass.async_block_till_done(wait_background_tasks=True)
    asked = xml_api.count("get", "FirewallRule")
    for _ in range(3):
        await _tick(hass, freezer, 30)
    assert xml_api.count("get", "FirewallRule") == asked
    xml_api.fail_tags = {}
    await _tick(hass, freezer, 600)
    assert xml_api.count("get", "FirewallRule") == asked + 1
    assert _issue(hass, RIGHTS) is None


async def test_ignored_missing_rights_stay_ignored_after_a_reload(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The first refresh reads only a part: it must not clear the issue."""
    xml_api.fail_tags = {"FirewallRule": "599"}
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    await hass.async_block_till_done(wait_background_tasks=True)
    ir.async_ignore_issue(hass, DOMAIN, RIGHTS, True)
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    issue = _issue(hass, RIGHTS)
    assert issue is not None
    assert issue.dismissed_version is not None
