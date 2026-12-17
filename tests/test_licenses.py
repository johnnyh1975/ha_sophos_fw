"""Repair issues for expiring and expired subscriptions (R3, #66).

The fake agent's licence table (fake_snmp.sophos_mib): base firewall,
web protection and zero-day subscribed, network protection evaluating, email
protection expired, the rest never subscribed. Each test sets the dates it
needs relative to today, so the result does not depend on the day it runs.
"""
from __future__ import annotations

from datetime import date, timedelta

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util

from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.licenses import parse_expiry

from .conftest import ENTRY_ID, make_entry, setup_entry
from .fake_snmp import SOPHOS, FakeSnmpAgent, Integer, OctetString
from .fake_sophos import HOST, FakeSophosApi

#: Row of each module in sfosXGLicenseDetails (SFOS-FIREWALL-MIB).
ROW = {"base_fw": 1, "net_protect": 2, "web_protect": 3, "mail_protect": 4, "enh_plus": 8}
FAR = "Dec 31 2999"  # home licence on SFOS 22.0.3 (field data, 12.12.2026)


def _issue(hass: HomeAssistant, kind: str, module: str) -> ir.IssueEntry | None:
    return ir.async_get(hass).async_get_issue(DOMAIN, f"{kind}_{module}_{ENTRY_ID}")


def _ours(hass: HomeAssistant) -> set[str]:
    return {
        issue_id for (domain, issue_id) in ir.async_get(hass).issues
        if domain == DOMAIN and issue_id.startswith("license_")
    }


def _set(agent: FakeSnmpAgent, module: str, status: int | None = None, expiry: str | None = None) -> None:
    row = ROW[module]
    if status is not None:
        agent.set(f"{SOPHOS}.5.{row}.1.0", Integer(status))
    if expiry is not None:
        agent.set(f"{SOPHOS}.5.{row}.2.0", OctetString(expiry.encode()))


def _in(days: int) -> tuple[date, str]:
    """A date ``days`` from today and how the agent writes it."""
    day = dt_util.now().date() + timedelta(days=days)
    return day, day.strftime("%b %d %Y")


def _quiet(agent: FakeSnmpAgent) -> None:
    """Every module far from expiry and none expired."""
    for module in ROW:
        _set(agent, module, expiry=FAR)
    _set(agent, "mail_protect", status=3)


async def _refresh(hass: HomeAssistant, entry) -> None:
    snmp = entry.runtime_data.snmp
    snmp.invalidate(*(ep.key for ep in snmp.endpoints))
    await snmp.async_refresh()
    await hass.async_block_till_done()


async def test_expiring_subscription_warns_until_renewed(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    _quiet(snmp_agent)
    day, text = _in(10)
    _set(snmp_agent, "web_protect", expiry=text)
    entry = make_entry()
    await setup_entry(hass, entry)

    issue = _issue(hass, "license_expiring", "web_protect")
    assert issue is not None
    assert issue.translation_key == "license_expiring"
    assert issue.severity is ir.IssueSeverity.WARNING
    assert not issue.is_fixable
    assert issue.translation_placeholders == {
        "title": HOST, "host": HOST, "name": "Web Protection",
        "date": day.isoformat(), "days": "10",
    }
    assert _ours(hass) == {f"license_expiring_web_protect_{ENTRY_ID}"}

    _set(snmp_agent, "web_protect", expiry=_in(375)[1])  # renewed for a year
    await _refresh(hass, entry)
    assert _ours(hass) == set()


async def test_warning_starts_thirty_days_ahead(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    _quiet(snmp_agent)
    _set(snmp_agent, "web_protect", expiry=_in(31)[1])
    _set(snmp_agent, "net_protect", expiry=_in(30)[1])  # evaluating counts too
    entry = make_entry()
    await setup_entry(hass, entry)
    assert _ours(hass) == {f"license_expiring_net_protect_{ENTRY_ID}"}


async def test_date_already_past_but_not_yet_marked_expired(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """The agent may still say "subscribed" on the day after: 0 days left."""
    _quiet(snmp_agent)
    _set(snmp_agent, "base_fw", expiry=_in(-1)[1])
    await setup_entry(hass, make_entry())
    issue = _issue(hass, "license_expiring", "base_fw")
    assert issue is not None
    assert issue.translation_placeholders["days"] == "0"


async def test_expired_subscription_is_an_error_until_renewed(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    _quiet(snmp_agent)
    _set(snmp_agent, "mail_protect", status=4, expiry="Jan 5 2026")
    entry = make_entry()
    await setup_entry(hass, entry)

    issue = _issue(hass, "license_expired", "mail_protect")
    assert issue is not None
    assert issue.translation_key == "license_expired"
    assert issue.severity is ir.IssueSeverity.ERROR
    assert issue.translation_placeholders == {
        "title": HOST, "host": HOST, "name": "Email Protection", "date": "2026-01-05",
    }
    assert _ours(hass) == {f"license_expired_mail_protect_{ENTRY_ID}"}

    _set(snmp_agent, "mail_protect", status=3, expiry=_in(365)[1])
    await _refresh(hass, entry)
    assert _ours(hass) == set()


async def test_expired_without_a_readable_date(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    _quiet(snmp_agent)
    _set(snmp_agent, "mail_protect", status=4, expiry="")
    await setup_entry(hass, make_entry())
    issue = _issue(hass, "license_expired", "mail_protect")
    assert issue is not None
    assert issue.translation_placeholders["date"] == ""


@pytest.mark.parametrize("status", [0, 2, 5])  # none, not subscribed, deactivated
async def test_modules_never_subscribed_raise_nothing(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent, status: int
) -> None:
    _quiet(snmp_agent)
    _set(snmp_agent, "enh_plus", status=status, expiry=_in(5)[1])
    await setup_entry(hass, make_entry())
    assert _ours(hass) == set()


async def test_home_licence_until_2999_and_unreadable_dates_raise_nothing(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    _quiet(snmp_agent)
    _set(snmp_agent, "web_protect", expiry="soon")
    _set(snmp_agent, "base_fw", expiry="")
    await setup_entry(hass, make_entry())
    assert _ours(hass) == set()


async def test_failed_poll_keeps_the_issues(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    _quiet(snmp_agent)
    _set(snmp_agent, "web_protect", expiry=_in(3)[1])
    entry = make_entry()
    await setup_entry(hass, entry)
    assert _ours(hass) == {f"license_expiring_web_protect_{ENTRY_ID}"}

    snmp_agent.drop_all = True
    await _refresh(hass, entry)
    assert not entry.runtime_data.snmp.endpoint_available("licenses")
    assert _ours(hass) == {f"license_expiring_web_protect_{ENTRY_ID}"}


async def test_issues_cleared_when_snmp_or_the_licence_poll_is_turned_off(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    _quiet(snmp_agent)
    _set(snmp_agent, "web_protect", expiry=_in(3)[1])
    entry = make_entry()
    await setup_entry(hass, entry)
    assert _ours(hass)

    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "poll_snmp_licenses": False}
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _ours(hass) == set()

    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "poll_snmp_licenses": True}
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _ours(hass)

    hass.config_entries.async_update_entry(entry, options={**entry.options, "snmp_enabled": False})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _ours(hass) == set()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Dec 31 2999", date(2999, 12, 31)),
        ("Mar 1 2027", date(2027, 3, 1)),
        ("Mar  1 2027", date(2027, 3, 1)),
        (" Mar 01 2027 ", date(2027, 3, 1)),
        ("2027-03-01", None),
        ("", None),
    ],
)
def test_parse_expiry(text: str, expected: date | None) -> None:
    assert parse_expiry(text) == expected


def test_issue_texts_exist_in_every_language() -> None:
    """Both shared texts, with only the placeholders the check fills in."""
    import json
    import re
    from pathlib import Path

    from custom_components.sophos_firewall.issues import LICENSE_EXPIRED, LICENSE_EXPIRING

    base = Path(__file__).parent.parent / "custom_components" / DOMAIN
    files = [base / "strings.json", *sorted((base / "translations").glob("*.json"))]
    assert len(files) == 9
    for path in files:
        issues = json.loads(path.read_text(encoding="utf-8"))["issues"]
        for kind, allowed in (
            (LICENSE_EXPIRING, {"title", "host", "name", "date", "days"}),
            (LICENSE_EXPIRED, {"title", "host", "name", "date"}),
        ):
            for field in ("title", "description"):
                placeholders = set(re.findall(r"{(\w+)}", issues[kind][field]))
                assert placeholders <= allowed, f"{path.name} {kind}.{field}"
                assert "name" in placeholders or field == "description", path.name


async def test_removing_the_entry_clears_its_licence_issues(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    _quiet(snmp_agent)
    _set(snmp_agent, "web_protect", expiry=_in(3)[1])
    _set(snmp_agent, "mail_protect", status=4)
    entry = make_entry()
    await setup_entry(hass, entry)
    assert _ours(hass) == {
        f"license_expiring_web_protect_{ENTRY_ID}", f"license_expired_mail_protect_{ENTRY_ID}",
    }
    await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert _ours(hass) == set()
