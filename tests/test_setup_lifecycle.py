"""The setup when something else happens meanwhile: the browser goes away, a
second dialog changes the entry, Home Assistant is killed, an earlier try left
something. From the second review of the setup (#233).
"""
from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import Any
from unittest.mock import patch
from xml.etree import ElementTree as ET

import pytest
from homeassistant.config_entries import SOURCE_USER, ConfigEntryDisabler
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import MockConfigEntry, async_fire_time_changed

from custom_components.sophos_firewall import setup_flow, setup_journal
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.provisioning import SophosAdminClient
from custom_components.sophos_firewall.sophos_client import (
    SophosConnectionError,
    SophosTimeoutError,
)

from .conftest import CONNECTION, ENTRY_ID, make_entry, setup_entry, start_reconfigure
from .fake_snmp import FakeSnmpAgent
from .fake_sophos import HOST, PASSWORD, FakeSophosApi
from .setup_pages import close, first_page, login, names, next_page, scope, through_progress, to_snmp
from .test_account_flow import ADMIN, _open, _own_account, _scope, _settle
from .test_connection_check import _issue, _pages, _update_firmware
from .test_provisioning import _provisioner, _run, admin
from .test_setup_flow import leftovers

__all__ = ["admin"]
pytestmark = pytest.mark.usefixtures("full_admin", "no_waiting")


def _objects(hass: HomeAssistant) -> list[str]:
    return [(issue.translation_placeholders or {})["objects"] for issue in leftovers(hass)]


# ── The browser is gone ───────────────────────────────────────────────────────


async def _later(hass: HomeAssistant, seconds: float = setup_flow.FORGOTTEN_AFTER) -> None:
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=seconds + 1))
    await _settle(hass)


async def test_browser_gone_while_creating(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """Nobody asks for the page after the progress: tab closed, phone asleep."""
    before = names(xml_api)
    flow = hass.config_entries.flow
    result = await flow.async_configure(
        (await login(hass))["flow_id"], first_page(scope(way="no_snmp"))
    )
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    await _settle(hass)
    assert names(xml_api) != before
    await _later(hass)
    assert names(xml_api) == before
    assert not flow.async_progress()


async def test_browser_gone_while_looking(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    flow = hass.config_entries.flow
    result = await flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    result = await next_page(hass, result, CONNECTION)
    result = await flow.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    await _settle(hass)
    await _later(hass)
    assert not flow.async_progress()  # it held the administrator's password


async def test_browser_gone_while_removing(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = await _own_account(hass, xml_api)
    result = await _open(hass, entry, "remove_account")
    result = await hass.config_entries.flow.async_configure(result["flow_id"], ADMIN)
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    await _settle(hass)
    assert "homeassistant" not in names(xml_api)["User"]
    await _later(hass, setup_flow.REMOVED_AFTER)
    assert hass.config_entries.async_get_entry(entry.entry_id) is None


async def test_a_login_that_stays_has_no_limit(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """The user may be setting up SNMP on the firewall."""
    xml_api.fail_tags["User"] = "599"
    result = await to_snmp(hass, await login(hass))
    await _later(hass)
    assert hass.config_entries.flow.async_progress()
    await close(hass, result)


async def test_login_sent_twice(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = await _own_account(hass, xml_api)
    result = await _open(hass, entry, "change_account")
    flow = hass.config_entries.flow
    xml_api.delay = 0.01
    await asyncio.gather(*(flow.async_configure(result["flow_id"], ADMIN) for _ in range(2)))
    await _settle(hass)
    result = await flow.async_configure(result["flow_id"])
    assert result["step_id"] == "scope_existing"
    await close(hass, result)


async def test_the_administrators_password_is_not_sent_back(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.fail_tags["User"] = "500"
    result = await login(hass)
    assert result["step_id"] == "user"
    assert PASSWORD not in str([key.description for key in result["data_schema"].schema])
    await close(hass, result)


# ── Entries that change while the dialog is open ──────────────────────────────


async def test_an_entry_moved_to_this_firewall_is_not_replaced(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(
        entry, data={**entry.data, "host": "192.0.2.77"}, unique_id="192.0.2.77:4444"
    )
    before = names(xml_api)
    result = await next_page(hass, await login(hass), scope(way="no_snmp"))
    hass.config_entries.async_update_entry(
        entry, data={**entry.data, "host": HOST}, unique_id=f"{HOST}:4444"
    )
    result = await next_page(hass, result, {})
    await _settle(hass)
    assert result["reason"] == "already_configured"
    assert names(xml_api) == before
    assert hass.config_entries.async_entries(DOMAIN) == [entry]


async def test_an_address_changed_meanwhile_is_not_written_back(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _own_account(hass, xml_api)
    before = names(xml_api)
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    result = await next_page(hass, result, _scope())
    hass.config_entries.async_update_entry(
        entry, data={**entry.data, "host": "192.0.2.77"}, unique_id="192.0.2.77:4444"
    )
    result = await next_page(hass, result, {})
    await _settle(hass)
    assert result["reason"] == "setup_expired"
    assert entry.data["host"] == "192.0.2.77"
    assert names(xml_api) == before


async def test_an_account_left_by_version_1_5(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """It kept the unknown key when the user entered another login."""
    entry = await _own_account(hass, xml_api)
    hass.config_entries.async_update_entry(entry, data={**entry.data, "username": "byhand"})
    await _settle(hass)
    result = await entry.start_reconfigure_flow(hass)
    assert result["menu_options"] == ["reconfigure_connection", "new_account"]


async def test_a_certificate_nobody_saw_is_shown_after_disabling_too(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Pinned by an entry from before 1.5.0; the notice is the only sign."""
    entry = MockConfigEntry(
        domain=DOMAIN, entry_id=ENTRY_ID, version=make_entry().version,
        data=dict(CONNECTION), options=dict(make_entry(snmp_enabled=False).options),
    )
    await setup_entry(hass, entry)
    for disabled_by in (ConfigEntryDisabler.USER, None):
        await hass.config_entries.async_set_disabled_by(entry.entry_id, disabled_by)
        await _settle(hass)
    result = await start_reconfigure(hass, entry, "new_account")
    result = await next_page(hass, result, ADMIN)
    assert result["step_id"] == "certificate"
    await close(hass, result)
    await hass.config_entries.async_remove(entry.entry_id)
    assert not ir.async_get(hass).async_get_issue(DOMAIN, f"certificate_pinned_{ENTRY_ID}")


# ── What earlier tries left ───────────────────────────────────────────────────


async def test_no_notice_names_an_account_made_anew(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The user removes what the notice names and sets up again: same names."""
    entry = await _own_account(hass, xml_api)
    await hass.config_entries.async_remove(entry.entry_id)
    await _settle(hass)
    assert "- User: homeassistant" in _objects(hass)[0]
    for tag in ("User", "AdministrationProfile", "SNMPv3User"):
        xml_api.records[tag] = [
            r for r in xml_api.records[tag] if not r["Name"].lower().startswith("home")
        ]
    result = await next_page(hass, await login(hass), scope(way="no_snmp"))
    result = await next_page(hass, result, {})
    await _settle(hass)
    assert result["result"].data["username"] == "homeassistant"
    assert _objects(hass) == ["- SNMPv3User: homeassistant"]  # not made this time


async def test_no_notice_names_an_account_that_came_with_the_second_try(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    result = await login(hass)
    xml_api.timeout_sets, xml_api.ignore_sets = {"User"}, {"User"}
    result = await next_page(hass, result, scope(way="no_snmp"))
    assert result["step_id"] == "refused"
    assert _objects(hass) == ["- User: homeassistant"]
    xml_api.timeout_sets, xml_api.ignore_sets = set(), set()
    result = await next_page(hass, result, {"next_step_id": "look_again"})
    result = await next_page(hass, result, scope(way="no_snmp"))
    result = await next_page(hass, result, {})
    await _settle(hass)
    assert result["result"].data["username"] == "homeassistant"
    assert not leftovers(hass)


async def test_a_zone_opened_before_a_crash_is_named(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Another account with SNMP is there; its zone is another matter."""
    await _own_account(hass, xml_api)
    journal = setup_journal._journal(hass)  # noqa: SLF001
    await journal.load()
    journal.records["setup_leftover_x"] = {
        "host": HOST, "text": "setup_leftover",
        "objects": [["SNMPv3User", "homeassistant-2"], ["Zone", "IoT"]],
    }
    await setup_journal.async_raise_leftovers(hass)
    assert _objects(hass) == ["- SNMPv3User: homeassistant-2\n- Network > Zones: IoT (SNMP)"]


async def test_the_record_outlives_the_unsaved_entry(
    hass: HomeAssistant, xml_api: FakeSophosApi, hass_storage: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A power cut in the second before Home Assistant saves the entry."""
    monkeypatch.setattr(setup_flow, "ENTRY_SAVED_AFTER", 0.2)
    result = await next_page(hass, await login(hass), scope(way="no_snmp"))
    await next_page(hass, result, {})
    await asyncio.sleep(0.05)
    assert "homeassistant" in str(hass_storage["sophos_firewall.setup"]["data"])
    await asyncio.sleep(0.2)
    await _settle(hass)
    assert hass_storage["sophos_firewall.setup"]["data"] == {}


async def test_one_request_at_a_time_after_a_closed_dialog(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The new entry polls while the closed dialog still removes its account."""
    first = await next_page(hass, await login(hass), scope(way="no_snmp"))
    xml_api.fail_tags["User"] = "599"
    second = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert first["step_id"] == "done"
    xml_api.peak_in_flight = 0
    xml_api.delay = 0.05
    hass.config_entries.flow.async_abort(first["flow_id"])
    second = await hass.config_entries.flow.async_configure(second["flow_id"], CONNECTION)
    second = await hass.config_entries.flow.async_configure(second["flow_id"], {})
    second = await to_snmp(hass, second)
    second = await hass.config_entries.flow.async_configure(
        second["flow_id"], {"next_step_id": "no_snmp"}
    )
    assert second["type"] is FlowResultType.CREATE_ENTRY
    await _settle(hass)
    assert xml_api.peak_in_flight == 1


# ── The firewall ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("name", ["Read-Only", "None"])
async def test_a_profile_named_like_a_level_is_no_area(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi,
    monkeypatch: pytest.MonkeyPatch, name: str,
) -> None:
    xml_api.records["AdministrationProfile"].append({"Name": name, "Objects": "Read-Only"})
    sent, post = [], admin._post  # noqa: SLF001

    async def spy(xml: str, label: str = "request", **kwargs: Any) -> ET.Element:
        if label == "Add AdministrationProfile":
            sent.append(xml)
        return await post(xml, label, **kwargs)

    monkeypatch.setattr(admin, "_post", spy)
    await _provisioner(hass, admin, xml_api).create_account()
    found = [e.text for e in ET.fromstring(sent[0]).findall("Set/AdministrationProfile/Name")]
    assert found == ["Home Assistant"]


async def test_an_agent_that_was_not_touched_is_not_switched_off(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The read before the write timed out; then the user switched it on."""
    post, reads = admin._post, 0  # noqa: SLF001

    async def flaky(xml: str, label: str = "request", **kwargs: Any) -> ET.Element:
        nonlocal reads
        if label == "Get SNMPAgentConfiguration":
            reads += 1
            if reads == 2:
                raise SophosTimeoutError("no answer")
        return await post(xml, label, **kwargs)

    monkeypatch.setattr(admin, "_post", flaky)
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)
    assert ("set", "SNMPAgentConfiguration") not in xml_api.requests
    xml_api.records["SNMPAgentConfiguration"][0]["EnableAgent"] = "true"
    await provisioner.set_up_snmp()
    await provisioner.undo()
    assert xml_api.records["SNMPAgentConfiguration"][0]["EnableAgent"] == "true"


@pytest.mark.parametrize("cut_off", ["Remove User", "Set SNMPAgentConfiguration"])
async def test_a_connection_cut_off_is_read_back(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi,
    monkeypatch: pytest.MonkeyPatch, cut_off: str,
) -> None:
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)
    post = admin._post  # noqa: SLF001

    async def cut(xml: str, label: str = "request", **kwargs: Any) -> ET.Element:
        answer = await post(xml, label, **kwargs)
        if label == cut_off:
            raise SophosConnectionError("cut off")
        return answer

    monkeypatch.setattr(admin, "_post", cut)
    assert await provisioner.undo() == []
    assert "homeassistant" not in names(xml_api)["User"]


# ── The check of the connection ───────────────────────────────────────────────


async def test_the_check_leaves_out_what_is_switched_off(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False, poll_xml_dhcp=False)
    await setup_entry(hass, entry)
    xml_api.fail_tags["DHCPServer"] = "599"
    pages = await _pages(hass, entry)
    assert [page["step_id"] for page in pages] == ["check_ok_no_snmp"]


async def test_the_notice_after_an_update_needs_something_new(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry()
    await setup_entry(hass, entry)
    await _settle(hass)
    xml_api.fail_tags["Zone"] = "599"
    await _update_firmware(hass, entry, snmp_agent, "SFOS 22.0.8 MR-8-Build888")
    assert _issue(hass, entry) is not None
    ir.async_delete_issue(hass, DOMAIN, f"after_update_{ENTRY_ID}")
    await _update_firmware(hass, entry, snmp_agent, "SFOS 22.0.9 MR-9-Build999")
    assert _issue(hass, entry) is None


# ── Third review ──────────────────────────────────────────────────────────────


def _flow(hass: HomeAssistant, result: Any) -> Any:
    return hass.config_entries.flow._progress[result["flow_id"]]  # noqa: SLF001


async def test_own_login_forgets_the_administrator(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    result = await next_page(hass, await login(hass), scope(way="own_account"))
    assert result["step_id"] == "own_account"
    xml_api.records["User"].append({"Name": "byhand", "Password": "hand-pass1"})
    with patch(
        "custom_components.sophos_firewall.config_flow.async_test_xml_connection", return_value={}
    ), patch(
        "custom_components.sophos_firewall.own_login.async_try_xml",
        return_value=(None, ("fw", {})),
    ):
        result = await next_page(hass, result, {"username": "byhand", "password": "hand-pass1"})
    assert result["step_id"] == "login_scope_unknown"  # no answer about any type
    await _later(hass)
    flow = _flow(hass, result)
    held = str((flow._connection, flow._entered, flow._pending))
    await close(hass, result)
    assert PASSWORD not in held


async def test_own_login_failure_does_not_send_admin_password(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    result = await next_page(hass, await login(hass), scope(way="own_account"))
    with patch(
        "custom_components.sophos_firewall.config_flow.async_test_xml_connection", return_value={}
    ), patch(
        "custom_components.sophos_firewall.own_login.async_try_xml",
        return_value=("cannot_connect", None),
    ):
        result = await next_page(hass, result, {"username": "byhand", "password": "hand-pass1"})
    assert result["step_id"] == "user"
    shown = str([key.description for key in result["data_schema"].schema])
    await close(hass, result)
    assert PASSWORD not in shown


async def test_limit_is_back_after_a_failed_kept_login(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    xml_api.fail_tags["User"] = "599"
    with patch(
        "custom_components.sophos_firewall.own_login.async_try_xml",
        return_value=("cannot_connect", None),
    ):
        result = await login(hass)
    assert result["step_id"] == "user"
    xml_api.fail_tags.pop("User")
    xml_api.certificate_sha256 = "7a" * 32  # asked again
    result = await next_page(hass, result, CONNECTION)  # now an administrator
    assert result["step_id"] == "certificate"
    await _later(hass)
    assert not hass.config_entries.flow.async_progress()


async def test_old_account_is_recorded_before_the_wait(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch,
    hass_storage: dict[str, Any],
) -> None:
    entry = await _own_account(hass, xml_api)
    monkeypatch.setattr(setup_flow, "ENTRY_SAVED_AFTER", 30)
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    result = await next_page(hass, result, _scope())
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["reason"] == "account_changed"
    await asyncio.sleep(0.1)
    # Home Assistant stops: it cancels background work.
    for tasks in hass.data[setup_flow._CLEANUPS].values():
        for task in list(tasks):
            task.cancel()
    await _settle(hass)
    assert entry.data["username"] == "homeassistant-2"
    assert "homeassistant" in names(xml_api)["User"]
    # the next start
    hass.data.pop(setup_journal._JOURNAL)
    await setup_journal.async_raise_leftovers(hass)
    assert any("- User: homeassistant\n" in o + "\n" for o in _objects(hass)), (
        hass_storage["sophos_firewall.setup"]["data"], _objects(hass))


async def test_entry_removed_right_after_the_setup_is_named(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(setup_flow, "ENTRY_SAVED_AFTER", 0.3)
    result = await next_page(hass, await login(hass), scope(way="no_snmp"))
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    await hass.config_entries.async_remove(result["result"].entry_id)
    assert "- User: homeassistant" in _objects(hass)[0]
    await asyncio.sleep(0.4)
    await _settle(hass)
    assert "homeassistant" in names(xml_api)["User"]
    assert leftovers(hass)


async def test_agent_in_use_is_not_named(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The first try is closed and the agent can't be switched off again; the
    second one makes an account that uses SNMP."""
    result = await next_page(hass, await login(hass), scope())
    assert result["step_id"] == "done"
    switch = SophosAdminClient.switch_snmp_agent

    async def fails(self: Any, on: bool, *args: Any) -> None:
        if not on:
            raise SophosTimeoutError("no answer")
        await switch(self, on, *args)

    monkeypatch.setattr(SophosAdminClient, "switch_snmp_agent", fails)
    await close(hass, result)
    assert _objects(hass) == ["- Administration > SNMP"]
    result = await next_page(hass, await login(hass), scope())
    assert result["step_id"] == "done"
    result = await next_page(hass, result, {})
    await _settle(hass)
    assert result["result"].options["snmp_enabled"]
    shown = _objects(hass)
    hass.data.pop(setup_journal._JOURNAL)  # and at the next start
    await setup_journal.async_raise_leftovers(hass)
    shown = [shown, _objects(hass)]
    await hass.config_entries.async_unload(result["result"].entry_id)
    assert shown == [[], []]


async def test_same_problem_after_it_was_fixed(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry()
    await setup_entry(hass, entry)
    await _settle(hass)
    xml_api.fail_tags["Zone"] = "599"
    await _update_firmware(hass, entry, snmp_agent, "SFOS 22.0.8 MR-8-Build888")
    assert _issue(hass, entry) is not None
    xml_api.fail_tags.pop("Zone")
    [page] = await _pages(hass, entry)
    assert page["step_id"] == "check_ok"
    assert _issue(hass, entry) is None
    xml_api.fail_tags["Zone"] = "599"
    await _update_firmware(hass, entry, snmp_agent, "SFOS 22.0.9 MR-9-Build999")
    assert _issue(hass, entry) is not None


async def test_record_outlives_a_slow_first_setup(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch,
    hass_storage: dict[str, Any],
) -> None:
    """Home Assistant saves a new entry only after its setup."""
    monkeypatch.setattr(setup_flow, "ENTRY_SAVED_AFTER", 0.1)
    result = await next_page(hass, await login(hass), scope(way="no_snmp"))
    xml_api.delay = 0.5  # one read takes longer than the wait
    saves: list[int] = []
    save = hass.config_entries._async_schedule_save
    monkeypatch.setattr(hass.config_entries, "_async_schedule_save", lambda: (saves.append(1), save())[1])
    step = hass.async_create_task(hass.config_entries.flow.async_configure(result["flow_id"], {}))
    await asyncio.sleep(0.3)
    record = str(hass_storage["sophos_firewall.setup"]["data"])
    asked = list(saves)
    xml_api.delay = 0
    await step
    await _settle(hass)
    assert asked or "homeassistant" in record


async def test_host_written_differently(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await _own_account(hass, xml_api)
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    hass.config_entries.async_update_entry(entry, data={**entry.data, "host": "fw.example"})
    journal = setup_journal._journal(hass)
    await journal.load()
    journal.records["setup_leftover_x"] = {
        "host": "FW.example", "text": "setup_leftover", "objects": [["User", "homeassistant"]],
    }
    await setup_journal.async_raise_leftovers(hass)
    assert not _objects(hass)


async def test_limit_does_not_end_a_page_that_is_being_submitted(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Submit in the last seconds; the first setup of the entry takes longer."""
    result = await next_page(hass, await login(hass), scope(way="no_snmp"))
    xml_api.delay = 0.3
    step = hass.async_create_task(hass.config_entries.flow.async_configure(result["flow_id"], {}))
    await asyncio.sleep(0.05)
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=setup_flow.FORGOTTEN_AFTER + 1))
    await asyncio.sleep(0.05)
    xml_api.delay = 0
    assert (await step)["type"] == "create_entry"


async def test_zone_in_use_is_not_named(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    result = await next_page(hass, await login(hass), scope())
    assert result["step_id"] == "done"
    allow = SophosAdminClient.allow_snmp_in_zone

    async def fails(self: Any, zone: str, allowed: bool = True) -> None:
        if not allowed:
            raise SophosTimeoutError("no answer")
        await allow(self, zone, allowed)

    monkeypatch.setattr(SophosAdminClient, "allow_snmp_in_zone", fails)
    await close(hass, result)
    first = _objects(hass)
    assert len(first) == 1
    assert "Zones" in first[0]
    again = {k: v for k, v in scope().items() if k != "allow_zone"}  # the zone is open by now
    result = await next_page(hass, await login(hass), again)
    assert result["step_id"] == "done"
    result = await next_page(hass, result, {})
    await _settle(hass)
    entry = result["result"]
    assert entry.options["snmp_enabled"]
    shown = _objects(hass)
    await hass.config_entries.async_unload(entry.entry_id)
    assert shown == []


async def test_agent_used_by_a_login_by_hand_is_not_named(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry()  # SNMP on, account by hand
    assert entry.options["snmp_enabled"]
    entry.add_to_hass(hass)
    journal = setup_journal._journal(hass)
    await journal.load()
    journal.records["setup_leftover_x"] = {
        "host": HOST, "text": "setup_leftover", "objects": [["SNMPAgentConfiguration", ""]],
    }
    await setup_journal.async_raise_leftovers(hass)
    assert _objects(hass) == []


async def test_new_look_waits_with_host_in_other_case(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    async def never() -> None:
        await asyncio.sleep(0.3)

    a = {"host": "FW.example", "port": 4444, "username": "a", "password": "b", "verify_ssl": True}
    slot = asyncio.Semaphore(1)
    w1 = setup_flow.SetupWork(hass, a, slot=slot)
    w2 = setup_flow.SetupWork(hass, {**a, "host": "fw.example"}, slot=slot)
    task = setup_flow.async_clean_up(hass, w1, never())
    with patch.object(setup_flow, "survey", return_value=None):
        await setup_flow._survey_when_clean(hass, w2, None)
    done = task.done()
    await task
    await w2.close()
    assert done


async def test_limit_does_not_fire_during_a_kept_login(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    result = await next_page(hass, await login(hass), scope(way="own_account"))
    async def slow(*_: Any, **__: Any) -> Any:
        await asyncio.sleep(0.2)
        return None, (None, {})
    with patch("custom_components.sophos_firewall.config_flow.async_test_xml_connection", return_value={}), patch(
        "custom_components.sophos_firewall.own_login.async_try_xml", side_effect=slow
    ):
        step = hass.async_create_task(hass.config_entries.flow.async_configure(
            result["flow_id"], {"username": "byhand", "password": "x"}))
        await asyncio.sleep(0.05)
        async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=setup_flow.FORGOTTEN_AFTER + 1))
        res = await step
    res = await through_progress(hass, res)
    assert res["step_id"] == "login_scope_unknown"
    await close(hass, res)
