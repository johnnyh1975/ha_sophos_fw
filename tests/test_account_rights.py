"""Other rights for our own account: only its profile changes (#233)."""
from __future__ import annotations

import copy
from typing import Any
from unittest.mock import patch

import pytest
from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import EVENT_DATA_ENTRY_FLOW_PROGRESSED
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.storage import Store
from homeassistant.util.file import WriteError
from pytest_homeassistant_custom_component.common import async_capture_events

from custom_components.sophos_firewall import setup_flow, setup_journal
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.provisioning import Provisioner, SophosAdminClient
from custom_components.sophos_firewall.sophos_client import SophosClient

from .fake_snmp import FakeSnmpAgent
from .fake_sophos import HOST, FakeSophosApi
from .setup_pages import HERE, STRINGS, close, default, names, next_page
from .test_account_flow import ADMIN, _open, _own_account, _scope, _settle
from .test_parental import KIDS, RULE, _add_rule, _switch

pytestmark = pytest.mark.usefixtures("full_admin", "no_waiting")

READS = {area: "Read-Only" for area in ("Firewall", "Objects", "Network", "WebFilter")}


def _page(**changes: Any) -> dict[str, Any]:
    """The rules only, and the account stays."""
    details = {**dict.fromkeys(("objects", "web_filter", "wireless", "vpn", "backup"), False),
               "renew": False, **changes.pop("details", {})}
    return _scope(**{"mode": "switch", "details": details, **changes})


def _profile(api: FakeSophosApi) -> dict[str, Any]:
    return next(p for p in api.records["AdministrationProfile"] if p["Name"] == "Home Assistant")


def _notices(hass: HomeAssistant) -> list[ir.IssueEntry]:
    return [
        issue for issue in ir.async_get(hass).issues.values()
        if issue.translation_key == "rights_unsure"
    ]


async def _entry(hass: HomeAssistant, api: FakeSophosApi, **more: Any) -> Any:
    return await _own_account(hass, api, **{"areas": dict(READS), **more})


async def _to_page(hass: HomeAssistant, entry: Any) -> Any:
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    assert result["step_id"] == "scope_rights"
    return result


async def test_only_the_profile_changes(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = await _entry(hass, xml_api)
    before, users = names(xml_api), copy.deepcopy(xml_api.records["User"])
    data = dict(entry.data)
    result = await _to_page(hass, entry)
    assert result["description_placeholders"]["old_account"] == "homeassistant"
    assert result["description_placeholders"]["old_profile"] == "Home Assistant"
    details = next(v for k, v in result["data_schema"].schema.items() if k == "details")
    assert default(next(k for k in details.schema.schema if k == "renew")) is False
    result = await next_page(hass, result, _page())
    assert result["reason"] == "rights_changed"  # no page more
    await _settle(hass)
    assert names(xml_api) == before
    assert xml_api.records["User"] == users
    assert _profile(xml_api)["Firewall"] == "Read-Write"
    assert _profile(xml_api)["Objects"] == "Read-Only"
    assert entry.data == {**data, "firewall_name": entry.data["firewall_name"], "account": {
        **data["account"], "functions": ["rules"],
    }}
    assert entry.options["write_access"]
    assert entry.state is ConfigEntryState.LOADED
    assert entry.runtime_data.xml.last_update_success
    assert xml_api.peak_in_flight == 1
    assert not _notices(hass)
    # and back to reading only
    result = await next_page(hass, await _to_page(hass, entry), _page(mode="view"))
    assert result["reason"] == "rights_changed"
    await _settle(hass)
    assert _profile(xml_api)["Firewall"] == "Read-Only"
    assert not entry.options["write_access"]
    assert entry.data["account"]["functions"] == []


async def test_the_same_rights_are_not_written(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_agent: FakeSnmpAgent
) -> None:
    """Who only wants SNMP keeps account and profile untouched."""
    entry = await _entry(hass, xml_api)
    result = await next_page(hass, await _to_page(hass, entry), _page(mode="view", snmp=True))
    assert result["reason"] == "rights_changed"
    await _settle(hass)
    assert xml_api.count("set", "AdministrationProfile") == 0
    assert xml_api.count("set", "User") == 0
    assert entry.options["snmp_v3_user"] == "homeassistant-2"
    assert entry.data["username"] == "homeassistant"


@pytest.mark.parametrize("changes", [{"renew": True}, {"address": "192.0.2.11"}])
async def test_a_new_account_all_the_same(
    hass: HomeAssistant, xml_api: FakeSophosApi, changes: dict[str, Any]
) -> None:
    """For a new password or another address."""
    entry = await _entry(hass, xml_api)
    xml_api.client_address = changes.get("address", HERE)
    result = await next_page(hass, await _to_page(hass, entry), _page(details=changes))
    assert result["step_id"] == "done"
    result = await next_page(hass, result, {})
    assert result["reason"] == "account_changed"
    await _settle(hass)
    assert entry.data["username"] == "homeassistant-2"
    assert "homeassistant" not in names(xml_api)["User"]


async def test_the_address_the_account_may_use_is_shown(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """In a container Home Assistant sees another one than the firewall."""
    entry = await _entry(hass, xml_api)
    user = next(u for u in xml_api.records["User"] if u["Name"] == "homeassistant")
    user["AdminAccessNodeList"] = {"IPAddress": "198.51.100.7"}
    xml_api.client_address = "198.51.100.7"
    result = await _to_page(hass, entry)
    details = next(v for k, v in result["data_schema"].schema.items() if k == "details")
    assert default(next(k for k in details.schema.schema if k == "address")) == "198.51.100.7"
    result = await next_page(hass, result, _page(details={"address": "198.51.100.7"}))
    assert result["reason"] == "rights_changed"
    await _settle(hass)


@pytest.mark.parametrize("change", [
    lambda api: api.records["User"][-1].update(Profile="Audit Admin"),
    lambda api: api.records["User"].append(
        {"Name": "else", "Username": "else", "Profile": "Home Assistant"}),
    lambda api: api.records["User"].pop(),
])
async def test_changed_by_hand_takes_a_new_account(
    hass: HomeAssistant, xml_api: FakeSophosApi, change: Any
) -> None:
    """Another profile, a profile somebody else uses too, or no account."""
    entry = await _entry(hass, xml_api)
    entry.runtime_data.xml.update_interval = None
    change(xml_api)
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    assert result["step_id"] == "scope_existing"
    await close(hass, result)


async def test_a_refused_account_takes_a_new_one(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _entry(hass, xml_api)
    result = await entry.start_reauth_flow(hass)
    result = await next_page(hass, result, ADMIN)
    assert result["step_id"] == "scope_existing"
    await close(hass, result)


# ── What fails is taken back ─────────────────────────────────────────────────


async def test_refused_rights(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = await _entry(hass, xml_api)
    before = copy.deepcopy(_profile(xml_api))
    xml_api.reject_sets = {"AdministrationProfile"}
    result = await next_page(hass, await _to_page(hass, entry), _page())
    assert result["step_id"] == "refused_rights"
    assert result["menu_options"] == ["look_again", "renew_account"]
    assert _profile(xml_api) == before
    assert not _notices(hass)
    # A new account with what was chosen is the way out.
    xml_api.reject_sets = set()
    result = await next_page(hass, result, {"next_step_id": "renew_account"})
    assert result["step_id"] == "scope_rights"
    suggested = next(k for k in result["data_schema"].schema if k == "details")
    details = result["data_schema"].schema[suggested].schema.schema
    assert next(k for k in details if k == "renew").description["suggested_value"] is True
    result = await next_page(hass, result, _page(details={"renew": True}))
    assert result["step_id"] == "done"
    await close(hass, result)
    assert dict(entry.data)["username"] == "homeassistant"


async def test_the_login_fails_with_the_new_rights(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Changed on the firewall, then something goes wrong: as it was, field
    for field."""
    entry = await _entry(hass, xml_api)
    entry.runtime_data.xml.update_interval = None
    before, data = copy.deepcopy(_profile(xml_api)), dict(entry.data)
    page = await _to_page(hass, entry)
    user = next(u for u in xml_api.records["User"] if u["Name"] == "homeassistant")
    user["Password"] = "by-hand1"
    result = await next_page(hass, page, _page())
    assert result["step_id"] == "refused_rights"
    assert xml_api.count("set", "AdministrationProfile") == 2
    assert _profile(xml_api) == before
    assert dict(entry.data) == data
    assert not _notices(hass)
    await close(hass, result)


async def test_other_rights_stored_than_sent(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = await _entry(hass, xml_api)
    xml_api.ignore_sets = {"AdministrationProfile"}
    result = await next_page(hass, await _to_page(hass, entry), _page())
    assert result["step_id"] == "refused_rights"
    assert "other rights" in result["description_placeholders"]["error"]
    await close(hass, result)


async def test_a_lost_answer_is_read_back(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = await _entry(hass, xml_api)
    xml_api.timeout_sets = {"AdministrationProfile"}
    result = await next_page(hass, await _to_page(hass, entry), _page())
    assert result["reason"] == "rights_changed"
    await _settle(hass)
    assert xml_api.count("set", "AdministrationProfile") == 1  # never sent again
    assert _profile(xml_api)["Firewall"] == "Read-Write"


@pytest.mark.parametrize("late", [False, True])
async def test_new_rights_the_firewall_never_confirmed_are_named(
    hass: HomeAssistant, xml_api: FakeSophosApi, late: bool
) -> None:
    """Without an answer and with the old rights on every read-back, the
    firewall may still carry the write out (#46): the notice stays."""
    entry = await _entry(hass, xml_api)
    page = await _to_page(hass, entry)
    xml_api.timeout_sets = xml_api.ignore_sets = {"AdministrationProfile"}
    real = Provisioner.undo

    async def undo(self: Provisioner) -> Any:
        xml_api.timeout_sets = xml_api.ignore_sets = set()
        if late:  # carried out before it is taken back: then it can be
            _profile(xml_api)["Firewall"] = "Read-Write"
        return await real(self)

    with patch.object(Provisioner, "undo", undo):
        result = await next_page(hass, page, _page())
    assert result["step_id"] == "refused_rights"
    assert _profile(xml_api)["Firewall"] == "Read-Only"
    assert len(_notices(hass)) == (0 if late else 1)
    # Chosen again: then it is known what the profile allows.
    result = await next_page(hass, result, {"next_step_id": "look_again"})
    result = await next_page(hass, result, _page())
    assert result["reason"] == "rights_changed"
    await _settle(hass)
    assert not _notices(hass)


async def test_areas_the_account_cannot_read_are_named(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await _entry(hass, xml_api)
    page = await _to_page(hass, entry)
    with patch.object(SophosClient, "check_rights", return_value=({}, ("Network > DHCP",))):
        result = await next_page(hass, page, _page())
    assert result["reason"] == "rights_changed_partly"
    assert result["description_placeholders"] == {"areas": "- Network > DHCP"}
    assert "{areas}" in STRINGS["config"]["abort"]["rights_changed_partly"]
    await _settle(hass)
    assert entry.data["account"]["functions"] == ["rules"]


async def test_closed_while_the_rights_change(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = await _entry(hass, xml_api)
    before, data = copy.deepcopy(_profile(xml_api)), dict(entry.data)
    page = await _to_page(hass, entry)
    result = await hass.config_entries.flow.async_configure(page["flow_id"], {
        **_page(), "details": {k: v for k, v in _page()["details"].items()
                               if not k.startswith("syslog")},
    })
    assert result["progress_action"] == "set_rights"
    await close(hass, result)
    assert _profile(xml_api) == before
    assert dict(entry.data) == data
    assert not _notices(hass)


async def test_old_rights_that_do_not_come_back_are_named(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The notice goes once the rights are set again."""
    entry = await _entry(hass, xml_api)
    page = await _to_page(hass, entry)

    async def broken(_self: SophosClient) -> Any:
        xml_api.reject_sets = {"AdministrationProfile"}
        raise setup_flow.SophosError("cut off")

    with patch.object(SophosClient, "check_rights", broken):
        result = await next_page(hass, page, _page())
    assert result["step_id"] == "refused_rights"
    [issue] = _notices(hass)
    assert issue.translation_placeholders == {
        "host": HOST, "objects": "- AdministrationProfile: Home Assistant",
    }
    texts = STRINGS["issues"]["rights_unsure"]
    assert (texts["title"] + texts["description"]).format(**issue.translation_placeholders)
    assert HOST not in str(issue.to_json())
    xml_api.reject_sets = set()
    result = await next_page(hass, result, {"next_step_id": "look_again"})
    result = await next_page(hass, result, _page(mode="view"))
    assert result["reason"] == "rights_changed"
    await _settle(hass)
    assert not _notices(hass)
    assert _profile(xml_api)["Firewall"] == "Read-Only"
    assert entry.data["account"]["functions"] == []


async def test_changed_meanwhile_by_somebody_else(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Then neither the old rights nor ours are written over it."""
    entry = await _entry(hass, xml_api)
    page = await _to_page(hass, entry)

    async def broken(_self: SophosClient) -> Any:
        _profile(xml_api)["Objects"] = "Read-Write"
        raise setup_flow.SophosError("cut off")

    with patch.object(SophosClient, "check_rights", broken):
        result = await next_page(hass, page, _page())
    assert result["step_id"] == "refused_rights"
    assert _profile(xml_api)["Objects"] == "Read-Write"
    assert xml_api.count("set", "AdministrationProfile") == 1
    assert _notices(hass)  # they are not the ones chosen here either
    await close(hass, result)


@pytest.mark.parametrize("gone", ["profile", "account"])
async def test_changed_between_the_look_and_the_change(
    hass: HomeAssistant, xml_api: FakeSophosApi, gone: str
) -> None:
    entry = await _entry(hass, xml_api)
    page = await _to_page(hass, entry)
    if gone == "profile":
        xml_api.records["AdministrationProfile"].remove(_profile(xml_api))
        result = await next_page(hass, page, _page())
        assert result["step_id"] == "refused_rights"
        await close(hass, result)
        return
    before = copy.deepcopy(_profile(xml_api))  # another dialog stored other functions
    hass.config_entries.async_update_entry(entry, data={
        **entry.data, "account": {**entry.data["account"], "functions": ["vpn"]},
    })
    await _settle(hass)
    result = await next_page(hass, page, _page())
    assert result["reason"] == "setup_expired"
    await _settle(hass)
    assert _profile(xml_api) == before
    assert entry.data["account"]["functions"] == ["vpn"]


@pytest.mark.parametrize("stored", [False, True])
async def test_a_stop_halfway(
    hass: HomeAssistant, xml_api: FakeSophosApi, stored: bool
) -> None:
    """The notice comes at the next start, unless the entry has the rights."""
    entry = await _entry(hass, xml_api, functions=("rules",) if stored else ())
    journal = setup_journal._journal(hass)  # noqa: SLF001
    await journal.load()
    journal.records["rights_unsure_x"] = {
        "host": HOST.upper(), "text": "rights_unsure", "functions": ["rules"],
        "objects": [["AdministrationProfile", "Home Assistant"]],
    }
    await setup_journal.async_raise_leftovers(hass)
    assert len(_notices(hass)) == (0 if stored else 1)
    # Without the account nobody needs to know.
    hass.config_entries.async_update_entry(
        entry, data={k: v for k, v in entry.data.items() if k != "account"}
    )
    await setup_journal.async_raise_leftovers(hass)
    assert not _notices(hass)
    assert not journal.records


async def test_noted_before_the_change(
    hass: HomeAssistant, xml_api: FakeSophosApi, hass_storage: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A power cut right then would leave nothing else that tells of it."""
    entry = await _entry(hass, xml_api)
    monkeypatch.setattr(setup_flow, "ENTRY_SAVED_AFTER", 0.2)
    replace_profile, noted = SophosAdminClient._replace_profile, []  # noqa: SLF001

    async def spy(self: SophosAdminClient, *args: Any) -> None:
        noted.extend(hass_storage["sophos_firewall.setup"]["data"].values())
        await replace_profile(self, *args)

    with patch.object(SophosAdminClient, "_replace_profile", spy):
        result = await next_page(hass, await _to_page(hass, entry), _page())
    assert result["reason"] == "rights_changed"
    assert noted == [{
        "host": HOST, "text": "rights_unsure", "functions": ["rules"],
        "objects": [["AdministrationProfile", "Home Assistant"]],
    }]
    await _settle(hass)
    assert hass_storage["sophos_firewall.setup"]["data"] == {}


async def test_the_browser_asks_once_for_the_end(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The dialog ends right after its progress. With a second, short phase
    the browser was told twice, and its second look found no dialog any more:
    "Invalid flow specified" (seen in the demo, HA 2026.10)."""
    entry = await _entry(hass, xml_api)
    page = await _to_page(hass, entry)
    told = async_capture_events(hass, EVENT_DATA_ENTRY_FLOW_PROGRESSED)
    result = await next_page(hass, page, _page())
    assert result["reason"] == "rights_changed"
    assert len(told) == 1
    await _settle(hass)


@pytest.mark.parametrize("scope", [{"mode": "view"}, {"details": {"rules": False}}])
@pytest.mark.parametrize("timed", [False, True])
async def test_the_rules_right_stays_while_a_child_needs_its_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi, scope: dict[str, Any], timed: bool
) -> None:
    """Without it a blocked child would stay offline, and one allowed for a
    while would never be blocked again."""
    _add_rule(xml_api)
    entry = await _entry(
        hass, xml_api, functions=("rules",), areas={**READS, "Firewall": "Read-Write"},
        write_access=True, poll_xml_mac_hosts=True, parental_rule=RULE,
        parental_devices=["Kids Devices"],
    )
    await _switch(hass, KIDS, False)
    if timed:
        await hass.services.async_call(DOMAIN, "set_internet_access", {
            "entity_id": KIDS, "allowed": True, "duration": "01:00:00",
        }, blocking=True)
        await _settle(hass)
    result = await next_page(hass, await _to_page(hass, entry), _page(**scope))
    error = "parental_timer_running" if timed else "parental_still_blocked"
    assert (result["step_id"], result["errors"]) == ("scope_rights", {"base": error})
    assert result["description_placeholders"]["names"] == "Kids Devices"
    assert "{names}" in STRINGS["config"]["error"][error]
    assert _profile(xml_api)["Firewall"] == "Read-Write"
    await _switch(hass, KIDS, True)
    result = await next_page(hass, result, _page(**scope))
    assert result["reason"] == "rights_changed"
    await _settle(hass)


async def test_rights_that_are_not_written_down_are_not_changed(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Disk full, as Home Assistant 2027.1 reports it (test_full_disk.py)."""
    entry = await _entry(hass, xml_api)
    page = await _to_page(hass, entry)
    before = copy.deepcopy(_profile(xml_api))

    async def async_save(*_: Any) -> None:
        raise WriteError("Saving file failed: [Errno 28] No space left on device")

    monkeypatch.setattr(Store, "async_save", async_save)
    result = await next_page(hass, page, _page())
    assert result["step_id"].startswith("refused")
    await close(hass, result)
    await _settle(hass)
    assert _profile(xml_api) == before
    assert xml_api.count("set", "AdministrationProfile") == 0
    assert not _notices(hass)
