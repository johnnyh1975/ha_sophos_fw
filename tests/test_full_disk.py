"""Home Assistant can't write our files: disk full, or read-only.

From 2027.1 on ``Store.async_save`` raises WriteError then
(homeassistant/helpers/storage.py, 2027.1.0b0); before, it only logged it.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers.storage import Store
from homeassistant.util.file import WriteError

from custom_components.sophos_firewall import async_setup, setup_journal
from custom_components.sophos_firewall.connection_check import async_check
from custom_components.sophos_firewall.const import DOMAIN

from .conftest import make_entry, setup_entry
from .fake_snmp import FakeSnmpAgent
from .fake_sophos import HOST, FakeSophosApi
from .setup_pages import close, login, names, next_page, scope
from .test_account_flow import ADMIN, _open, _own_account, _scope, _settle
from .test_connection_check import _issue, _update_firmware
from .test_netflow import PORT as NETFLOW_PORT
from .test_setup_flow import leftovers
from .test_setup_syslog import Sender, sender
from .test_syslog import PORT

__all__ = ["sender"]
pytestmark = pytest.mark.usefixtures("full_admin", "no_waiting")


@pytest.fixture
def disk_full(monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """From now on, or after ``saves`` more, nothing of ours is written."""
    def fill(saves: int = 0) -> None:
        async def async_save(self: Store[Any], data: Any) -> None:
            nonlocal saves
            if not self.key.startswith(f"{DOMAIN}."):
                return
            saves -= 1
            if saves < 0:
                raise WriteError("Saving file failed: [Errno 28] No space left on device")

        monkeypatch.setattr(Store, "async_save", async_save)

    return fill


async def test_home_assistant_starts(
    hass: HomeAssistant, xml_api: FakeSophosApi, disk_full: Callable[..., None],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A record that is not needed any more can't be dropped from the file."""
    await _own_account(hass, xml_api)
    journal = setup_journal._journal(hass)  # noqa: SLF001
    await journal.load()
    journal.records["setup_leftover_x"] = {
        "host": HOST, "text": "setup_leftover", "objects": [["User", "homeassistant"]],
    }
    disk_full()
    assert await async_setup(hass, {})
    assert not leftovers(hass)
    assert "Could not save sophos_firewall.setup" in caplog.text


@pytest.mark.parametrize("saves", [0, 1])
async def test_nothing_is_created_that_is_not_written_down(
    hass: HomeAssistant, xml_api: FakeSophosApi, disk_full: Callable[..., None], saves: int
) -> None:
    before = names(xml_api)
    page = await login(hass)
    disk_full(saves)
    result = await next_page(hass, page, scope(way="no_snmp"))
    assert result["step_id"] == "refused"
    await close(hass, result)
    await _settle(hass)
    assert names(xml_api) == before
    assert not leftovers(hass)


async def test_the_setup_ends_well(
    hass: HomeAssistant, xml_api: FakeSophosApi, disk_full: Callable[..., None],
    caplog: pytest.LogCaptureFixture,
) -> None:
    result = await next_page(hass, await login(hass), scope(way="no_snmp"))
    disk_full()
    result = await next_page(hass, result, {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await _settle(hass)
    assert not leftovers(hass)
    assert "never retrieved" not in caplog.text


async def test_what_a_closed_setup_leaves_is_named(
    hass: HomeAssistant, xml_api: FakeSophosApi, disk_full: Callable[..., None]
) -> None:
    result = await next_page(hass, await login(hass), scope(way="no_snmp"))
    xml_api.reject_removes = {"User"}
    disk_full()
    await close(hass, result)
    await _settle(hass)
    [issue] = leftovers(hass)
    assert "- User: homeassistant" in issue.translation_placeholders["objects"]


async def test_an_account_of_a_deleted_entry_is_named(
    hass: HomeAssistant, xml_api: FakeSophosApi, disk_full: Callable[..., None]
) -> None:
    entry = await _own_account(hass, xml_api)
    disk_full()
    await hass.config_entries.async_remove(entry.entry_id)
    await _settle(hass)
    [issue] = leftovers(hass)
    assert issue.translation_key == "account_leftover"


async def test_an_account_is_replaced_all_the_same(
    hass: HomeAssistant, xml_api: FakeSophosApi, disk_full: Callable[..., None]
) -> None:
    entry = await _own_account(hass, xml_api, functions=("rules",), write_access=True)
    result = await next_page(hass, await _open(hass, entry, "change_account"), ADMIN)
    result = await next_page(
        hass, result, _scope(mode="switch", details={"rules": False, "vpn": False})
    )
    disk_full()
    await next_page(hass, result, {})
    await _settle(hass)
    assert "homeassistant-2" in names(xml_api)["User"]
    assert "homeassistant" not in names(xml_api)["User"]
    assert not leftovers(hass)


async def test_an_account_is_removed_all_the_same(
    hass: HomeAssistant, xml_api: FakeSophosApi, disk_full: Callable[..., None]
) -> None:
    entry = await _own_account(hass, xml_api)
    xml_api.reject_removes = {"SNMPv3User"}
    page = await _open(hass, entry, "remove_account")
    disk_full()
    await next_page(hass, page, ADMIN)
    await _settle(hass)
    assert "homeassistant" not in names(xml_api)["User"]
    [issue] = leftovers(hass)
    assert issue.translation_placeholders["objects"] == "- SNMPv3User: homeassistant"


async def test_an_update_is_checked_once(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent,
    disk_full: Callable[..., None], caplog: pytest.LogCaptureFixture,
) -> None:
    entry = make_entry()
    await setup_entry(hass, entry)
    await _settle(hass)
    disk_full()
    xml_api.fail_tags["Interface"] = "599"
    await _update_firmware(hass, entry, snmp_agent, "23.0.0 GA-Build100")
    assert _issue(hass, entry) is not None
    del xml_api.fail_tags["Interface"]
    await async_check(hass, entry)
    assert _issue(hass, entry) is None
    assert "Could not save sophos_firewall.versions" in caplog.text
    assert "never retrieved" not in caplog.text


OBJECTS = (
    "AdministrationProfile", "User", "SNMPv3User", "SNMPAgentConfiguration", "IPHost", "LocalServiceACL",
    "CertificateAuthority", "SyslogServers", "NetFlowConfiguration",
)


@pytest.mark.parametrize("saves", range(len(OBJECTS)))
async def test_what_is_not_written_down_is_not_sent(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, setup_agent: FakeSnmpAgent,
    disk_full: Callable[..., None], saves: int,
) -> None:
    """The first save that fails ends the setup, and everything is as before.

    Each object takes one save, in this order, and only those written down
    are sent, also when they are taken back.
    """
    before, netflow = names(xml_api), list(xml_api.netflow)
    page = await login(hass)
    disk_full(saves)
    result = await next_page(hass, page, scope(
        syslog=True, netflow=True,
        details={"syslog_transport": "tls", "syslog_port": PORT, "netflow_port": NETFLOW_PORT},
    ))
    assert result["step_id"] == "refused"
    await close(hass, result)
    await _settle(hass)
    written = {tag for op, tag in xml_api.requests if tag and op != "get"}
    assert written == set(OBJECTS[:saves])
    assert (names(xml_api), xml_api.netflow) == (before, netflow)
    assert not leftovers(hass)
