"""NetFlow from the setup dialog (#125): the tick, the preview, the list.

The firewall keeps all NetFlow servers in one record, so every change writes
the others back too. Their fate is what most of these tests look at.
"""
from __future__ import annotations

import asyncio
import socket
import xml.etree.ElementTree as ET
from typing import Any
from unittest.mock import patch

import pytest
from homeassistant.config_entries import (
    SOURCE_REAUTH,
    SOURCE_RECONFIGURE,
    ConfigEntry,
    ConfigEntryState,
)
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from custom_components.sophos_firewall import netflow_servers, provisioning
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.diagnostics import async_get_config_entry_diagnostics
from custom_components.sophos_firewall.netflow_servers import NetflowServer
from custom_components.sophos_firewall.provisioning import SophosAdminClient

from .fake_sophos import HOST, PASSWORD, FakeSophosApi
from .setup_pages import (
    ALL,
    HERE,
    close,
    first_page,
    login,
    names,
    next_page,
    scope,
    through_progress,
)
from .test_netflow import PORT, RECEPTION, datagram, send
from .test_setup_syslog import leftovers, start_reconfigure
from .test_syslog import port_is_free, state

TAG = "NetFlowConfiguration"
OTHERS = [("Collector", "192.0.2.50", "2055"), ("ntop & co", "192.0.2.51", "9996")]
OURS = ("HomeAssistant", HERE, str(PORT))
LABEL = f"HomeAssistant ({HERE}:{PORT})"


pytestmark = pytest.mark.usefixtures("socket_enabled", "full_admin", "no_waiting")


@pytest.fixture(autouse=True)
def _others(xml_api: FakeSophosApi) -> None:
    """Two servers of somebody else are on the firewall."""
    xml_api.netflow = list(OTHERS)


def netflow_scope(port: int = PORT, **changes: Any) -> dict[str, Any]:
    details = {"netflow_port": port, **changes.pop("details", {})}
    return scope(netflow=True, details=details, **{"way": "no_snmp", **changes})


def answer(*servers: tuple[str, ...]) -> str:
    """What the firewall sends for this list."""
    fake = FakeSophosApi()
    fake.netflow = list(servers)
    return fake._netflow()  # noqa: SLF001


def lost(hass: HomeAssistant) -> list[str]:
    """The user's servers that notices name as missing."""
    return [
        (issue.translation_placeholders or {})["objects"]
        for issue in ir.async_get(hass).issues.values()
        if issue.translation_key == "netflow_servers_lost"
    ]


@pytest.fixture
def losing(xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch) -> FakeSophosApi:
    """A firewall that loses a server with every change."""
    store = xml_api._set_netflow  # noqa: SLF001

    def losing_one(elem: ET.Element) -> str:
        reply = store(elem)
        xml_api.netflow = [server for server in xml_api.netflow if server[0] != "Collector"]
        return reply

    monkeypatch.setattr(xml_api, "_set_netflow", losing_one)
    return xml_api


async def remove_account(hass: HomeAssistant, entry: ConfigEntry) -> None:
    result = await start_reconfigure(hass, entry, "remove_account")
    await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    await hass.async_block_till_done(wait_background_tasks=True)


async def own_entry(hass: HomeAssistant) -> ConfigEntry:
    result = await next_page(hass, await login(hass), netflow_scope())
    assert result["step_id"] == "done"
    entry: ConfigEntry = (await next_page(hass, result, {}))["result"]
    await hass.async_block_till_done(wait_background_tasks=True)
    return entry


async def change(hass: HomeAssistant, entry: ConfigEntry, port: int = PORT, **values: Any) -> Any:
    result = await start_reconfigure(hass, entry, "change_account")
    result = await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    assert result["step_id"] in ("scope_existing", "scope_rights")
    details = {**ALL, "address": HERE, "syslog_transport": "udp", "syslog_port": 5140,
               "netflow_port": port, **values.pop("details", {})}
    return await next_page(hass, result, {
        "mode": "view", "snmp": False, "allow_zone": True, "syslog": False, "netflow": True,
        "details": details, **values,
    })


# ── A new firewall ───────────────────────────────────────────────────────────


async def test_from_the_tick_to_the_sensor(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    result = await next_page(hass, await login(hass), netflow_scope(), confirm=False)
    assert result["step_id"] == "preview_netflow"
    assert result["description_placeholders"] == {
        "name": "HomeAssistant", "address": HERE, "port": str(PORT),
        "others": "`Collector`, `ntop & co`",
    }
    assert not [op for op, _ in xml_api.requests if op != "get"]
    result = await next_page(hass, result, {"next_step_id": "write"})
    assert result["step_id"] == "done"
    assert result["description_placeholders"]["netflow_server"] == "HomeAssistant"
    assert xml_api.netflow == [*OTHERS, OURS]

    entry = (await next_page(hass, result, {}))["result"]
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["netflow_enabled"]
    assert entry.options["netflow_port"] == PORT
    assert entry.options["netflow_source"] == ""
    assert entry.data["account"]["netflow_server"] == LABEL
    await send(hass, datagram())
    assert state(hass, RECEPTION).state == "on"
    assert xml_api.peak_in_flight == 1
    shown = await async_get_config_entry_diagnostics(hass, entry)
    assert shown["entry"]["data"]["account"]["netflow_server"] == "**REDACTED**"
    assert not leftovers(hass)
    await hass.config_entries.async_unload(entry.entry_id)


async def test_it_is_off_by_default(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    result = await login(hass)
    tick = next(k for k in result["data_schema"].schema if k == "netflow")
    assert tick.default() is False
    result = await next_page(hass, result, scope(way="no_snmp"))
    entry = (await next_page(hass, result, {}))["result"]
    assert xml_api.netflow == OTHERS
    assert TAG not in {tag for _, tag in xml_api.requests}
    assert "netflow_enabled" not in entry.options
    assert "netflow_server" not in entry.data["account"]


async def test_the_first_server_and_back_to_none(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.netflow = []
    result = await next_page(hass, await login(hass), netflow_scope(), confirm=False)
    assert result["description_placeholders"]["others"] == "–"
    result = await next_page(hass, result, {"next_step_id": "write"})
    assert xml_api.netflow == [OURS]
    await close(hass, result)
    assert xml_api.netflow == []
    assert not leftovers(hass)


async def test_syslog_and_netflow_have_a_preview_each(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    result = await next_page(hass, await login(hass), netflow_scope(syslog=True), confirm=False)
    assert result["step_id"] == "preview_syslog"
    assert result["menu_options"] == ["preview_netflow", "scope"]
    result = await next_page(hass, result, {"next_step_id": "preview_netflow"}, confirm=False)
    assert result["step_id"] == "preview_netflow"
    assert result["menu_options"] == ["write", "scope"]
    result = await next_page(hass, result, {"next_step_id": "scope"})
    assert result["step_id"] == "scope"
    assert not [op for op, _ in xml_api.requests if op != "get"]
    same = netflow_scope(syslog=True, details={"syslog_port": PORT})
    result = await next_page(hass, result, same)
    assert result["errors"] == {"base": "port_used_twice"}


async def test_closing_keeps_the_others(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    before = names(xml_api)
    result = await next_page(hass, await login(hass), netflow_scope())
    xml_api.netflow.insert(0, ("Meanwhile", "192.0.2.52", "2055"))  # made by hand now
    await close(hass, result)
    assert xml_api.netflow == [("Meanwhile", "192.0.2.52", "2055"), *OTHERS]
    assert names(xml_api) == before
    assert not leftovers(hass)


# ── What can go wrong with the list ──────────────────────────────────────────


@pytest.mark.parametrize(
    ("there", "error", "said"),
    [
        ([("by hand", HERE, str(PORT))], "netflow_server_exists", "'by hand'"),
        (
            [(f"C{n}", "192.0.2.50", str(2055 + n)) for n in range(5)],
            "netflow_servers_full", "limit",
        ),
    ],
)
async def test_a_list_that_can_not_take_it(
    hass: HomeAssistant, xml_api: FakeSophosApi, there: list[tuple[str, ...]], error: str,
    said: str,
) -> None:
    """Said on the page itself, and again if it came after the preview."""
    xml_api.netflow = list(there)
    result = await next_page(hass, await login(hass), netflow_scope())
    assert (result["step_id"], result["errors"]) == ("scope", {"base": error})
    xml_api.netflow = []
    result = await next_page(hass, result, netflow_scope(), confirm=False)
    xml_api.netflow = list(there)
    result = await next_page(hass, result, {"next_step_id": "write"})
    assert result["step_id"] == "netflow_missing"
    assert said in result["description_placeholders"]["error"]
    assert xml_api.count("set", TAG) == 0
    assert "homeassistant" in names(xml_api)["User"]
    finish = {"next": "finish", "netflow_port": PORT}
    result = await next_page(hass, result, finish)
    assert result["step_id"] == "done"
    entry = (await next_page(hass, result, {}))["result"]
    assert "netflow_enabled" not in entry.options
    assert "netflow_server" not in entry.data["account"]
    assert xml_api.netflow == there


async def test_a_name_taken_after_the_preview(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    result = await next_page(hass, await login(hass), netflow_scope(), confirm=False)
    xml_api.netflow.append(("homeassistant", "192.0.2.53", "2055"))
    result = await next_page(hass, result, {"next_step_id": "write"})
    assert result["step_id"] == "netflow_missing"
    assert xml_api.count("set", TAG) == 0
    again = {"next": "retry", "netflow_port": PORT}
    result = await next_page(hass, result, again, confirm=False)
    assert result["description_placeholders"]["name"] == "HomeAssistant_2"
    result = await next_page(hass, result, {"next_step_id": "netflow_missing"})
    assert result["step_id"] == "netflow_missing"
    result = await next_page(hass, result, again)
    assert result["step_id"] == "done"
    assert [server[0] for server in xml_api.netflow][-2:] == ["homeassistant", "HomeAssistant_2"]


@pytest.mark.parametrize(
    "answer",
    [
        # A field is missing for one of them.
        "<NetFlowConfiguration><Server><ServerName>a</ServerName><ServerName>b</ServerName>"
        "<NetflowServer>192.0.2.1</NetflowServer><NetflowServerPort>1</NetflowServerPort>"
        "</Server></NetFlowConfiguration>",
        # A field nobody knows would be lost.
        "<NetFlowConfiguration><Server><ServerName>a</ServerName><NetflowServer>192.0.2.1"
        "</NetflowServer><NetflowServerPort>1</NetflowServerPort><Version>9</Version></Server>"
        "</NetFlowConfiguration>",
        "<NetFlowConfiguration><Server><ServerName>a</ServerName><NetflowServer/>"
        "<NetflowServerPort>1</NetflowServerPort></Server></NetFlowConfiguration>",
        # Written back, the spaces might be lost.
        "<NetFlowConfiguration><Server><ServerName> a </ServerName><NetflowServer>192.0.2.1"
        "</NetflowServer><NetflowServerPort>1</NetflowServerPort></Server></NetFlowConfiguration>",
        # None at all is no record at all.
        "<NetFlowConfiguration/>",
        "<NetFlowConfiguration><Server/></NetFlowConfiguration>",
        '<NetFlowConfiguration><Server/><Status code="500">failed</Status></NetFlowConfiguration>',
        '<NetFlowConfiguration><Status code="500">failed</Status></NetFlowConfiguration>',
        "<NetFlowConfiguration/><NetFlowConfiguration/>",
    ],
)
async def test_a_list_that_is_not_clear_is_not_written(
    hass: HomeAssistant, xml_api: FakeSophosApi, answer: str
) -> None:
    result = await login(hass)
    xml_api.netflow_answers = [answer]
    result = await next_page(hass, result, netflow_scope())
    assert (result["step_id"], result["errors"]) == ("scope", {"base": "servers_unreadable"})
    result = await next_page(hass, result, netflow_scope(), confirm=False)
    xml_api.netflow_answers = [answer]
    result = await next_page(hass, result, {"next_step_id": "write"})
    assert result["step_id"] == "netflow_missing"
    xml_api.netflow_answers = [answer]
    result = await next_page(hass, result, {"next": "retry", "netflow_port": PORT})
    assert result["step_id"] == "netflow_missing"
    assert xml_api.count("set", TAG) == 0
    assert xml_api.netflow == OTHERS


async def test_one_answer_without_the_list_is_not_believed(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """An empty list looks just like that; the others would be lost."""
    result = await next_page(hass, await login(hass), netflow_scope(), confirm=False)
    xml_api.netflow_answers = [""]
    result = await next_page(hass, result, {"next_step_id": "write"})
    assert result["step_id"] == "done"
    assert xml_api.netflow == [*OTHERS, OURS]


async def test_a_list_that_lost_a_server_is_not_written(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Not even twice without the list: the preview had shown two servers."""
    result = await next_page(hass, await login(hass), netflow_scope(), confirm=False)
    xml_api.netflow_answers = ["", ""]
    result = await next_page(hass, result, {"next_step_id": "write"})
    assert result["step_id"] == "netflow_missing"
    assert "Collector (192.0.2.50:2055)" in result["description_placeholders"]["error"]
    assert xml_api.count("set", TAG) == 0
    # The next try shows the list again.
    del xml_api.netflow[0]
    again = {"next": "retry", "netflow_port": PORT}
    result = await next_page(hass, result, again, confirm=False)
    assert result["description_placeholders"]["others"] == "`ntop & co`"
    result = await next_page(hass, result, {"next_step_id": "write"})
    assert xml_api.netflow == [OTHERS[1], OURS]


@pytest.mark.parametrize("how", ["200", "500", "timeout"])
async def test_the_firewall_loses_a_server(
    hass: HomeAssistant, losing: FakeSophosApi, how: str
) -> None:
    """Named in the dialog and in a notice. Nothing more is written to a list
    that is not whole, so ours stays and is named too."""
    result = await login(hass)
    if how == "500":
        losing.lying_sets = {TAG}
    elif how == "timeout":
        losing.timeout_sets = {TAG}
    result = await next_page(hass, result, netflow_scope())
    assert result["step_id"] == "netflow_missing"
    assert "Collector (192.0.2.50:2055)" in result["description_placeholders"]["error"]
    [notice] = lost(hass)
    assert "Collector (192.0.2.50:2055)" in notice
    assert "HomeAssistant" not in notice
    await close(hass, result)
    assert losing.count("set", TAG) == 1
    assert losing.netflow == [OTHERS[1], OURS]
    assert leftovers(hass) == ["- Administration > NetFlow: " + LABEL]


async def test_a_list_that_is_whole_only_later(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Read while the change is still being applied."""
    result = await login(hass)
    store = xml_api._set_netflow  # noqa: SLF001

    def slowly(elem: ET.Element) -> str:
        reply = store(elem)
        xml_api.netflow_answers = [answer(OTHERS[1], OURS)] * 3
        return reply

    monkeypatch.setattr(xml_api, "_set_netflow", slowly)
    result = await next_page(hass, result, netflow_scope())
    assert result["step_id"] == "done"
    assert xml_api.count("set", TAG) == 1
    assert xml_api.netflow == [*OTHERS, OURS]
    assert not lost(hass)


@pytest.mark.parametrize("loses", [False, True])
@pytest.mark.parametrize("how", ["200", "500"])
async def test_an_unreadable_answer_after_the_change(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch, loses: bool,
    how: str,
) -> None:
    """One is not enough to give up, neither when adding nor when removing."""
    store = xml_api._set_netflow  # noqa: SLF001

    def unclear(elem: ET.Element) -> str:
        reply = store(elem)
        if loses:
            xml_api.netflow = [server for server in xml_api.netflow if server[0] != "Collector"]
        xml_api.netflow_answers = ["<NetFlowConfiguration/>"]
        return reply

    if how == "500":
        xml_api.lying_sets = {TAG}
    result = await login(hass)
    if loses:
        monkeypatch.setattr(xml_api, "_set_netflow", unclear)
        result = await next_page(hass, result, netflow_scope())
        assert result["step_id"] == "netflow_missing"
        assert "Collector (192.0.2.50:2055)" in result["description_placeholders"]["error"]
        await close(hass, result)
        assert len(lost(hass)) == 1
        return
    monkeypatch.setattr(xml_api, "_set_netflow", unclear)
    result = await next_page(hass, result, netflow_scope())
    assert result["step_id"] == "done"
    entry = (await next_page(hass, result, {}))["result"]
    await hass.async_block_till_done(wait_background_tasks=True)
    await remove_account(hass, entry)
    assert xml_api.netflow == OTHERS
    assert not leftovers(hass)
    assert not lost(hass)


async def test_a_list_that_stays_unreadable_after_the_change(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = await login(hass)
    store = xml_api._set_netflow  # noqa: SLF001

    def unclear(elem: ET.Element) -> str:
        reply = store(elem)
        xml_api.netflow_answers = ["<NetFlowConfiguration/>"] * 50
        return reply

    monkeypatch.setattr(xml_api, "_set_netflow", unclear)
    result = await next_page(hass, result, netflow_scope())
    assert result["step_id"] == "netflow_missing"
    assert "please check it" in result["description_placeholders"]["error"]
    await close(hass, result)
    assert xml_api.count("set", TAG) == 1
    assert leftovers(hass) == ["- Administration > NetFlow: " + LABEL]


async def test_closing_does_not_write_half_a_list(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    result = await next_page(hass, await login(hass), netflow_scope())
    xml_api.netflow_answers = [answer(OURS)] * 2
    await close(hass, result)
    assert xml_api.netflow == [*OTHERS, OURS]
    assert leftovers(hass) == ["- Administration > NetFlow: " + LABEL]


@pytest.mark.parametrize("port", [PORT, PORT + 1000], ids=["same", "other"])
async def test_a_write_that_arrives_late(
    hass: HomeAssistant, xml_api: FakeSophosApi, port: int
) -> None:
    """After the dialog gave it up: the next try takes it out first."""
    result = await login(hass)
    xml_api.timeout_sets = xml_api.ignore_sets = {TAG}
    result = await next_page(hass, result, netflow_scope())
    assert result["step_id"] == "netflow_missing"
    xml_api.timeout_sets, xml_api.ignore_sets = set(), set()
    xml_api.netflow.append(OURS)
    result = await next_page(hass, result, {"next": "retry", "netflow_port": port})
    assert result["step_id"] == "done"
    assert xml_api.netflow == [*OTHERS, ("HomeAssistant", HERE, str(port))]
    await close(hass, result)
    assert xml_api.netflow == OTHERS
    assert not leftovers(hass)


async def test_a_server_of_the_same_name_is_not_ours(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Made by hand after our write got lost: neither a retry nor closing the
    dialog removes it."""
    theirs = ("HomeAssistant", "192.0.2.99", "2055")
    result = await login(hass)
    xml_api.timeout_sets = xml_api.ignore_sets = {TAG}
    result = await next_page(hass, result, netflow_scope())
    assert result["step_id"] == "netflow_missing"
    xml_api.timeout_sets, xml_api.ignore_sets = set(), set()
    xml_api.netflow.append(theirs)
    result = await next_page(hass, result, {"next": "retry", "netflow_port": PORT})
    assert result["step_id"] == "done"
    assert xml_api.netflow == [*OTHERS, theirs, ("HomeAssistant_2", HERE, str(PORT))]
    await close(hass, result)
    assert xml_api.netflow == [*OTHERS, theirs]
    # The lost write may still arrive, so that one is named.
    assert leftovers(hass) == ["- Administration > NetFlow: " + LABEL]


async def test_a_change_meanwhile_does_not_undo_ours(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = await login(hass)
    store = xml_api._set_netflow  # noqa: SLF001

    def with_another(elem: ET.Element) -> str:
        answer = store(elem)
        xml_api.netflow.append(("Late", "192.0.2.54", "2055"))
        return answer

    monkeypatch.setattr(xml_api, "_set_netflow", with_another)
    result = await next_page(hass, result, netflow_scope())
    assert result["step_id"] == "done"
    assert xml_api.count("set", TAG) == 1


async def test_a_lost_answer_is_read_back(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """Never sent again (#46)."""
    result = await login(hass)
    xml_api.timeout_sets = {TAG}
    result = await next_page(hass, result, netflow_scope())
    assert result["step_id"] == "done"
    assert xml_api.count("set", TAG) == 1
    assert xml_api.netflow == [*OTHERS, OURS]


async def test_a_lost_request_leaves_nothing(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    result = await login(hass)
    xml_api.timeout_sets = xml_api.ignore_sets = {TAG}
    result = await next_page(hass, result, netflow_scope())
    assert result["step_id"] == "netflow_missing"
    assert xml_api.count("set", TAG) == 1
    assert xml_api.netflow == OTHERS


@pytest.mark.parametrize("fault", ["set_codes", "ignore_sets"])
async def test_a_refusal_then_another_try(
    hass: HomeAssistant, xml_api: FakeSophosApi, fault: str
) -> None:
    result = await login(hass)
    if fault == "set_codes":
        xml_api.set_codes[TAG] = "522"
    else:
        xml_api.ignore_sets = {TAG}  # answers 200, but nothing changed
    result = await next_page(hass, result, netflow_scope())
    assert result["step_id"] == "netflow_missing"
    assert xml_api.netflow == OTHERS
    if fault == "set_codes":  # a plain refusal is not looked at for long
        assert "522" in result["description_placeholders"]["error"]
        assert xml_api.count("get", TAG) < 8
    xml_api.set_codes, xml_api.ignore_sets = {}, set()
    result = await next_page(hass, result, {"next": "retry", "netflow_port": PORT + 1000})
    assert result["step_id"] == "done"
    assert xml_api.netflow == [*OTHERS, ("HomeAssistant", HERE, str(PORT + 1000))]
    await close(hass, result)
    assert xml_api.netflow == OTHERS


async def test_an_error_although_it_was_written(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    result = await login(hass)
    xml_api.lying_sets = {TAG}
    result = await next_page(hass, result, netflow_scope())
    assert result["step_id"] == "done"
    await close(hass, result)
    assert xml_api.netflow == OTHERS


async def test_a_taken_port(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.bind((HOST, PORT))
        result = await next_page(hass, await login(hass), netflow_scope())
    assert result["step_id"] == "netflow_missing"
    assert result["errors"] == {"netflow_port": "syslog_port_in_use"}
    assert xml_api.count("set", TAG) == 0
    # The next reason replaces that one, in the words of the dialog.
    xml_api.netflow.append(("by hand", HERE, str(PORT + 1)))
    result = await next_page(hass, result, {"next": "retry", "netflow_port": PORT + 1})
    assert result["errors"] == {"netflow_port": "netflow_server_exists"}
    xml_api.netflow_answers = ["<NetFlowConfiguration/>"]
    result = await next_page(hass, result, {"next": "retry", "netflow_port": PORT})
    assert result["errors"] == {}


async def test_what_can_not_be_removed_is_named(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    result = await next_page(hass, await login(hass), netflow_scope())
    xml_api.set_codes[TAG] = "500"
    await close(hass, result)
    assert leftovers(hass) == ["- Administration > NetFlow: " + LABEL]


# ── An existing entry ────────────────────────────────────────────────────────


async def test_a_new_account_keeps_netflow(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = await own_entry(hass)
    result = await change(hass, entry, netflow=False)
    await next_page(hass, result, {})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.data["username"] == "homeassistant-2"
    assert entry.data["account"]["netflow_server"] == LABEL
    assert entry.options["netflow_enabled"]
    assert xml_api.netflow == [*OTHERS, OURS]
    # The same port again: the server there is used, nothing is written.
    sets = xml_api.count("set", TAG)
    result = await change(hass, entry)
    await next_page(hass, result, {})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.data["account"]["netflow_server"] == LABEL
    assert xml_api.count("set", TAG) == sets
    await hass.config_entries.async_unload(entry.entry_id)


async def test_another_port_replaces_the_server(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = await own_entry(hass)
    result = await change(hass, entry, PORT + 1000)
    assert len(xml_api.netflow) == 4
    await next_page(hass, result, {})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert xml_api.netflow == [*OTHERS, ("HomeAssistant_2", HERE, str(PORT + 1000))]
    assert entry.data["account"]["netflow_server"] == f"HomeAssistant_2 ({HERE}:{PORT + 1000})"
    assert entry.options["netflow_port"] == PORT + 1000
    assert port_is_free(PORT)
    assert not leftovers(hass)
    await hass.config_entries.async_unload(entry.entry_id)


async def test_another_port_after_ours_was_deleted_by_hand(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The new one gets the free name; it isn't the old one changed by hand."""
    entry = await own_entry(hass)
    xml_api.netflow = list(OTHERS)
    await next_page(hass, await change(hass, entry, PORT + 1000), {})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert xml_api.netflow == [*OTHERS, ("HomeAssistant", HERE, str(PORT + 1000))]
    assert not leftovers(hass)
    await hass.config_entries.async_unload(entry.entry_id)


async def test_our_server_is_gone_before_it_is_kept(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No preview was shown for it, so nothing is written either."""
    entry = await own_entry(hass)
    created = provisioning.Provisioner.create_account

    async def meanwhile(self: provisioning.Provisioner) -> None:
        await created(self)
        xml_api.netflow = list(OTHERS)

    monkeypatch.setattr(provisioning.Provisioner, "create_account", meanwhile)
    sets = xml_api.count("set", TAG)
    result = await change(hass, entry)
    assert result["step_id"] == "netflow_missing"
    assert LABEL in result["description_placeholders"]["error"]
    assert xml_api.count("set", TAG) == sets
    result = await next_page(
        hass, result, {"next": "retry", "netflow_port": PORT}, confirm=False
    )
    assert result["step_id"] == "preview_netflow"
    await close(hass, result)
    await hass.config_entries.async_unload(entry.entry_id)


@pytest.mark.parametrize(
    ("changed", "named"),
    [
        # At another collector it is the user's from then on.
        (("HomeAssistant", "192.0.2.99", "2055"), False),
        # But this one still sends to Home Assistant.
        (("HomeAssistant", HERE, "9999"), True),
        (("HA", HERE, str(PORT)), True),
    ],
    ids=["elsewhere", "port", "name"],
)
async def test_a_changed_server_is_not_removed(
    hass: HomeAssistant, xml_api: FakeSophosApi, changed: tuple[str, ...], named: bool
) -> None:
    entry = await own_entry(hass)
    xml_api.netflow[-1] = changed
    await remove_account(hass, entry)
    assert xml_api.netflow == [*OTHERS, changed]
    assert bool(leftovers(hass)) is named


@pytest.mark.parametrize("answers", [
    [answer(OURS)], [answer(*OTHERS, OURS), answer(OTHERS[0], OURS)], ["", ""],
], ids=["only ours at first", "one is missing then", "empty at first"])
async def test_removing_the_account_during_a_change(
    hass: HomeAssistant, xml_api: FakeSophosApi, answers: list[str]
) -> None:
    """Somebody saves the list just then, and a read shows a part of it: with
    ours taken out of that, the others would be gone."""
    entry = await own_entry(hass)
    sets = xml_api.count("set", TAG)
    xml_api.netflow_answers = answers
    await remove_account(hass, entry)
    assert xml_api.count("set", TAG) == sets
    assert xml_api.netflow == [*OTHERS, OURS]
    assert leftovers(hass) == ["- Administration > NetFlow: " + LABEL]


async def test_removing_the_account_and_no_readable_list_after_it(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nobody knows whether ours is gone, so *Repairs* names it."""
    entry = await own_entry(hass)
    store = xml_api._set_netflow  # noqa: SLF001

    def unclear(elem: ET.Element) -> str:
        reply = store(elem)
        xml_api.netflow_answers = ["<NetFlowConfiguration/>"] * 50
        return reply

    monkeypatch.setattr(xml_api, "_set_netflow", unclear)
    await remove_account(hass, entry)
    assert leftovers(hass) == ["- Administration > NetFlow: " + LABEL]


async def test_removing_the_account_loses_a_server(
    hass: HomeAssistant, xml_api: FakeSophosApi, request: pytest.FixtureRequest
) -> None:
    entry = await own_entry(hass)
    request.getfixturevalue("losing")
    await remove_account(hass, entry)
    assert xml_api.netflow == [OTHERS[1]]
    [notice] = lost(hass)
    assert "Collector" in notice
    assert not leftovers(hass)  # ours is gone


async def test_the_sender_address_stays(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = await own_entry(hass)
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "netflow_source": "127.0.0.2"}
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    await next_page(hass, await change(hass, entry, PORT + 1000), {})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["netflow_source"] == "127.0.0.2"
    assert entry.options["netflow_port"] == PORT + 1000
    await hass.config_entries.async_unload(entry.entry_id)


async def test_the_port_syslog_has_in_the_entry(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """Not only the two ticks: during a new login the entry isn't running, so
    trying the port would not tell."""
    entry = await own_entry(hass)
    hass.config_entries.async_update_entry(entry, options={
        **entry.options, "syslog_enabled": True, "syslog_transport": "udp",
        "syslog_port": PORT + 2000,
    })
    await hass.async_block_till_done(wait_background_tasks=True)
    result = await change(hass, entry, PORT + 2000)
    assert (result["step_id"], result["errors"]) == ("reception", {"base": "port_used_twice"})
    await close(hass, result)
    await hass.config_entries.async_unload(entry.entry_id)


@pytest.mark.parametrize("loaded", [True, False])
async def test_the_ports_of_the_entry_count_as_well(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch, loaded: bool
) -> None:
    """Syslog moves away and NetFlow would get its port: if syslog fails, the
    entry keeps the old one."""
    monkeypatch.setattr(provisioning, "SYSLOG_LINE_WITHIN", 0.1)
    monkeypatch.setattr(provisioning, "SYSLOG_ASK_EVERY", 0.05)
    entry = await own_entry(hass)
    hass.config_entries.async_update_entry(entry, options={
        **entry.options, "syslog_enabled": True, "syslog_transport": "udp",
        "syslog_port": PORT + 2000,
    })
    await hass.async_block_till_done(wait_background_tasks=True)
    if not loaded:
        await hass.config_entries.async_unload(entry.entry_id)
    moved = {"syslog_port": PORT + 3000}
    result = await change(hass, entry, PORT + 2000, syslog=True, details=moved)
    assert (result["step_id"], result["errors"]) == ("reception", {"base": "port_used_twice"})
    # No line arrives here; the next try may not take the port of NetFlow.
    result = await change(hass, entry, syslog=True, netflow=False, details=moved)
    assert result["step_id"] == "syslog_missing"
    result = await next_page(
        hass, result, {"next": "retry", "syslog_transport": "udp", "syslog_port": PORT}
    )
    assert result["errors"] == {"syslog_port": "port_used_twice"}
    await close(hass, result)
    await hass.config_entries.async_unload(entry.entry_id)


async def test_netflow_alone_leaves_the_account(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """From the options: only the server moves to the new port."""
    entry = await own_entry(hass)
    before, accounts = dict(entry.data), names(xml_api)
    for port in (PORT + 1000, PORT + 1000):  # the second time it is there already
        result = await hass.config_entries.flow.async_init(
            DOMAIN, context={"source": SOURCE_RECONFIGURE, "entry_id": entry.entry_id},
            data={"tick": "netflow"},
        )
        result = await next_page(hass, result, {"username": "admin", "password": PASSWORD})
        assert result["step_id"] == "reception_only"
        result = await next_page(hass, result, {"netflow_port": port, "address": HERE})
        assert (result["type"], result["reason"]) == (FlowResultType.ABORT, "netflow_set_up")
        await hass.async_block_till_done(wait_background_tasks=True)
        [*others, ours] = xml_api.netflow
        assert others == OTHERS
        assert ours[1:] == (HERE, str(port))
        assert entry.options["netflow_port"] == port
        assert entry.data["account"]["netflow_server"].endswith(f"({HERE}:{port})")
    assert names(xml_api) == accounts
    assert entry.data["username"] == before["username"]
    assert entry.data["password"] == before["password"]
    assert entry.state is ConfigEntryState.LOADED
    assert not leftovers(hass)
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_full_list_is_said_where_netflow_alone_is_set_up(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await own_entry(hass)
    xml_api.netflow = [(f"C{n}", "192.0.2.50", str(2055 + n)) for n in range(5)]
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_RECONFIGURE, "entry_id": entry.entry_id},
        data={"tick": "netflow"},
    )
    # Without a page in between: the browser can miss the end of one that is over at once.
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"username": "admin", "password": PASSWORD}
    )
    assert result["step_id"] == "reception_only"
    result = await next_page(hass, result, {"netflow_port": PORT + 1000, "address": HERE})
    assert (result["step_id"], result["errors"]) == (
        "reception_only", {"base": "netflow_servers_full"}
    )
    await close(hass, result)
    await hass.config_entries.async_unload(entry.entry_id)


async def test_sent_twice(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """The dialog open in two tabs: both read the list, one goes on."""
    result = await login(hass)
    flow, flow_id = hass.config_entries.flow, result["flow_id"]
    await flow.async_configure(flow_id, first_page(netflow_scope()))
    xml_api.delay = 0.05
    first = hass.async_create_task(flow.async_configure(flow_id, {"netflow_port": PORT}))
    await asyncio.sleep(0.02)
    second = hass.async_create_task(flow.async_configure(flow_id, {"netflow_port": PORT}))
    assert (await first)["step_id"] == "preview_netflow"
    result = await flow.async_configure(flow_id, {"next_step_id": "write"})
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert (await second)["type"] is FlowResultType.SHOW_PROGRESS
    xml_api.delay = 0
    result = await through_progress(hass, result)
    assert result["step_id"] == "done"
    assert xml_api.netflow == [*OTHERS, OURS]
    assert xml_api.count("set", "User") == 1
    await close(hass, result)
    assert xml_api.netflow == OTHERS


async def test_closing_the_dialog_keeps_the_old_server(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await own_entry(hass)
    for port in (PORT, PORT + 1000):
        await close(hass, await change(hass, entry, port))
        assert xml_api.netflow == [*OTHERS, OURS]
    assert entry.state is ConfigEntryState.LOADED
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_refused_account_proposes_netflow_again(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await own_entry(hass)
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_REAUTH, "entry_id": entry.entry_id}, data=entry.data
    )
    assert result["step_id"] == "reauth_account"
    result = await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    tick = next(k for k in result["data_schema"].schema if k == "netflow_again")
    assert tick.default() is True
    await close(hass, result)
    await hass.config_entries.async_unload(entry.entry_id)


async def test_removing_the_account_removes_the_server(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await own_entry(hass)
    result = await start_reconfigure(hass, entry, "remove_account")
    result = await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    assert result["type"] is FlowResultType.ABORT
    await hass.async_block_till_done(wait_background_tasks=True)
    assert xml_api.netflow == OTHERS
    assert not leftovers(hass)
    assert not hass.config_entries.async_entries(DOMAIN)


@pytest.mark.parametrize("other_login", [False, True])
async def test_switching_netflow_off_removes_only_our_server(
    hass: HomeAssistant, xml_api: FakeSophosApi, other_login: bool
) -> None:
    """Also when Home Assistant uses another login by now; then nothing on the
    firewall is ours any more."""
    entry = await own_entry(hass)
    if other_login:
        result = await start_reconfigure(hass, entry, "reconfigure_connection")
        await next_page(hass, result, {
            "host": HOST, "port": 4444, "verify_ssl": False,
            "username": "admin", "password": PASSWORD,
        })
        await hass.async_block_till_done(wait_background_tasks=True)
    before = leftovers(hass)
    menu = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_RECONFIGURE, "entry_id": entry.entry_id}
    )
    assert "netflow_off" in menu["menu_options"]
    assert "syslog_off" not in menu["menu_options"]
    result = await hass.config_entries.flow.async_configure(
        menu["flow_id"], {"next_step_id": "netflow_off"}
    )
    assert result["description_placeholders"]["server"] == LABEL
    result = await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    assert result["reason"] == "netflow_off_done"
    await hass.async_block_till_done(wait_background_tasks=True)
    assert xml_api.netflow == OTHERS
    assert leftovers(hass) == before
    assert entry.options["netflow_enabled"] is False
    assert "netflow_server" not in entry.data.get("account", {})
    assert ("account" in entry.data) is not other_login
    await hass.config_entries.async_unload(entry.entry_id)


async def test_closing_the_dialog_does_not_stop_switching_off(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await own_entry(hass)
    result = await start_reconfigure(hass, entry, "netflow_off")
    flows = hass.config_entries.flow
    result = await flows.async_configure(
        result["flow_id"], {"username": "admin", "password": PASSWORD}
    )
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    flows.async_abort(result["flow_id"])
    await hass.async_block_till_done(wait_background_tasks=True)
    assert xml_api.netflow == OTHERS
    assert entry.options["netflow_enabled"] is False
    await hass.config_entries.async_unload(entry.entry_id)


async def test_switching_off_waits_for_the_change_before(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The old server is still being replaced; both writes would spoil each other."""
    entry = await own_entry(hass)
    result = await change(hass, entry, PORT + 1000)
    assert result["step_id"] == "done"
    flows = hass.config_entries.flow
    result = await flows.async_configure(result["flow_id"], {})
    assert result["reason"] == "account_changed"
    result = await start_reconfigure(hass, entry, "netflow_off")
    result = await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    assert result["reason"] == "netflow_off_done"
    await hass.async_block_till_done(wait_background_tasks=True)
    assert xml_api.netflow == OTHERS
    assert not leftovers(hass)
    await hass.config_entries.async_unload(entry.entry_id)


async def test_an_older_last_page_does_not_bring_netflow_back(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = await own_entry(hass)
    older = await change(hass, entry)
    assert older["description_placeholders"]["netflow_server"] == "HomeAssistant"
    result = await start_reconfigure(hass, entry, "netflow_off")
    result = await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    assert result["reason"] == "netflow_off_done"
    result = await next_page(hass, older, {})
    assert result["reason"] == "setup_expired"
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["netflow_enabled"] is False
    assert xml_api.netflow == OTHERS
    await hass.config_entries.async_unload(entry.entry_id)


@pytest.mark.parametrize("enabled", [True, False])
async def test_a_foreign_login_lets_go_of_a_server_not_used(
    hass: HomeAssistant, xml_api: FakeSophosApi, enabled: bool
) -> None:
    entry = await own_entry(hass)
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "netflow_enabled": enabled}
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    result = await start_reconfigure(hass, entry, "reconfigure_connection")
    await next_page(hass, result, {
        "host": HOST, "port": 4444, "verify_ssl": False,
        "username": "admin", "password": PASSWORD,
    })
    await hass.async_block_till_done(wait_background_tasks=True)
    [objects] = leftovers(hass)
    assert ("NetFlow" in objects) is not enabled
    assert ("netflow_server" in entry.data.get("account", {})) is enabled
    await hass.config_entries.async_unload(entry.entry_id)


# ── The list itself ──────────────────────────────────────────────────────────


def test_a_server_per_entry_is_read_too() -> None:
    """As Sophos documents it; the firewall was seen sending the other form."""
    servers = (NetflowServer("a", "192.0.2.1", "1"), NetflowServer("b & c", "192.0.2.2", "2"))
    text = netflow_servers.body(servers)
    assert text.count("<Server>") == 2
    assert netflow_servers.parse(ET.fromstring(text)) == servers
    assert netflow_servers.body(()) == "<NetFlowConfiguration></NetFlowConfiguration>"


async def test_two_changes_at_once_do_not_lose_each_other(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Read and write share one request slot."""
    slot = asyncio.Semaphore(1)
    session = async_get_clientsession(hass)
    clients = [
        SophosAdminClient(session, HOST, 4444, "admin", PASSWORD, slot=slot) for _ in range(2)
    ]
    new = [NetflowServer(f"N{n}", "192.0.2.60", str(n)) for n in (1, 2)]
    with patch.object(xml_api, "delay", 0.01):
        await asyncio.gather(*(
            client.change_netflow(lambda s, n=n: netflow_servers.with_server(s, n))
            for client, n in zip(clients, new, strict=True)
        ))
    assert {server[0] for server in xml_api.netflow} == {"Collector", "ntop & co", "N1", "N2"}
