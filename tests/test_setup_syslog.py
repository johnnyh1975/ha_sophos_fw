"""The setup adds a syslog server on the firewall (#125).

The fake firewall sends real lines to the port, over UDP and TLS. Over TLS it
behaves as measured on SFOS 22.0.3: it checks the chain and the name, and
connects when the server is saved, not again when the connection is lost.
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import ssl
import sys
import tempfile
from collections.abc import AsyncGenerator
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from aiohttp import FormData
from homeassistant import config_entries
from homeassistant.config_entries import SOURCE_RECONFIGURE, ConfigEntry, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import async_fire_time_changed
from yarl import URL

from custom_components.sophos_firewall import config_flow, provisioning, setup_flow, syslog_receiver
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.diagnostics import async_get_config_entry_diagnostics
from custom_components.sophos_firewall.syslog_receiver import (
    FirstLine,
    async_end_keeping,
    async_keep_open,
)
from custom_components.sophos_firewall.syslog_tls import certificate_files, make_certificate

from .conftest import make_entry, setup_entry
from .fake_sophos import HOST, PASSWORD, FakeSophosApi
from .setup_pages import (
    ALL,
    HERE,
    RECEPTION_FIELDS,
    close,
    default,
    first_page,
    login,
    names,
    next_page,
    scope,
    through_progress,
)
from .test_syslog import LOGIN, own_temporary_folder, temporary_folders

#: Not the ports of test_syslog.py.
PORT = 27140 + 100 * (sys.version_info.minor % 10) + int(
    os.environ.get("PYTEST_XDIST_WORKER", "gw0").removeprefix("gw") or 0
)
RECEPTION = "binary_sensor.myfirewall_syslog_reception"
__all__ = ["own_temporary_folder"]  # a fixture for every test here
SYSLOG = ("SyslogServers", "CertificateAuthority")

pytestmark = pytest.mark.usefixtures("socket_enabled", "full_admin", "no_waiting")


class Sender:
    """The firewall's side of the port."""

    def __init__(self) -> None:
        self.refused = 0
        self.connected = 0
        self._tasks: set[asyncio.Task[None]] = set()
        self._tls: dict[int, asyncio.StreamWriter | None] = {}

    def __call__(self, server: dict[str, Any], trusted: str) -> None:
        line = LOGIN.format(name="ha").encode()
        if server["EnableSecureConnection"] == "Enable":
            task = asyncio.get_running_loop().create_task(self._send_tls(server, trusted, line))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
            return
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(line, (HOST, int(server["Port"])))

    async def _send_tls(self, server: dict[str, Any], trusted: str, line: bytes) -> None:
        name = id(server)  # the record: saved anew it is another one
        if name not in self._tls:  # just saved: the only try
            self._tls[name] = None
            try:
                context = ssl.create_default_context(cadata=trusted or None)
                _, self._tls[name] = await asyncio.open_connection(
                    HOST, int(server["Port"]), ssl=context,
                    server_hostname=server["ServerAddress"],
                )
                self.connected += 1
            except (ssl.SSLError, OSError):
                self.refused += 1
        if (writer := self._tls[name]) is not None and not writer.is_closing():
            writer.write(line + b"\n")

    async def close(self) -> None:
        await asyncio.gather(*self._tasks)
        for writer in self._tls.values():
            if writer is not None:
                writer.close()


@pytest.fixture
async def sender(
    xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> AsyncGenerator[Sender]:
    monkeypatch.setattr(provisioning, "SYSLOG_LINE_WITHIN", 1.0)
    monkeypatch.setattr(provisioning, "SYSLOG_ASK_EVERY", 0.3)
    xml_api.send_syslog = sender = Sender()
    yield sender
    await sender.close()


def syslog_scope(transport: str = "udp", port: int = PORT, **changes: Any) -> dict[str, Any]:
    details = {"syslog_transport": transport, "syslog_port": port, **changes.pop("details", {})}
    return scope(syslog=True, details=details, **{"way": "no_snmp", **changes})


def other_server(name: str) -> dict[str, Any]:
    """One that sends elsewhere."""
    return {"Name": name, "ServerAddress": "192.0.2.9", "Port": "514",
            "EnableSecureConnection": "Disable", "LogSettings": {"Events": {}}}


def made(api: FakeSophosApi) -> list[str]:
    return [rec["Name"] for tag in SYSLOG for rec in api.records.get(tag, [])]


def leftovers(hass: HomeAssistant) -> list[str]:
    return [
        (issue.translation_placeholders or {})["objects"]
        for issue in ir.async_get(hass).issues.values()
        if issue.translation_key in ("setup_leftover", "account_leftover")
    ]


async def past_the_handover(hass: HomeAssistant) -> None:
    async_fire_time_changed(
        hass, dt_util.utcnow() + timedelta(seconds=syslog_receiver.SYSLOG_HANDOVER + 1)
    )
    await hass.async_block_till_done(wait_background_tasks=True)


def tcp_port_is_free() -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        return sock.connect_ex((HOST, PORT)) != 0


# ── A new firewall ───────────────────────────────────────────────────────────


@pytest.mark.parametrize("transport", ["udp", "tls"])
async def test_from_the_tick_to_the_first_line_of_the_entry(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, transport: str
) -> None:
    folders = temporary_folders()
    result = await next_page(hass, await login(hass), syslog_scope(transport))
    assert result["step_id"] == "done"
    assert result["description_placeholders"]["syslog_server"] == "HomeAssistant"
    [server] = xml_api.records["SyslogServers"]
    assert server == {
        "Name": "HomeAssistant", "ServerAddress": HERE, "Port": str(PORT),
        "EnableSecureConnection": "Enable" if transport == "tls" else "Disable",
        "Facility": "DAEMON", "SeverityLevel": "Information", "Format": "3",
        "LogSettings": {"Events": {"AdminEvents": "Enable"}},
    }
    result = await next_page(hass, result, {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    entry = result["result"]
    await hass.async_block_till_done(wait_background_tasks=True)
    await past_the_handover(hass)
    assert entry.state is ConfigEntryState.LOADED
    assert entry.options["syslog_enabled"]
    assert entry.options["syslog_transport"] == transport
    assert entry.options["syslog_source"] == ""  # the host, resolved at each start
    assert PASSWORD not in str({**entry.data, **entry.options})

    # The connection of the setup lives on: the firewall made only one.
    assert entry.runtime_data.syslog.receiving in (None, True)
    await entry.runtime_data.xml.client.test_connection()
    await asyncio.sleep(0.4)
    await hass.async_block_till_done()
    reception = hass.states.get(RECEPTION)
    assert reception is not None
    assert reception.state == "on"
    assert sender.connected == (transport == "tls")
    assert xml_api.peak_in_flight == 1

    names_ = entry.data["account"]
    assert names_["syslog_server"] == "HomeAssistant"
    if transport == "tls":
        [authority] = xml_api.records["CertificateAuthority"]
        assert names_["syslog_ca"] == authority["Name"]
        assert "PRIVATE" not in str(authority)
    else:
        assert names_["syslog_ca"] is None
        assert "syslog_tls" not in entry.options
    await hass.config_entries.async_unload(entry.entry_id)
    assert temporary_folders() == folders


async def test_syslog_is_off_by_default(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    result = await login(hass)
    tick = next(k for k in result["data_schema"].schema if k == "syslog")
    assert tick.default() is False
    result = await next_page(hass, result, scope(way="no_snmp"))
    entry = (await next_page(hass, result, {}))["result"]
    assert not made(xml_api)
    assert "syslog_enabled" not in entry.options
    assert "syslog_server" not in entry.data["account"]


@pytest.mark.parametrize("transport", ["udp", "tls"])
async def test_the_preview_shows_what_is_written(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, transport: str
) -> None:
    """Nothing is written before it is confirmed, and then just that (#252)."""
    xml_api.records["SyslogServers"] = [other_server("homeassistant")]
    before = names(xml_api)
    result = await next_page(hass, await login(hass), syslog_scope(transport), confirm=False)
    assert result["step_id"] == ("preview_syslog_tls" if transport == "tls" else "preview_syslog")
    assert result["description_placeholders"] == {
        "name": "HomeAssistant_2", "address": HERE, "port": str(PORT),
    }
    assert not [op for op, _ in xml_api.requests if op != "get"]

    # Back to the choices, which are still there.
    result = await next_page(hass, result, {"next_step_id": "scope"})
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], first_page(syslog_scope(transport))
    )
    assert result["step_id"] == "syslog_transport"
    assert {str(k): k.default() for k in result["data_schema"].schema} == {
        "syslog_transport": transport
    }
    result = await next_page(hass, result, {"syslog_transport": transport})
    assert result["step_id"] == "reception"
    assert _shown_port(result) == PORT
    assert names(xml_api) == before

    result = await next_page(hass, result, {"syslog_port": PORT})
    assert result["step_id"] == "done"
    assert made(xml_api)[:2] == ["homeassistant", "HomeAssistant_2"]
    await close(hass, result)
    assert names(xml_api) == before


async def test_a_name_taken_after_the_preview(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """Never another name than the one shown; the next try shows the new one."""
    result = await next_page(hass, await login(hass), syslog_scope(), confirm=False)
    xml_api.records["SyslogServers"] = [other_server("HomeAssistant")]
    result = await next_page(hass, result, {"next_step_id": "write"})
    assert result["step_id"] == "syslog_missing"
    assert "'HomeAssistant'" in result["description_placeholders"]["error"]
    assert xml_api.count("set", "SyslogServers") == 0
    again = {"next": "retry", "syslog_transport": "udp", "syslog_port": PORT}
    result = await next_page(hass, result, again, confirm=False)
    assert result["description_placeholders"]["name"] == "HomeAssistant_2"
    result = await next_page(hass, result, {"next_step_id": "syslog_missing"})
    assert result["step_id"] == "syslog_missing"
    result = await next_page(hass, result, again)
    assert result["step_id"] == "done"
    await close(hass, result)


async def test_the_syslog_servers_cannot_be_read(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """No preview, no writing; the page stays."""
    result = await login(hass)
    xml_api.broken_gets = {"SyslogServers"}
    result = await next_page(hass, result, syslog_scope())
    assert (result["step_id"], result["errors"]) == ("scope", {"base": "servers_unreadable"})
    assert not [op for op, _ in xml_api.requests if op != "get"]
    xml_api.broken_gets = set()
    xml_api.send_syslog = None
    result = await next_page(hass, result, syslog_scope())
    xml_api.broken_gets = {"SyslogServers"}
    again = {"next": "retry", "syslog_transport": "udp", "syslog_port": PORT}
    result = await next_page(hass, result, again)
    assert result["step_id"] == "syslog_missing"
    assert "no line arrived" not in result["description_placeholders"]["error"]
    xml_api.broken_gets = set()
    await close(hass, result)


async def test_sent_twice(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """The dialog open in two tabs: both read the servers, one goes on."""
    result = await login(hass)
    flow, flow_id = hass.config_entries.flow, result["flow_id"]
    await flow.async_configure(flow_id, first_page(syslog_scope()))
    await flow.async_configure(flow_id, {"syslog_transport": "udp"})
    entered = {"syslog_port": PORT}
    xml_api.delay = 0.05
    first = hass.async_create_task(flow.async_configure(flow_id, entered))
    await asyncio.sleep(0.02)
    second = hass.async_create_task(flow.async_configure(flow_id, entered))
    assert (await first)["step_id"] == "preview_syslog"
    result = await flow.async_configure(flow_id, {"next_step_id": "write"})
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert (await second)["type"] is FlowResultType.SHOW_PROGRESS
    xml_api.delay = 0
    result = await through_progress(hass, result)
    assert result["step_id"] == "done"
    assert xml_api.count("set", "User") == 1
    assert xml_api.count("set", "SyslogServers") == 1
    await close(hass, result)


@pytest.mark.parametrize("transport", ["udp", "tls"])
async def test_closing_takes_syslog_back_too(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, transport: str
) -> None:
    before, folders = names(xml_api), temporary_folders()
    result = await next_page(hass, await login(hass), syslog_scope(transport))
    assert made(xml_api)
    await close(hass, result)
    assert not made(xml_api)
    assert names(xml_api) == before
    assert not leftovers(hass)
    assert tcp_port_is_free()
    assert temporary_folders() == folders
    removed = [tag for op, tag in xml_api.requests if op == "remove"]
    if transport == "tls":  # a CA in use stays
        assert removed.index("SyslogServers") < removed.index("CertificateAuthority")


async def test_no_line_then_another_port(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """Nothing arrives: the server goes at once, the account stays."""
    xml_api.send_syslog = None
    result = await next_page(hass, await login(hass), syslog_scope())
    assert result["step_id"] == "syslog_missing"
    assert "no line arrived" in result["description_placeholders"]["error"]
    assert not made(xml_api)
    assert "homeassistant" in names(xml_api)["User"]

    xml_api.send_syslog = sender
    again = {"next": "retry", "syslog_transport": "tls", "syslog_port": PORT + 1000}
    result = await next_page(hass, result, again)
    assert result["step_id"] == "done"
    entry = (await next_page(hass, result, {}))["result"]
    await past_the_handover(hass)
    assert entry.options["syslog_port"] == PORT + 1000
    assert entry.options["syslog_transport"] == "tls"
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_taken_port_is_an_error_of_the_field(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.bind((HOST, PORT))
        result = await next_page(hass, await login(hass), syslog_scope())
    assert result["step_id"] == "syslog_missing"
    assert result["errors"] == {"syslog_port": "syslog_port_in_use"}
    assert xml_api.count("set", "SyslogServers") == 0  # looked before writing
    finish = {"next": "finish", "syslog_transport": "udp", "syslog_port": PORT}
    result = await next_page(hass, result, finish)
    assert result["step_id"] == "done"
    entry = (await next_page(hass, result, {}))["result"]
    assert not entry.options.get("syslog_enabled")
    assert "syslog_server" not in entry.data["account"]
    assert not leftovers(hass)


@pytest.mark.parametrize("tag", ["SyslogServers", "CertificateAuthority"])
async def test_a_refusal_is_shown_and_leaves_nothing(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, tag: str
) -> None:
    xml_api.set_codes[tag] = "522"  # "Maximum limit reached", as for five servers
    result = await next_page(hass, await login(hass), syslog_scope("tls"))
    assert result["step_id"] == "syslog_missing"
    assert "522" in result["description_placeholders"]["error"]
    assert not xml_api.records.get("CertificateAuthority")
    assert tcp_port_is_free()
    await close(hass, result)


async def test_a_lost_answer_to_the_server(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """Read back, never sent again (#46)."""
    result = await login(hass)
    xml_api.timeout_sets = {"SyslogServers"}
    result = await next_page(hass, result, syslog_scope())
    assert result["step_id"] == "done"
    assert xml_api.count("set", "SyslogServers") == 1
    xml_api.timeout_sets = set()
    await close(hass, result)
    assert not made(xml_api)


async def test_a_lost_answer_to_the_certificate(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """Not readable, so not trusted: taken back, and sent only once."""
    result = await login(hass)
    xml_api.timeout_sets = {"CertificateAuthority"}
    result = await next_page(hass, result, syslog_scope("tls"))
    assert result["step_id"] == "syslog_missing"
    assert xml_api.count("set", "CertificateAuthority") == 1
    assert xml_api.count("get", "CertificateAuthority") == 0
    assert xml_api.count("set", "SyslogServers") == 0
    assert not made(xml_api)
    await close(hass, result)


async def test_what_stays_is_named_when_finishing_without_syslog(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    xml_api.send_syslog = None
    result = await login(hass)
    xml_api.reject_removes = {"SyslogServers"}
    result = await next_page(hass, result, syslog_scope())
    finish = {"next": "finish", "syslog_transport": "udp", "syslog_port": PORT}
    result = await next_page(hass, result, finish)
    await next_page(hass, result, {})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert leftovers(hass) == ["- System services > Log settings: HomeAssistant"]


async def test_a_server_that_already_sends_here(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """Every line would come twice, and three failed sign-ins be six."""
    xml_api.records["SyslogServers"] = [{
        "Name": "by hand", "ServerAddress": HERE, "Port": str(PORT),
        "EnableSecureConnection": "Disable", "LogSettings": {"Events": {"AdminEvents": "Enable"}},
    }]
    result = await next_page(hass, await login(hass), syslog_scope())
    assert result["step_id"] == "syslog_missing"
    assert "'by hand'" in result["description_placeholders"]["error"]
    assert made(xml_api) == ["by hand"]
    await close(hass, result)
    assert made(xml_api) == ["by hand"]


async def test_the_upload_on_the_wire(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two parts, the request a field and the certificate a file, as SFOS
    22.0.3 accepted it. aiohttp turns bytes into a file of their own."""
    forms: list[FormData] = []
    answer = xml_api._answer  # noqa: SLF001

    def keep(url: URL, data: Any) -> Any:
        if isinstance(data, FormData):
            forms.append(data)
        return answer(url, data)

    monkeypatch.setattr(xml_api, "_answer", keep)
    await close(hass, await next_page(hass, await login(hass), syslog_scope("tls")))
    [form] = forms

    class Wire:
        sent = b""

        async def write(self, data: bytes) -> None:
            self.sent += data

    wire = Wire()
    await form().write(wire)  # type: ignore[arg-type]
    request, certificate = wire.sent.split(b"</Request>")
    assert b'form-data; name="reqxml"\r\n' in request
    assert b"Content-Type: application/xml\r\n" in request
    assert b'form-data; name="CertificateAuthority"; filename="HomeAssistant_syslog_' in certificate
    assert b"\r\n\r\n-----BEGIN CERTIFICATE-----" in certificate


async def test_unexpected_error_takes_everything_back(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = names(xml_api)

    async def broken(*_: Any) -> bool:
        raise ZeroDivisionError

    monkeypatch.setattr(provisioning.Provisioner, "_wait_for_line", broken)
    result = await next_page(hass, await login(hass), syslog_scope("tls"))
    assert result["step_id"] == "refused"
    assert names(xml_api) == before
    assert not made(xml_api)
    assert tcp_port_is_free()


# ── A firewall that is already set up ────────────────────────────────────────


async def own_entry(
    hass: HomeAssistant, transport: str = "tls"
) -> ConfigEntry:
    """An entry made by the setup, with syslog."""
    result = await next_page(hass, await login(hass), syslog_scope(transport))
    entry: ConfigEntry = (await next_page(hass, result, {}))["result"]
    await past_the_handover(hass)
    return entry


async def start_reconfigure(hass: HomeAssistant, entry: ConfigEntry, page: str) -> Any:
    flow = hass.config_entries.flow
    result = await flow.async_init(
        DOMAIN, context={"source": SOURCE_RECONFIGURE, "entry_id": entry.entry_id}
    )
    return await flow.async_configure(result["flow_id"], {"next_step_id": page})


async def change(hass: HomeAssistant, entry: ConfigEntry, **values: Any) -> Any:
    result = await start_reconfigure(hass, entry, "change_account")
    result = await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    assert result["step_id"] in ("scope_existing", "scope_rights")
    details = {**ALL, "address": HERE, "syslog_transport": "tls", "syslog_port": PORT}
    return await next_page(hass, result, {
        "mode": "view", "snmp": False, "allow_zone": True, "syslog": False, "details": details,
        **values,
    })


async def test_a_new_account_keeps_syslog(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    entry = await own_entry(hass)
    options, server = dict(entry.options), made(xml_api)
    result = await change(hass, entry)
    assert result["description_placeholders"]["syslog_server"] == server[0]
    await next_page(hass, result, {})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.data["username"] == "homeassistant-2"
    assert made(xml_api) == server
    assert entry.data["account"]["syslog_server"] == server[0]
    assert entry.data["account"]["syslog_ca"] == server[1]
    assert entry.options["syslog_tls"] == options["syslog_tls"]
    await hass.config_entries.async_unload(entry.entry_id)


async def test_the_page_says_what_works_already(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """An empty tick next to a working syslog read as "off" (test on a real
    firewall, 30.12.2026). So it has another name, and another text."""
    entry = await own_entry(hass)
    result = await start_reconfigure(hass, entry, "change_account")
    result = await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    ticks = {str(k): default(k) for k in result["data_schema"].schema}
    assert ticks["syslog_again"] is False
    assert "syslog" not in ticks
    assert ticks["netflow"] is False  # that one is not set up
    # A tick survives the way back from an error.
    details = {**ALL, "address": "not one"}
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {
        "mode": "view", "snmp": False, "allow_zone": True, "syslog_again": True,
        "netflow": False, "details": details,
    })
    assert result["errors"] == {"base": "address_needed"}
    shown = {str(k): k.description for k in result["data_schema"].schema}
    assert shown["syslog_again"] == {"suggested_value": True}
    await close(hass, result)
    await hass.config_entries.async_unload(entry.entry_id)


@pytest.fixture
def next_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    """A Home Assistant whose dialog can go on with another flow; 2025.8 can't."""
    monkeypatch.setattr(config_entries, "FlowType", object(), raising=False)


async def from_the_options(
    hass: HomeAssistant, entry: ConfigEntry, page: str, way: str = "firewall"
) -> Any:
    """Options > page > "Set up, also on the firewall"."""
    options = hass.config_entries.options
    result = await options.async_init(entry.entry_id)
    for step in ("write_access", page, f"{page}_{way}"):
        result = await options.async_configure(result["flow_id"], {"next_step_id": step})
        if step == "write_access":
            result = await options.async_configure(result["flow_id"], {"write_access": False})
    return result


@pytest.mark.parametrize("page", ["syslog", "netflow"])
async def test_the_options_lead_to_the_pages_that_change_the_firewall(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, next_flow: None, page: str
) -> None:
    """In the same dialog, and only to what this server needs (test on a real
    firewall, 30.12.2026)."""
    entry = await own_entry(hass)
    before = dict(entry.options)
    result = await from_the_options(hass, entry, page)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert dict(entry.options) == before
    kind, flow_id = result["next_flow"]
    assert kind == "config_flow"
    flows = hass.config_entries.flow
    # What the dialog asks for first.
    shown = await flows.async_configure(flow_id)
    assert shown["step_id"] == "server_login"
    shown = await next_page(hass, shown, {"username": "admin", "password": PASSWORD})
    if page == "syslog":
        assert shown["step_id"] == "syslog_transport"
        shown = await next_page(hass, shown, {"syslog_transport": "tls"})
    assert shown["step_id"] == "reception_only"
    fields = {str(k) for k in shown["data_schema"].schema}
    assert fields == {"address"} | (
        {"syslog_port", "certificate"} if page == "syslog" else {"netflow_port"}
    )
    flows.async_abort(flow_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    await hass.config_entries.async_unload(entry.entry_id)


async def only_server(
    hass: HomeAssistant, entry: ConfigEntry, kind: str, transport: str = "udp"
) -> Any:
    """From the options to the page for one server alone."""
    result = await start_reconfigure_for(hass, entry, kind)
    assert result["step_id"] == "server_login"
    result = await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    if kind == "syslog":
        assert result["step_id"] == "syslog_transport"
        result = await next_page(hass, result, {"syslog_transport": transport})
    assert result["step_id"] == "reception_only"
    return result


async def start_reconfigure_for(hass: HomeAssistant, entry: ConfigEntry, tick: str) -> Any:
    return await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_RECONFIGURE, "entry_id": entry.entry_id},
        data={"tick": tick},
    )


@pytest.mark.parametrize("off_before", [False, True])
async def test_syslog_alone_leaves_the_account(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, off_before: bool
) -> None:
    """Only the server is made anew. TLS is still chosen, also after syslog was
    turned off in between."""
    entry = await own_entry(hass)
    server, authority = made(xml_api)
    before, accounts = dict(entry.data), names(xml_api)
    if off_before:
        result = await start_reconfigure(hass, entry, "syslog_off")
        result = await next_page(hass, result, {"username": "admin", "password": PASSWORD})
        assert result["reason"] == "syslog_off_done"
        assert not made(xml_api)
    result = await start_reconfigure_for(hass, entry, "syslog")
    result = await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    assert _shown_transport(result) == "tls"
    result = await next_page(hass, result, {"syslog_transport": "tls"})
    assert _shown_port(result) == PORT  # the one of today
    entered = {"syslog_port": PORT + 1000, "address": HERE}
    writes = [request for request in xml_api.requests if request[0] != "get"]
    result = await next_page(hass, result, entered, confirm=False)
    assert result["step_id"] == "preview_syslog_tls"
    assert [request for request in xml_api.requests if request[0] != "get"] == writes
    # Back to the page, which still has what was entered.
    result = await next_page(hass, result, {"next_step_id": "reception_only"})
    assert _shown_transport(result) == "tls"
    # For the other transport it is not the port that was typed.
    other = await next_page(hass, result, {"syslog_transport": "udp"})
    assert _shown_port(other) == 5140
    result = await next_page(hass, await _again(hass, other), {"syslog_transport": "tls"})
    assert _shown_port(result) == PORT + 1000
    result = await next_page(hass, result, entered)
    assert (result["type"], result["reason"]) == (FlowResultType.ABORT, "syslog_set_up")
    await past_the_handover(hass)

    # No other account, no other profile, no other login.
    assert names(xml_api) == accounts
    assert {k: v for k, v in entry.data.items() if k != "account"} == {
        k: v for k, v in before.items() if k != "account"
    }
    assert entry.data["account"]["account_name"] == before["account"]["account_name"]
    new_server, new_authority = made(xml_api)
    assert new_authority != authority
    assert (new_server == server) is off_before  # the name is free again then
    assert entry.data["account"]["syslog_server"] == new_server
    assert entry.data["account"]["syslog_ca"] == new_authority
    assert entry.options["syslog_enabled"]
    assert entry.options["syslog_port"] == PORT + 1000
    assert entry.state is ConfigEntryState.LOADED
    assert entry.runtime_data.syslog is not None
    assert not leftovers(hass)
    assert xml_api.peak_in_flight == 1
    await hass.config_entries.async_unload(entry.entry_id)


async def test_syslog_alone_with_a_login_of_the_users_own(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """No account is made for it; what was made is remembered and goes again."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    before, accounts = dict(entry.data), names(xml_api)
    result = await only_server(hass, entry, "syslog")
    entered = {"syslog_port": PORT, "address": HERE}
    result = await next_page(hass, result, entered)
    assert result["reason"] == "syslog_set_up"
    await past_the_handover(hass)
    assert names(xml_api) == accounts
    assert made(xml_api) == ["HomeAssistant"]
    account = entry.data["account"]
    assert (account["account_name"], account["syslog_server"]) == (None, "HomeAssistant")
    assert {k: v for k, v in entry.data.items() if k != "account"} == before
    menu = await entry.start_reconfigure_flow(hass)
    assert menu["menu_options"] == ["reconfigure_connection", "new_account", "syslog_off"]
    result = await next_page(hass, menu, {"next_step_id": "syslog_off"})
    result = await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    assert result["reason"] == "syslog_off_done"
    assert not made(xml_api)
    assert dict(entry.data) == before
    await hass.config_entries.async_unload(entry.entry_id)


async def test_syslog_alone_that_fails_changes_nothing(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """The server of today stays, and the dialog says that nothing changed."""
    entry = await own_entry(hass, "udp")
    data, options = dict(entry.data), dict(entry.options)
    result = await only_server(hass, entry, "syslog")
    entered = {"syslog_port": PORT + 1000, "address": "not one"}
    result = await next_page(hass, result, entered)
    assert (result["step_id"], result["errors"]) == ("reception_only", {"base": "address_needed"})
    xml_api.send_syslog = None
    result = await next_page(hass, result, {**entered, "address": HERE})
    assert result["step_id"] == "syslog_missing"
    result = await next_page(hass, result, {**RETRY, "next": "finish"})
    assert (result["type"], result["reason"]) == (FlowResultType.ABORT, "server_unchanged")
    await hass.async_block_till_done(wait_background_tasks=True)
    assert made(xml_api) == ["HomeAssistant"]
    assert (dict(entry.data), dict(entry.options)) == (data, options)
    assert not leftovers(hass)
    await hass.config_entries.async_unload(entry.entry_id)


async def test_the_reception_is_asked_for_only_with_a_tick(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """On a page of its own, and only what was ticked."""
    result = await login(hass)
    details = next(v for k, v in result["data_schema"].schema.items() if k == "details")
    assert not {str(k) for k in details.schema.schema} & set(RECEPTION_FIELDS)
    both = ("syslog_port", "netflow_port")
    for ticks, fields in (
        ({"syslog": True}, both[:1]), ({"netflow": True}, both[1:]),
        ({"syslog": True, "netflow": True}, both),
    ):
        page = await next_page(hass, result, first_page(scope(**ticks)))
        if "syslog" in ticks:
            assert page["step_id"] == "syslog_transport"
            assert tuple(str(k) for k in page["data_schema"].schema) == ("syslog_transport",)
            page = await next_page(hass, page, {"syslog_transport": "udp"})
        assert page["step_id"] == "reception"
        assert tuple(str(k) for k in page["data_schema"].schema) == fields
        await close(hass, page)
        result = await login(hass)
    await close(hass, result)


async def test_without_an_own_account_the_options_ask_for_no_new_one(
    hass: HomeAssistant, xml_api: FakeSophosApi, next_flow: None
) -> None:
    """What was changed on other pages before is saved."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    options = hass.config_entries.options
    result = await options.async_init(entry.entry_id)
    for step in ("write_access", {"write_access": True}, "syslog", "syslog_firewall"):
        result = await options.async_configure(
            result["flow_id"], {"next_step_id": step} if isinstance(step, str) else step
        )
    # Not without asking: cancelling the next pages would not take it back.
    assert result["step_id"] == "save_first"
    assert result["description_placeholders"] == {"pages": "Allow changes"}
    assert not entry.options.get("write_access")
    result = await options.async_configure(result["flow_id"], {"next_step_id": "back"})
    for step in ("syslog", "syslog_firewall", "save_and_go_on"):
        result = await options.async_configure(result["flow_id"], {"next_step_id": step})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["write_access"] is True
    shown = await hass.config_entries.flow.async_configure(result["next_flow"][1])
    assert shown["step_id"] == "server_login"
    hass.config_entries.flow.async_abort(shown["flow_id"])
    await hass.config_entries.async_unload(entry.entry_id)


async def test_an_older_home_assistant_names_the_way(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delattr(config_entries, "FlowType", raising=False)
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    options = hass.config_entries.options
    result = await options.async_init(entry.entry_id)
    for step in ("syslog", "syslog_firewall"):
        result = await options.async_configure(result["flow_id"], {"next_step_id": step})
    assert result["step_id"] == "use_reconfigure"
    assert result["description_placeholders"] == {
        "entry": "Let Home Assistant create its own account"
    }
    assert not hass.config_entries.flow.async_progress()
    result = await options.async_configure(result["flow_id"], {})
    assert result["step_id"] == "init"
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_reconfigure_that_does_not_start_loses_no_change(
    hass: HomeAssistant, xml_api: FakeSophosApi, next_flow: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The page names the way, and the menu still has the other changes."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)

    async def refused(self: Any, user_input: Any = None) -> Any:
        return self.async_abort(reason="setup_expired")

    monkeypatch.setattr(config_flow.SophosFirewallConfigFlow, "async_step_reconfigure", refused)
    options = hass.config_entries.options
    result = await options.async_init(entry.entry_id)
    for step in ("write_access", {"write_access": True}, "syslog", "syslog_firewall",
                 "save_and_go_on"):
        result = await options.async_configure(
            result["flow_id"], {"next_step_id": step} if isinstance(step, str) else step
        )
    assert result["step_id"] == "use_reconfigure"
    result = await options.async_configure(result["flow_id"], {})
    assert result["step_id"] == "unsaved"
    await options.async_configure(result["flow_id"], {"next_step_id": "save"})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["write_access"] is True
    await hass.config_entries.async_unload(entry.entry_id)


async def test_an_entry_deleted_meanwhile_ends_the_options_with_a_text(
    hass: HomeAssistant, xml_api: FakeSophosApi, next_flow: None
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    options = hass.config_entries.options
    result = await options.async_init(entry.entry_id)
    result = await options.async_configure(result["flow_id"], {"next_step_id": "syslog"})
    await hass.config_entries.async_remove(entry.entry_id)
    result = await options.async_configure(result["flow_id"], {"next_step_id": "syslog_firewall"})
    assert result["type"] is FlowResultType.ABORT
    strings = json.loads(Path(config_flow.__file__).with_name("strings.json").read_text("utf-8"))
    assert result["reason"] in strings["options"]["abort"]


async def test_pages_nobody_goes_on_with_end(
    hass: HomeAssistant, xml_api: FakeSophosApi, next_flow: None
) -> None:
    """The browser is closed before it shows what the options started."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    await from_the_options(hass, entry, "syslog")
    assert hass.config_entries.flow.async_progress()
    async_fire_time_changed(
        hass, dt_util.utcnow() + timedelta(seconds=setup_flow.FORGOTTEN_AFTER + 1)
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    assert not hass.config_entries.flow.async_progress()
    await hass.config_entries.async_unload(entry.entry_id)


@pytest.mark.parametrize("transport", ["udp", "tls"])
async def test_the_options_switch_syslog_off_on_the_firewall_too(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, next_flow: None, transport: str
) -> None:
    """Only the server and its certificate go; the account stays."""
    entry = await own_entry(hass, transport)
    server = made(xml_api)
    account = {
        k: v for k, v in entry.data["account"].items() if k not in ("syslog_server", "syslog_ca")
    }
    result = await from_the_options(hass, entry, "syslog", "off")
    flows = hass.config_entries.flow
    shown = await flows.async_configure(result["next_flow"][1])
    assert shown["step_id"] == "syslog_off"
    assert shown["description_placeholders"]["server"] == server[0]
    shown = await next_page(hass, shown, {"username": "admin", "password": PASSWORD})
    assert (shown["type"], shown["reason"]) == (FlowResultType.ABORT, "syslog_off_done")
    await hass.async_block_till_done(wait_background_tasks=True)
    assert not made(xml_api)
    assert not leftovers(hass)
    assert entry.data["account"] == account
    assert entry.options["syslog_enabled"] is False
    assert "syslog_tls" not in entry.options
    assert entry.state is ConfigEntryState.LOADED
    assert tcp_port_is_free()
    # Nothing of ours is left to switch off.
    options = hass.config_entries.options
    menu = await options.async_init(entry.entry_id)
    menu = await options.async_configure(menu["flow_id"], {"next_step_id": "syslog"})
    assert menu["menu_options"] == ["syslog_firewall", "syslog_here", "back"]
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_server_that_can_not_be_removed_is_named(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """Home Assistant stops receiving all the same."""
    entry = await own_entry(hass, "udp")
    xml_api.reject_removes = {"SyslogServers"}
    result = await start_reconfigure(hass, entry, "syslog_off")
    result = await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    assert result["reason"] == "server_left"
    await hass.async_block_till_done(wait_background_tasks=True)
    assert leftovers(hass) == ["- System services > Log settings: HomeAssistant"]
    assert entry.options["syslog_enabled"] is False
    assert "syslog_server" not in entry.data["account"]
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_wrong_login_switches_nothing_off(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    entry = await own_entry(hass)
    data, options, server = dict(entry.data), dict(entry.options), made(xml_api)
    result = await start_reconfigure(hass, entry, "syslog_off")
    result = await next_page(hass, result, {"username": "admin", "password": "wrong"})
    assert result["step_id"] == "syslog_off"
    assert result["errors"]
    await close(hass, result)
    assert (dict(entry.data), dict(entry.options), made(xml_api)) == (data, options, server)
    await hass.config_entries.async_unload(entry.entry_id)


async def test_deleting_the_entry_while_the_server_goes(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The notice names the account, not the server that is just going."""
    entry = await own_entry(hass)
    retire = setup_flow.SetupWork.retire

    async def meanwhile(self: Any, *args: Any) -> Any:
        await hass.config_entries.async_remove(entry.entry_id)
        return await retire(self, *args)

    monkeypatch.setattr(setup_flow.SetupWork, "retire", meanwhile)
    result = await start_reconfigure(hass, entry, "syslog_off")
    await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert not made(xml_api)
    [objects] = leftovers(hass)
    assert "homeassistant" in objects
    assert "Log settings" not in objects
    assert "Certificate" not in objects


async def test_nothing_is_said_to_be_off_when_it_is_not(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """Another dialog let go of the server since this page was opened."""
    entry = await own_entry(hass, "udp")
    server = made(xml_api)
    result = await start_reconfigure(hass, entry, "syslog_off")
    hass.config_entries.async_update_entry(
        entry, data={k: v for k, v in entry.data.items() if k != "account"}
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    result = await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    assert result["reason"] == "nothing_switched_off"
    assert made(xml_api) == server
    await hass.config_entries.async_unload(entry.entry_id)


async def test_an_older_last_page_does_not_bring_syslog_back(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """It built on the server that another dialog removed meanwhile."""
    entry = await own_entry(hass, "udp")
    older = await change(hass, entry, syslog=True, details={
        **ALL, "address": HERE, "syslog_transport": "udp", "syslog_port": PORT
    })
    assert older["step_id"] == "done"
    result = await start_reconfigure(hass, entry, "syslog_off")
    result = await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    assert result["reason"] == "syslog_off_done"
    result = await next_page(hass, older, {})
    assert result["reason"] == "setup_expired"
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["syslog_enabled"] is False
    assert "syslog_server" not in entry.data["account"]
    assert not made(xml_api)
    assert not leftovers(hass)
    await hass.config_entries.async_unload(entry.entry_id)


@pytest.mark.parametrize("transport", ["udp", "tls"])
async def test_a_new_server_replaces_the_old_one(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, transport: str
) -> None:
    entry = await own_entry(hass, transport)
    old = made(xml_api)
    result = await change(hass, entry, syslog=True)
    assert result["step_id"] == "done"
    assert set(old) < set(made(xml_api))
    await next_page(hass, result, {})
    await hass.async_block_till_done(wait_background_tasks=True)
    new = made(xml_api)
    assert new[0] == "HomeAssistant_2"
    assert not set(old) & set(new)
    assert entry.data["account"]["syslog_server"] == new[0]
    assert entry.data["account"]["syslog_ca"] == new[1]
    assert not leftovers(hass)
    await past_the_handover(hass)
    await entry.runtime_data.xml.client.test_connection()
    await asyncio.sleep(0.4)
    await hass.async_block_till_done()
    reception = hass.states.get(RECEPTION)
    assert reception is not None
    assert reception.state == "on"
    await hass.config_entries.async_unload(entry.entry_id)


async def test_closing_the_dialog_starts_the_old_syslog_again(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    entry = await own_entry(hass)
    data, options, before = dict(entry.data), dict(entry.options), made(xml_api)
    result = await change(hass, entry, syslog=True)
    await close(hass, result)
    assert made(xml_api) == before
    assert (dict(entry.data), dict(entry.options)) == (data, options)
    assert entry.state is ConfigEntryState.LOADED
    assert not tcp_port_is_free()
    await hass.config_entries.async_unload(entry.entry_id)


async def test_removing_the_account_removes_syslog(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    entry = await own_entry(hass)
    result = await start_reconfigure(hass, entry, "remove_account")
    await next_page(hass, result, {"username": "admin", "password": PASSWORD})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert not made(xml_api)
    assert not leftovers(hass)
    assert not hass.config_entries.async_entries(DOMAIN)


async def test_deleting_the_entry_names_syslog(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    entry = await own_entry(hass)
    await hass.config_entries.async_remove(entry.entry_id)
    [objects] = leftovers(hass)
    assert "- System services > Log settings: HomeAssistant" in objects
    assert "- Certificates > Certificate authorities: HomeAssistant_syslog_" in objects


# ── Hardening ─────────────────────────────────────────────────────────────────

RETRY = {"next": "retry", "syslog_transport": "udp"}


def key_files() -> list[Path]:
    return [folder / "key.pem" for folder in temporary_folders()]


async def test_a_retry_removes_what_the_first_try_left(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """The firewall refuses to remove the server; later it doesn't."""
    xml_api.send_syslog = None
    xml_api.reject_removes = {"SyslogServers"}
    result = await next_page(hass, await login(hass), syslog_scope())
    assert result["step_id"] == "syslog_missing"
    assert made(xml_api) == ["HomeAssistant"]

    xml_api.send_syslog = sender
    xml_api.reject_removes = set()
    result = await next_page(hass, result, {**RETRY, "syslog_port": PORT})
    assert result["step_id"] == "done"
    # The name of the preview: the first one was still taken then.
    assert made(xml_api) == ["HomeAssistant_2"]
    entry = (await next_page(hass, result, {}))["result"]
    await past_the_handover(hass)
    assert not leftovers(hass)
    await hass.config_entries.async_unload(entry.entry_id)


async def test_what_a_retry_can_not_remove_is_named_although_syslog_works(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    xml_api.send_syslog = None
    xml_api.reject_removes = {"SyslogServers"}
    result = await next_page(hass, await login(hass), syslog_scope())
    xml_api.send_syslog = sender
    result = await next_page(hass, result, {**RETRY, "syslog_port": PORT + 1000})
    assert result["step_id"] == "done"
    entry = (await next_page(hass, result, {}))["result"]
    await past_the_handover(hass)
    [objects] = leftovers(hass)
    assert objects == "- System services > Log settings: HomeAssistant"
    assert entry.data["account"]["syslog_server"] == "HomeAssistant_2"
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_refused_certificate_is_not_named_as_left(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    xml_api.reject_sets = {"CertificateAuthority"}
    result = await next_page(hass, await login(hass), syslog_scope("tls"))
    assert result["step_id"] == "syslog_missing"
    result = await next_page(hass, result, {**RETRY, "next": "finish", "syslog_port": PORT})
    await next_page(hass, result, {})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert not leftovers(hass)


@pytest.mark.parametrize("finished", [False, True])
async def test_the_key_goes_when_home_assistant_stops(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender,
    monkeypatch: pytest.MonkeyPatch, finished: bool,
) -> None:
    """On the last page, and between "Finish" and the start of the entry."""
    result = await next_page(hass, await login(hass), syslog_scope("tls"))
    [key] = key_files()
    assert key.stat().st_mode & 0o777 == 0o600
    if finished:
        monkeypatch.setattr(
            "custom_components.sophos_firewall.async_start_syslog", AsyncMock(return_value=None)
        )
        await next_page(hass, result, {})
        assert key_files() == [key]
    await hass.async_stop(force=True)
    assert not key_files()


async def test_the_setups_listener_goes_when_the_entry_has_its_own(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """So the same port is free again at once if the entry is removed, for a
    second setup with another certificate."""
    result = await next_page(hass, await login(hass), syslog_scope("tls"))
    entry = (await next_page(hass, result, {}))["result"]
    await hass.async_block_till_done(wait_background_tasks=True)
    assert not tcp_port_is_free()
    await hass.config_entries.async_remove(entry.entry_id)
    assert tcp_port_is_free()
    assert not key_files()


async def test_a_second_setup_ends_the_hand_over_of_the_first(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first entry never started its receiver."""
    monkeypatch.setattr(
        "custom_components.sophos_firewall.async_start_syslog", AsyncMock(return_value=None)
    )
    result = await next_page(hass, await login(hass), syslog_scope("tls"))
    entry = (await next_page(hass, result, {}))["result"]
    await hass.config_entries.async_remove(entry.entry_id)
    for tag in SYSLOG:
        xml_api.records[tag] = []
    result = await next_page(hass, await login(hass), syslog_scope("tls"))
    assert result["step_id"] == "done"
    await past_the_handover(hass)  # the first one's timer leaves the new port alone
    assert not tcp_port_is_free()
    await close(hass, result)


async def test_a_new_account_with_the_same_udp_port_uses_the_server_there_is(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """A second server for the same port would send every line twice, and the
    old one's line would pass for the first line of the new one."""
    entry = await own_entry(hass, "udp")
    details = {**ALL, "address": HERE, "syslog_transport": "udp", "syslog_port": PORT}
    result = await change(hass, entry, syslog=True, details=details)
    assert result["step_id"] == "done"
    await next_page(hass, result, {})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.data["username"] == "homeassistant-2"
    assert made(xml_api) == ["HomeAssistant"]
    assert entry.data["account"]["syslog_server"] == "HomeAssistant"
    assert not leftovers(hass)
    await hass.config_entries.async_unload(entry.entry_id)


async def test_our_server_is_gone_before_it_is_kept(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No preview was shown for it, so nothing is written either."""
    entry = await own_entry(hass, "udp")
    created = provisioning.Provisioner.create_account

    async def meanwhile(self: provisioning.Provisioner) -> None:
        await created(self)
        xml_api.records["SyslogServers"].clear()

    monkeypatch.setattr(provisioning.Provisioner, "create_account", meanwhile)
    details = {**ALL, "address": HERE, "syslog_transport": "udp", "syslog_port": PORT}
    sets = xml_api.count("set", "SyslogServers")
    result = await change(hass, entry, syslog=True, details=details)
    assert result["step_id"] == "syslog_missing"
    assert "'HomeAssistant'" in result["description_placeholders"]["error"]
    assert xml_api.count("set", "SyslogServers") == sets
    again = {"next": "retry", "syslog_transport": "udp", "syslog_port": PORT}
    result = await next_page(hass, result, again, confirm=False)
    assert result["step_id"] == "preview_syslog"
    await close(hass, result)
    await hass.config_entries.async_unload(entry.entry_id)


def has_second_loopback() -> bool:
    """Linux answers on all of 127.0.0.0/8, macOS only on 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind(("127.0.0.2", 0))
        except OSError:
            return False
    return True


@pytest.mark.skipif(not has_second_loopback(), reason="needs 127.0.0.2 to send from")
async def test_the_stored_sender_address_is_used(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """The firewall sends from another address than its host's."""
    entry = await own_entry(hass, "udp")
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "syslog_source": "127.0.0.2"}
    )
    await hass.async_block_till_done(wait_background_tasks=True)

    def other(server: dict[str, Any], _trusted: str) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.2", 0))
            sock.sendto(LOGIN.format(name="ha").encode(), (HOST, int(server["Port"])))

    xml_api.send_syslog = other
    details = {**ALL, "address": HERE, "syslog_transport": "udp", "syslog_port": PORT}
    result = await change(hass, entry, syslog=True, details=details)
    assert result["step_id"] == "done"
    await next_page(hass, result, {})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["syslog_source"] == "127.0.0.2"
    await hass.config_entries.async_unload(entry.entry_id)


async def test_closing_with_the_same_udp_port_leaves_the_old_server(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    entry = await own_entry(hass, "udp")
    details = {**ALL, "address": HERE, "syslog_transport": "udp", "syslog_port": PORT}
    await close(hass, await change(hass, entry, syslog=True, details=details))
    await hass.async_block_till_done(wait_background_tasks=True)
    assert made(xml_api) == ["HomeAssistant"]
    assert entry.runtime_data.syslog is not None
    await hass.config_entries.async_unload(entry.entry_id)


@pytest.mark.parametrize("unloaded", [False, True])
async def test_an_entry_that_starts_during_the_dialog_gets_its_port_back(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, unloaded: bool
) -> None:
    entry = await own_entry(hass)
    if unloaded:
        await hass.config_entries.async_unload(entry.entry_id)
    result = await change(hass, entry, syslog=True)
    if unloaded:
        await hass.config_entries.async_setup(entry.entry_id)
    else:
        await hass.config_entries.async_reload(entry.entry_id)
    assert entry.runtime_data.syslog is None  # the dialog has the port
    await close(hass, result)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.runtime_data.syslog is not None
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_foreign_login_keeps_the_syslog_that_is_used(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """The connection page with another account: the notice names only what is
    no longer needed, and the server stays ours."""
    entry = await own_entry(hass, "udp")
    result = await start_reconfigure(hass, entry, "reconfigure_connection")
    await next_page(hass, result, {
        "host": HOST, "port": 4444, "verify_ssl": False,
        "username": "admin", "password": PASSWORD,
    })
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.data["username"] == "admin"
    [objects] = leftovers(hass)
    assert "Log settings" not in objects
    assert entry.data["account"]["syslog_server"] == "HomeAssistant"
    await hass.config_entries.async_unload(entry.entry_id)


async def test_the_private_key_is_not_sent_to_the_browser(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    result = await next_page(hass, await login(hass), syslog_scope("tls"))
    result = await next_page(hass, result, {})
    assert "PRIVATE KEY" not in str(result["options"])
    entry = result["result"]
    assert "PRIVATE KEY" in entry.options["syslog_tls"]["key"]
    assert "PRIVATE KEY" not in str(entry.data)
    await past_the_handover(hass)
    diagnostics = str(await async_get_config_entry_diagnostics(hass, entry))
    for name in ("PRIVATE KEY", entry.data["account"]["syslog_ca"], "'HomeAssistant'"):
        assert name not in diagnostics
    await hass.config_entries.async_unload(entry.entry_id)


async def test_files_that_can_not_be_written_are_an_error_of_the_port(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(*_: Any, **__: Any) -> None:
        raise OSError("No space left on device")

    monkeypatch.setattr(Path, "write_text", full)
    result = await next_page(hass, await login(hass), syslog_scope("tls"))
    assert result["step_id"] == "syslog_missing"
    assert result["errors"] == {"syslog_port": "unknown"}
    assert not temporary_folders()
    await close(hass, result)


async def test_the_same_files_for_all_users_at_the_same_time(hass: HomeAssistant) -> None:
    stored = await hass.async_add_executor_job(make_certificate, HERE)

    async def use() -> None:
        async with certificate_files(hass, stored) as settings:
            await asyncio.sleep(0)
            assert Path(settings.keyfile or "").exists()

    for _ in range(50):
        await asyncio.gather(use(), use(), use())
    assert not temporary_folders()


async def test_folders_of_a_killed_home_assistant_are_removed(hass: HomeAssistant) -> None:
    ended = await asyncio.create_subprocess_exec(sys.executable, "-c", "")
    await ended.wait()
    temporary = Path(tempfile.gettempdir())
    running = temporary / f"sophos_firewall_syslog_{os.getppid()}_x"
    old = [temporary / f"sophos_firewall_syslog_{p}_x" for p in (ended.pid, os.getpid())]
    for folder in (running, *old):
        folder.mkdir()
        (folder / "key.pem").touch()
    stored = await hass.async_add_executor_job(make_certificate, HERE)
    async with certificate_files(hass, stored):
        assert running.exists()
        assert not any(folder.exists() for folder in old)


async def test_two_ports_kept_open_with_one_number(hass: HomeAssistant) -> None:
    """Two firewalls send to the same UDP port; each has its own listener."""
    ports = FirstLine(), FirstLine()
    for port, source in zip(ports, ("192.0.2.1", "192.0.2.2"), strict=True):
        await port.async_open(hass, PORT, source, None)
        async_keep_open(hass, port)
    await async_end_keeping(hass, PORT, "192.0.2.1")
    assert [port._open is None for port in ports] == [True, False]  # noqa: SLF001
    await past_the_handover(hass)
    assert ports[1]._open is None  # noqa: SLF001


async def test_trying_another_port_keeps_the_tls_connection(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    """The firewall would connect again only after up to 45 minutes."""
    entry = await own_entry(hass)
    receiver, connected = entry.runtime_data.syslog, sender.connected
    details = {**ALL, "address": HERE, "syslog_transport": "tls", "syslog_port": PORT + 1000}
    result = await change(hass, entry, syslog=True, details=details)
    assert result["step_id"] == "done"
    assert sender.connected == connected + 1
    await close(hass, result)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.runtime_data.syslog is receiver
    await entry.runtime_data.xml.client.test_connection()
    await asyncio.sleep(0.4)
    assert receiver.receiving
    await hass.config_entries.async_unload(entry.entry_id)


async def test_the_key_goes_with_a_change_to_udp(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    entry = await own_entry(hass)
    details = {**ALL, "address": HERE, "syslog_transport": "udp", "syslog_port": PORT}
    await next_page(hass, await change(hass, entry, syslog=True, details=details), {})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["syslog_transport"] == "udp"
    assert "syslog_tls" not in entry.options
    assert "CertificateAuthority" not in str(entry.data)
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_certificate_stored_despite_the_error_is_removed(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender
) -> None:
    xml_api.lying_sets = {"CertificateAuthority"}
    result = await next_page(hass, await login(hass), syslog_scope("tls"))
    assert result["step_id"] == "syslog_missing"
    assert not made(xml_api)
    await close(hass, result)
    assert not leftovers(hass)


# ── The suggested port ───────────────────────────────────────────────────────


def _shown_transport(result: Any) -> Any:
    assert result["step_id"] == "syslog_transport"
    return next(iter(result["data_schema"].schema)).default()


async def _again(hass: HomeAssistant, result: Any) -> Any:
    """The page as the dialog gets it when it is opened again."""
    return await hass.config_entries.flow.async_configure(result["flow_id"])


def _shown_port(result: Any) -> Any:
    """What the form has in the field, None if it is empty."""
    key = next(k for k in result["data_schema"].schema if k == "syslog_port")
    suggested = (key.description or {}).get("suggested_value")
    return default(key) if suggested is None else suggested


@pytest.mark.parametrize(
    ("transport", "entered", "port"),
    [("udp", None, "5140"), ("tls", None, "6514"), ("tls", 5140, "5140"), ("udp", 6514, "6514")],
)
async def test_the_port_follows_the_transport_unless_entered(
    hass: HomeAssistant, xml_api: FakeSophosApi, transport: str, entered: int | None, port: str
) -> None:
    """RFC 5425 has 6514 for TLS; one that was typed in stays."""
    result = await login(hass)
    chosen = first_page(syslog_scope())
    result = await next_page(hass, result, chosen)
    result = await next_page(hass, result, {"syslog_transport": transport})
    # Filled in, not left to a help text (test on a real firewall, 30.12.2026).
    assert _shown_port(result) == setup_flow.SUGGESTED_SYSLOG_PORT[transport]
    result = await next_page(hass, result, {"syslog_port": entered or int(port)}, confirm=False)
    assert result["step_id"].startswith("preview_syslog")
    assert result["description_placeholders"]["port"] == port
    result = await next_page(hass, result, {"next_step_id": "scope"})
    result = await next_page(hass, result, chosen)
    assert _shown_transport(result) == transport
    result = await next_page(hass, result, {"syslog_transport": transport})
    assert _shown_port(result) == int(port)
    await close(hass, result)


@pytest.mark.parametrize(
    ("transport", "stored", "shown", "after"),
    [("udp", 5140, None, 5140), ("tls", 6514, None, 6514),
     ("tls", 5140, 5140, 5140), ("udp", 6000, 6000, 6000)],
)
def test_an_existing_setup_keeps_its_port(
    transport: str, stored: int, shown: int | None, after: int
) -> None:
    """Sent as shown, it is the port of today."""
    assert setup_flow.own_port(transport, stored) == shown
    entered = {"syslog_transport": transport} | ({} if shown is None else {"syslog_port": shown})
    assert setup_flow._syslog_port(entered) == after  # noqa: SLF001
