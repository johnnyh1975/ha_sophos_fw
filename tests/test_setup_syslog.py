"""The setup adds a syslog server on the firewall (#125).

The fake firewall sends real lines to the port, over UDP and TLS. Over TLS it
behaves as measured on SFOS 22.0.3: it checks the chain and the name, and
connects when the server is saved, not again when the connection is lost.
"""
from __future__ import annotations

import asyncio
import os
import socket
import ssl
import sys
from collections.abc import AsyncGenerator
from datetime import timedelta
from typing import Any

import pytest
from aiohttp import FormData
from homeassistant.config_entries import SOURCE_RECONFIGURE, ConfigEntry, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import async_fire_time_changed
from yarl import URL

from custom_components.sophos_firewall import provisioning, setup_flow
from custom_components.sophos_firewall.const import DOMAIN

from .fake_sophos import HOST, PASSWORD, FakeSophosApi
from .setup_pages import ALL, HERE, close, login, names, next_page, scope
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
        self._tls: dict[str, asyncio.StreamWriter | None] = {}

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
        name = server["Name"]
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
        hass, dt_util.utcnow() + timedelta(seconds=setup_flow.SYSLOG_HANDOVER + 1)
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
    assert entry.options["syslog_source"] == HOST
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
    assert result["step_id"] == "scope_existing"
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
    await next_page(hass, result, {})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.data["username"] == "homeassistant-2"
    assert made(xml_api) == server
    assert entry.data["account"]["syslog_server"] == server[0]
    assert entry.data["account"]["syslog_ca"] == server[1]
    assert entry.options["syslog_tls"] == options["syslog_tls"]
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
