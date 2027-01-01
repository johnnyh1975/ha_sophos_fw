"""Syslog reception (#125): the options page, the two entities, the repairs.

Real UDP and TLS sockets on the loopback interface; the sender is 127.0.0.1, the
fake firewall's API host too. FAILED_LOGIN is the line of a real SFOS 22.0.3
(standard syslog format, 26.12.2026) for a login over the API with a name
that doesn't exist; names, serial number and addresses are placeholders.
"""
from __future__ import annotations

import asyncio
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

import aio_syslog_netflow as asnf
import pytest
from aio_syslog_netflow import testing
from aio_syslog_netflow._bind import bind_socket
from aio_syslog_netflow.errors import (
    AddressNotAvailableError,
    ConfigError,
    ListenerConflictError,
    PermissionDeniedError,
)
from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import EVENT_HOMEASSISTANT_STOP, EVENT_STATE_CHANGED
from homeassistant.core import HomeAssistant, State
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_capture_events,
    mock_restore_cache_with_extra_data,
)

from custom_components.sophos_firewall.const import DEFAULT_SYSLOG_PORT, DOMAIN
from custom_components.sophos_firewall import config_flow, syslog_tls
from custom_components.sophos_firewall.diagnostics import async_get_config_entry_diagnostics
from custom_components.sophos_firewall.syslog_receiver import (
    HEALTH_CONFIRM,
    SILENT_AFTER,
    SyslogReceiver,
    async_start_syslog,
    async_test_port,
)
from custom_components.sophos_firewall.syslog_tls import make_certificate, usable_for

from .conftest import ENTRY_ID, in_sections, make_entry, page_field, setup_entry
from .fake_sophos import HOST, FakeSophosApi

#: One port per pytest-xdist worker and Python version, so that two runs never
#: open the same one.
PORT = 25140 + 100 * (sys.version_info.minor % 10) + int(os.environ.get("PYTEST_XDIST_WORKER", "gw0").removeprefix("gw") or 0)
RECEPTION = "binary_sensor.myfirewall_syslog_reception"
LOGINS = "event.myfirewall_failed_admin_logins"
LAST_FROM = "sensor.myfirewall_last_failed_admin_login"

FAILED_LOGIN = (
    '<29>device_name="fw1" timestamp="2026-12-26T23:54:10+0100" device_model="SFVH" '
    'device_serial_id="X1" log_id="065709517507" log_type="Event" log_component="API" '
    'log_subtype="Admin" status="Failed" severity="Notice" log_version=1 '
    'user_name="{name}" src_ip="192.0.2.7" '
    'message="{name} couldn\'t sign in to web admin console. wrong credentials"'
)
LOGIN = FAILED_LOGIN.replace('status="Failed"', 'status="Successful"')


@pytest.fixture(autouse=True)
def _sockets(socket_enabled: None, xml_api: FakeSophosApi) -> None:
    """Every test here opens real sockets and has a firewall to ask."""


@pytest.fixture
async def entry(hass: HomeAssistant) -> AsyncGenerator[MockConfigEntry]:
    entry = make_entry(snmp_enabled=False, syslog_enabled=True, syslog_port=PORT)
    await setup_entry(hass, entry)
    yield entry
    await hass.config_entries.async_unload(entry.entry_id)


async def send(hass: HomeAssistant, *lines: str) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for line in lines:
            sock.sendto(line.encode(), (HOST, PORT))
    await asyncio.sleep(0.4)  # the library delivers in batches, ten a second
    await hass.async_block_till_done()


async def silence(hass: HomeAssistant, receiver: SyslogReceiver, reads: int) -> None:
    """The clock moves past the limit; then this many looks at the health."""
    assert receiver.handle is not None
    testing.advance_clock(receiver.handle, SILENT_AFTER + 1)
    for _ in range(reads):
        # Called directly: moving Home Assistant's own clock would also stop
        # the loop that receives.
        receiver._async_check_health()  # noqa: SLF001
    await hass.async_block_till_done()


def issue(hass: HomeAssistant, kind: str) -> ir.IssueEntry | None:
    return ir.async_get(hass).async_get_issue(DOMAIN, f"{kind}_{ENTRY_ID}")


def port_is_free(port: int = PORT) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind((HOST, port))
        except OSError:
            return False
    return True


def state(hass: HomeAssistant, entity_id: str) -> Any:
    found = hass.states.get(entity_id)
    assert found is not None
    return found


# ── Failed sign-ins ───────────────────────────────────────────────────────────


async def test_three_failed_logins_are_one_event(
    hass: HomeAssistant, entry: MockConfigEntry
) -> None:
    line = FAILED_LOGIN.format(name="somebody")
    await send(hass, line, LOGIN.format(name="ha"), line)
    assert state(hass, LOGINS).state == "unknown"  # two typing errors
    assert state(hass, LAST_FROM).state == "unknown"

    await send(hass, line)
    event = state(hass, LOGINS)
    assert event.attributes["event_type"] == "failed"
    assert event.attributes["source_address"] == "192.0.2.7"
    assert event.attributes["attempts"] == 3
    assert event.attributes["service"] == "API"
    assert "somebody" not in repr(event.attributes)
    assert state(hass, LAST_FROM).state == "192.0.2.7"

    await send(hass, line, line, line)  # the pause after an event
    assert state(hass, LOGINS).state == event.state


@pytest.mark.parametrize("name", [
    'x" src_ip="198.51.100.1"\n',
    "x\n" + FAILED_LOGIN.format(name="y").replace("192.0.2.7", "198.51.100.1") + "\n",
], ids=["one field", "whole line"])
async def test_a_line_feed_in_the_user_name_brings_no_false_address(
    hass: HomeAssistant, entry: MockConfigEntry, name: str
) -> None:
    """SFOS 22.0.1 MR-1 writes a line feed as it is, inside the one datagram (#125)."""
    await send(hass, *[FAILED_LOGIN.format(name=name)] * 3)
    event = state(hass, LOGINS)
    assert event.attributes["event_type"] == "failed"
    assert event.attributes["source_address"] is None


async def test_a_made_up_address_in_the_user_name_is_not_shown(
    hass: HomeAssistant, entry: MockConfigEntry
) -> None:
    """SFOS does not escape quotes, so a user name can bring its own src_ip."""
    line = FAILED_LOGIN.format(name='x" src_ip="198.51.100.1')
    await send(hass, line, line, line)
    event = state(hass, LOGINS)
    assert event.attributes["event_type"] == "failed"
    assert event.attributes["source_address"] is None
    assert event.attributes["service"] is None
    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    assert diagnostics["syslog"]["events_ambiguous"] == 3


async def test_a_doubtful_address_does_not_leave_the_older_one(
    hass: HomeAssistant, entry: MockConfigEntry
) -> None:
    """The older address would look like the one of the latest event."""
    await send(hass, *[FAILED_LOGIN.format(name="x")] * 3)
    assert state(hass, LAST_FROM).state == "192.0.2.7"
    await send(hass, *[FAILED_LOGIN.format(name='x" src_ip="198.51.100.1')] * 3)
    assert state(hass, LOGINS).attributes["source_address"] is None
    assert state(hass, LAST_FROM).state == "unknown"


@pytest.mark.parametrize(
    ("stored", "shown"), [("192.0.2.7", "192.0.2.7"), (None, "unknown"), ("$(reboot)", "unknown")]
)
async def test_the_last_address_survives_a_restart(
    hass: HomeAssistant, stored: str | None, shown: str
) -> None:
    mock_restore_cache_with_extra_data(hass, [(
        State(LAST_FROM, stored or "unknown"),
        {"native_value": stored, "native_unit_of_measurement": None},
    )])
    entry = make_entry(snmp_enabled=False, syslog_enabled=True, syslog_port=PORT)
    await setup_entry(hass, entry)
    assert state(hass, LAST_FROM).state == shown
    await hass.config_entries.async_unload(entry.entry_id)


@pytest.mark.parametrize(
    ("sent", "shown"), [("$(reboot)", None), ("fe80::1%{{ states }} ; rm", "fe80::1")]
)
async def test_attributes_hold_only_an_address_and_a_short_name(
    hass: HomeAssistant, entry: MockConfigEntry, sent: str, shown: str | None
) -> None:
    """UDP proves no sender, and automations may use the attributes in commands."""
    line = (
        FAILED_LOGIN.format(name="x").replace("192.0.2.7", sent)
        .replace('"API"', '"API; reboot"')
    )
    await send(hass, line, line, line)
    event = state(hass, LOGINS)
    assert event.attributes["event_type"] == "failed"
    assert event.attributes["source_address"] == shown
    assert state(hass, LAST_FROM).state == (shown or "unknown")
    assert event.attributes["service"] is None


# ── Reception ─────────────────────────────────────────────────────────────────


async def test_reception_silence_and_back(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    receiver: SyslogReceiver = entry.runtime_data.syslog
    assert state(hass, RECEPTION).state == "unknown"
    await send(hass, LOGIN.format(name="ha"))
    assert state(hass, RECEPTION).state == "on"

    receiver._async_check_health()  # noqa: SLF001
    await silence(hass, receiver, HEALTH_CONFIRM - 1)
    assert state(hass, RECEPTION).state == "on"
    assert issue(hass, "syslog_silent") is None
    await silence(hass, receiver, 1)
    assert state(hass, RECEPTION).state == "off"
    found = issue(hass, "syslog_silent")
    assert found is not None
    assert found.severity is ir.IssueSeverity.WARNING
    assert found.translation_placeholders is not None
    assert found.translation_placeholders["port"] == str(PORT)
    assert found.translation_placeholders["minutes"] == "60"

    await send(hass, LOGIN.format(name="ha"))
    assert state(hass, RECEPTION).state == "on"
    assert issue(hass, "syslog_silent") is None


async def test_syslog_stays_available_without_the_xml_api(
    hass: HomeAssistant, entry: MockConfigEntry
) -> None:
    await send(hass, LOGIN.format(name="ha"))
    entry.runtime_data.xml.async_set_update_error(TimeoutError())
    await hass.async_block_till_done()
    assert state(hass, RECEPTION).state == "on"
    assert state(hass, LOGINS).state == "unknown"


async def test_home_assistant_stop_closes_the_port(
    hass: HomeAssistant, entry: MockConfigEntry
) -> None:
    assert not port_is_free()
    hass.bus.async_fire(EVENT_HOMEASSISTANT_STOP)
    await hass.async_block_till_done()
    assert port_is_free()


async def test_diagnostics_hold_no_address_and_no_name(
    hass: HomeAssistant, entry: MockConfigEntry
) -> None:
    await send(hass, *[FAILED_LOGIN.format(name="somebody")] * 3)
    syslog = (await async_get_config_entry_diagnostics(hass, entry))["syslog"]
    assert syslog["receiving"] is True
    assert syslog["health"]["status"] == "ok"
    assert syslog["failed_login_events"] == 1
    for private in (HOST, "192.0.2.7", "somebody"):
        assert private not in repr(syslog)


async def test_a_receiver_that_was_not_started(hass: HomeAssistant) -> None:
    receiver = SyslogReceiver(hass, make_entry(), port=PORT, source=HOST)
    receiver._async_check_health()  # noqa: SLF001
    await receiver.async_close()
    assert receiver.diagnostics() == {"started": False}


# ── Starting ──────────────────────────────────────────────────────────────────


async def test_a_taken_port_is_reported_and_the_rest_works(hass: HomeAssistant) -> None:
    entry = make_entry(snmp_enabled=False, syslog_enabled=True, syslog_port=PORT)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.bind((HOST, PORT))
        await setup_entry(hass, entry)
    assert entry.runtime_data.syslog is None
    assert hass.states.get(RECEPTION) is None
    found = issue(hass, "syslog_port_unavailable")
    assert found is not None
    assert found.translation_key == "syslog_port_unavailable"

    await hass.config_entries.async_reload(entry.entry_id)  # the port is free now
    await hass.async_block_till_done(wait_background_tasks=True)
    assert issue(hass, "syslog_port_unavailable") is None
    assert hass.states.get(RECEPTION) is not None
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_host_name_gets_its_own_text(hass: HomeAssistant) -> None:
    entry = make_entry(
        snmp_enabled=False, syslog_enabled=True, syslog_port=PORT, syslog_source="fw.example"
    )
    await setup_entry(hass, entry)
    found = issue(hass, "syslog_port_unavailable")
    assert found is not None
    assert found.translation_key == "syslog_no_address"
    await hass.config_entries.async_unload(entry.entry_id)


async def test_the_firewalls_host_name_is_resolved_at_each_start(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    addresses = {"fw.example": "192.0.2.1"}
    monkeypatch.setattr(
        "custom_components.sophos_firewall.syslog_receiver.socket.gethostbyname", addresses.get
    )
    entry = make_entry(snmp_enabled=False, syslog_enabled=True, syslog_port=PORT)
    entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(entry, data={**entry.data, "host": "fw.example"})
    receiver = await async_start_syslog(hass, entry)
    assert receiver is not None
    assert receiver.source == "192.0.2.1"
    await receiver.async_close()

    addresses["fw.example"] = "192.0.2.2"
    receiver = await async_start_syslog(hass, entry)
    assert receiver is not None
    assert receiver.source == "192.0.2.2"
    await receiver.async_close()


@pytest.mark.parametrize("error", [OSError("no space left"), ValueError("not a certificate")])
async def test_no_error_of_the_receiver_stops_the_integration(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    monkeypatch.setattr(SyslogReceiver, "async_start", AsyncMock(side_effect=error))
    entry = make_entry(snmp_enabled=False, syslog_enabled=True, syslog_port=PORT)
    await setup_entry(hass, entry)
    assert entry.state is ConfigEntryState.LOADED
    assert issue(hass, "syslog_port_unavailable") is not None
    await hass.config_entries.async_unload(entry.entry_id)


async def test_tls_without_a_stored_certificate_is_reported(hass: HomeAssistant) -> None:
    entry = make_entry(
        snmp_enabled=False, syslog_enabled=True, syslog_port=PORT, syslog_transport="tls"
    )
    await setup_entry(hass, entry)
    assert entry.state is ConfigEntryState.LOADED
    assert issue(hass, "syslog_port_unavailable") is not None
    await hass.config_entries.async_unload(entry.entry_id)


# ── The options page ──────────────────────────────────────────────────────────


async def submit(hass: HomeAssistant, entry: MockConfigEntry, **values: Any) -> dict[str, Any]:
    """The page with these values; saved if it accepts them."""
    flow = hass.config_entries.options
    result = await flow.async_init(entry.entry_id)
    for step in ("syslog", "syslog_here"):
        result = await flow.async_configure(result["flow_id"], {"next_step_id": step})
        assert result["step_id"] == step
    result = await flow.async_configure(result["flow_id"], in_sections(result, {"syslog_port": PORT, **values}))
    if result["type"] is FlowResultType.MENU:
        result = await flow.async_configure(result["flow_id"], {"next_step_id": "save"})
        await hass.async_block_till_done(wait_background_tasks=True)
    return dict(result)


async def test_off_by_default_then_on_and_off_again(hass: HomeAssistant) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    assert entry.runtime_data.syslog is None
    assert port_is_free(DEFAULT_SYSLOG_PORT)
    assert hass.states.get(RECEPTION) is None
    assert (await async_get_config_entry_diagnostics(hass, entry))["syslog"] is None

    await submit(hass, entry, syslog_enabled=True)
    assert entry.options["syslog_port"] == PORT
    assert entry.runtime_data.syslog.source == HOST
    assert hass.states.get(RECEPTION) is not None

    # Again while the entry listens on that port itself: no error.
    await submit(hass, entry, syslog_enabled=True, syslog_source=f" {HOST} ")
    assert entry.options["syslog_source"] == HOST

    await submit(hass, entry, syslog_enabled=False)
    assert port_is_free()
    registry = er.async_get(hass)
    assert registry.async_get(RECEPTION) is None
    assert registry.async_get(LOGINS) is None
    assert registry.async_get(LAST_FROM) is None
    await hass.config_entries.async_unload(entry.entry_id)


async def test_the_page_refuses_what_would_not_work(hass: HomeAssistant) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.bind((HOST, PORT))
        result = await submit(hass, entry, syslog_enabled=True)
    assert result["errors"] == {"syslog_port": "syslog_port_in_use"}
    result = await submit(hass, entry, syslog_enabled=True, syslog_source="fw.example")
    # An error of the page: the field is in a section, where none is shown.
    assert result["errors"] == {"base": "syslog_invalid_source"}
    assert page_field(result, "syslog_source")[2] is False
    assert "syslog_enabled" not in entry.options
    await hass.config_entries.async_unload(entry.entry_id)


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (ConfigError("port", "out of range"), {"syslog_port": "syslog_invalid_port"}),
        (PermissionDeniedError("below 1024", port=514), {"syslog_port": "syslog_port_privileged"}),
        (AddressNotAvailableError("no", port=PORT), {"syslog_port": "syslog_invalid_port"}),
        (
            ListenerConflictError("other settings", owners=("someone.else",)),
            {"syslog_port": "syslog_port_used_by_other"},
        ),
        (ListenerConflictError("own", owners=(f"{DOMAIN}.{ENTRY_ID}",)), {}),
    ],
)
async def test_each_error_of_the_library_has_its_text(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, error: Exception, expected: dict[str, str]
) -> None:
    """The errors a socket on the loopback can't produce."""

    class Hub:
        async def subscribe(self, *_: Any) -> None:
            raise error

    monkeypatch.setattr(asnf, "get_hub", Hub)
    assert await async_test_port(hass, make_entry(), PORT, HOST) == expected


# ── TLS ───────────────────────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def certificate() -> dict[str, str]:
    return make_certificate(HOST)


@pytest.fixture(autouse=True)
def own_temporary_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests that run at the same time put their key folders elsewhere."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))


def temporary_folders() -> set[Path]:
    return set(Path(tempfile.gettempdir()).glob("sophos_firewall_syslog_*"))


async def send_tls(hass: HomeAssistant, authority: str, name: str, *lines: str) -> None:
    """Like the firewall: checks the chain and the name, a line feed ends a line."""
    context = ssl.create_default_context(cadata=authority)
    _, writer = await asyncio.open_connection(HOST, PORT, ssl=context, server_hostname=name)
    writer.write("".join(f"{line}\n" for line in lines).encode())
    await writer.drain()
    await asyncio.sleep(0.4)
    writer.close()
    await hass.async_block_till_done()


async def test_tls_from_the_options_page_to_the_event(hass: HomeAssistant) -> None:
    before = temporary_folders()
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    flow = hass.config_entries.options
    page = await submit(hass, entry, syslog_enabled=True, syslog_transport="tls")
    assert page["step_id"] == "syslog_tls"
    page = dict(await flow.async_configure(page["flow_id"], {"address": "fw.example"}))
    assert page["errors"] == {"address": "syslog_tls_address"}
    page = dict(await flow.async_configure(page["flow_id"], {"address": HOST}))
    assert page["step_id"] == "syslog_ca"
    authority = page["description_placeholders"]["certificate"]
    assert "PRIVATE" not in authority
    assert "syslog_tls" not in entry.options  # nothing is stored before "Save"
    await flow.async_configure(page["flow_id"], {})
    await flow.async_configure(page["flow_id"], {"next_step_id": "save"})
    await hass.async_block_till_done(wait_background_tasks=True)

    await send_tls(hass, authority, HOST, *[FAILED_LOGIN.format(name="somebody")] * 3)
    assert state(hass, RECEPTION).state == "on"
    assert state(hass, LOGINS).attributes["attempts"] == 3
    # No file holds a key that can be used without the password in memory.
    [folder] = temporary_folders() - before
    written = "".join([file.read_text() for file in folder.iterdir()])
    assert "BEGIN ENCRYPTED PRIVATE KEY" in written
    assert "BEGIN PRIVATE KEY" not in written

    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    assert diagnostics["syslog"]["transport"] == "tls"
    assert "PRIVATE KEY" not in repr(diagnostics)
    assert "BEGIN" not in repr(diagnostics)

    # The page again: the firewall keeps the CA it has.
    page = await submit(hass, entry, syslog_enabled=True, syslog_transport="tls")
    page = dict(await flow.async_configure(page["flow_id"], {"address": HOST}))
    assert page["description_placeholders"]["certificate"] == authority
    flow.async_abort(page["flow_id"])

    await hass.config_entries.async_unload(entry.entry_id)
    assert temporary_folders() == before


def test_the_certificate_is_what_the_firewall_checks(certificate: dict[str, str]) -> None:
    """The address as common name, signed by the CA whose key is gone."""
    leaf = syslog_tls.x509.load_pem_x509_certificate(certificate["certificate"].encode())
    assert leaf.subject.rfc4514_string() == f"CN={HOST}"
    authority = syslog_tls.x509.load_pem_x509_certificate(certificate["authority"].encode())
    leaf.verify_directly_issued_by(authority)
    # The key that signed it is not kept anywhere.
    assert set(certificate) == {"address", "authority", "certificate", "key"}
    key = syslog_tls.serialization.load_pem_private_key(certificate["key"].encode(), None)
    assert key.public_key() == leaf.public_key()
    assert key.public_key() != authority.public_key()


def test_a_certificate_is_replaced_when_the_address_changes_or_it_ends(
    certificate: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert usable_for(certificate, HOST)
    assert not usable_for(certificate, "192.0.2.10")
    assert not usable_for(None, HOST)
    monkeypatch.setattr(syslog_tls, "RENEW_BEFORE", syslog_tls.VALID_FOR + timedelta(days=1))
    assert not usable_for(certificate, HOST)


@pytest.mark.parametrize("name", [
    'x" src_ip="198.51.100.1"\n',  # cuts the line before its real address
    "x\n" + FAILED_LOGIN.format(name="y").replace("192.0.2.7", "198.51.100.1") + "\n",
], ids=["cut line", "whole line"])
async def test_tls_a_line_feed_in_the_user_name_brings_no_false_address(
    hass: HomeAssistant, certificate: dict[str, str], name: str
) -> None:
    """SFOS 22.0.1 MR-1 writes a line feed as it is (#125), and over TLS it
    ends a line. The library marks such lines from 1.6.0 on. Not tried with a
    firewall over TLS."""
    entry = make_entry(
        snmp_enabled=False, syslog_enabled=True, syslog_port=PORT, syslog_transport="tls",
        syslog_tls=certificate,
    )
    await setup_entry(hass, entry)
    changes = async_capture_events(hass, EVENT_STATE_CHANGED)
    lines = [FAILED_LOGIN.format(name=name)] * 3
    await send_tls(hass, certificate["authority"], HOST, LOGIN.format(name="ha"), *lines)
    # Every event, not only the last: the pieces of a line may give several.
    shown = [event.data["new_state"].attributes for event in changes
             if event.data["entity_id"] == LOGINS]
    assert shown
    assert {attributes["event_type"] for attributes in shown} == {"failed"}
    assert {attributes["source_address"] for attributes in shown} == {None}
    await hass.config_entries.async_unload(entry.entry_id)


async def test_tls_silence_names_the_certificate(
    hass: HomeAssistant, certificate: dict[str, str]
) -> None:
    entry = make_entry(
        snmp_enabled=False, syslog_enabled=True, syslog_port=PORT, syslog_transport="tls",
        syslog_tls=certificate,
    )
    await setup_entry(hass, entry)
    await silence(hass, entry.runtime_data.syslog, HEALTH_CONFIRM)
    found = issue(hass, "syslog_silent")
    assert found is not None
    assert found.translation_key == "syslog_silent_tls"
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_taken_tls_port(
    hass: HomeAssistant, certificate: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Named on the page and at the start; no key file is left behind."""
    before = temporary_folders()
    entry = make_entry(
        snmp_enabled=False, syslog_enabled=True, syslog_port=PORT, syslog_transport="tls",
        syslog_tls=certificate,
    )
    monkeypatch.setattr(config_flow, "own_ipv4", lambda *_: HOST)
    # Taken by the library's own code, on every address. macOS would allow that
    # next to a socket on 127.0.0.1 only, Linux does not.
    with bind_socket(socket.SOCK_STREAM, PORT, None) as other:
        other.listen()
        await setup_entry(hass, entry)
        assert entry.runtime_data.syslog is None
        assert issue(hass, "syslog_port_unavailable") is not None
        page = await submit(hass, entry, syslog_enabled=True, syslog_transport="tls")
        page = dict(await hass.config_entries.options.async_configure(
            page["flow_id"], {"address": HOST}
        ))
    assert page["errors"] == {"base": "syslog_port_in_use"}
    assert temporary_folders() == before
    await hass.config_entries.async_unload(entry.entry_id)


async def test_files_that_can_not_be_written_are_an_error_of_the_page(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(*_: Any, **__: Any) -> None:
        raise OSError("No space left on device")

    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await submit(hass, entry, syslog_enabled=True, syslog_transport="tls")
    monkeypatch.setattr(Path, "write_text", full)
    flow = hass.config_entries.options
    result = dict(await flow.async_configure(result["flow_id"], {"address": HOST}))
    assert result["errors"] == {"base": "unknown"}
    await hass.config_entries.async_unload(entry.entry_id)
