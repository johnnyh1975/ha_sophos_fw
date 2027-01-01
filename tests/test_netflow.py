"""NetFlow reception (#125): the options page, the sensor, the repairs.

Real UDP sockets on the loopback interface, as in test_syslog.py. The
datagrams are NetFlow v5, the version SFOS 22.0.3 sends; the layout is
Cisco's (24-byte header, 48 bytes a record).
"""
from __future__ import annotations

import asyncio
import socket
import struct
import time
from collections.abc import AsyncGenerator
from typing import Any

import pytest
from aio_syslog_netflow import testing
from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import entity_registry as er
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.sophos_firewall.const import DEFAULT_NETFLOW_PORT, DOMAIN
from custom_components.sophos_firewall.diagnostics import async_get_config_entry_diagnostics
from custom_components.sophos_firewall.netflow_receiver import SILENT_AFTER, async_test_port
from custom_components.sophos_firewall.syslog_receiver import HEALTH_CONFIRM

from .conftest import ENTRY_ID, in_sections, make_entry, setup_entry
from .fake_sophos import HOST, FakeSophosApi
from .test_syslog import PORT as SYSLOG_PORT
from .test_syslog import issue, port_is_free, state

PORT = SYSLOG_PORT + 4000
RECEPTION = "binary_sensor.myfirewall_netflow_reception"


@pytest.fixture(autouse=True)
def _sockets(socket_enabled: None, xml_api: FakeSophosApi) -> None:
    """Every test here opens real sockets and has a firewall to ask."""


@pytest.fixture
async def entry(hass: HomeAssistant) -> AsyncGenerator[MockConfigEntry]:
    entry = make_entry(snmp_enabled=False, netflow_enabled=True, netflow_port=PORT)
    await setup_entry(hass, entry)
    yield entry
    if entry.state is ConfigEntryState.LOADED:
        await hass.config_entries.async_unload(entry.entry_id)


def datagram(records: int = 1) -> bytes:
    """A NetFlow v5 export of TCP connections between documentation addresses."""
    header = struct.pack(">HHIIIIBBH", 5, records, 60_000, int(time.time()), 0, 0, 0, 0, 0)
    record = struct.pack(
        ">4s4s4sHHIIIIHHBBBBHHBBH",
        socket.inet_aton("192.0.2.7"), socket.inet_aton("198.51.100.7"), bytes(4),
        1, 2, 3, 400, 50_000, 55_000, 50_000, 443, 0, 0x18, 6, 0, 0, 0, 0, 0, 0,
    )
    return header + record * records


async def send(hass: HomeAssistant, data: bytes) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(data, (HOST, PORT))
    await asyncio.sleep(0.4)  # the library delivers in batches
    await hass.async_block_till_done()


async def test_the_sensor_shows_whether_netflow_arrives(
    hass: HomeAssistant, entry: MockConfigEntry
) -> None:
    assert state(hass, RECEPTION).state == "unknown"
    await send(hass, b"\x00\x05 not NetFlow")
    assert state(hass, RECEPTION).state == "unknown"
    await send(hass, datagram(2))
    assert state(hass, RECEPTION).state == "on"

    shown = await async_get_config_entry_diagnostics(hass, entry)
    assert shown["netflow"]["receiving"] is True
    assert shown["netflow"]["health"]["status"]
    assert "192.0.2.7" not in repr(shown["netflow"])
    assert "198.51.100.7" not in repr(shown["netflow"])


async def test_datagrams_from_elsewhere_do_not_count(hass: HomeAssistant) -> None:
    entry = make_entry(
        snmp_enabled=False, netflow_enabled=True, netflow_port=PORT,
        netflow_source="192.0.2.1",  # the firewall; the test sends from 127.0.0.1
    )
    await setup_entry(hass, entry)
    await send(hass, datagram())
    assert state(hass, RECEPTION).state == "unknown"
    await hass.config_entries.async_unload(entry.entry_id)


async def test_silence_and_back(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    await send(hass, datagram())
    receiver = entry.runtime_data.netflow
    testing.advance_clock(receiver.handle, SILENT_AFTER + 1)
    for _ in range(HEALTH_CONFIRM - 1):
        receiver._async_check_health()  # noqa: SLF001
    assert issue(hass, "netflow_silent") is None
    receiver._async_check_health()  # noqa: SLF001
    await hass.async_block_till_done()
    assert state(hass, RECEPTION).state == "off"
    found = issue(hass, "netflow_silent")
    assert found is not None
    assert (found.translation_placeholders or {})["port"] == str(PORT)
    await send(hass, datagram())
    assert state(hass, RECEPTION).state == "on"
    assert issue(hass, "netflow_silent") is None


async def test_syslog_and_netflow_together(hass: HomeAssistant) -> None:
    entry = make_entry(
        snmp_enabled=False, netflow_enabled=True, netflow_port=PORT,
        syslog_enabled=True, syslog_port=SYSLOG_PORT,
    )
    await setup_entry(hass, entry)
    await send(hass, datagram())
    assert state(hass, RECEPTION).state == "on"
    assert state(hass, "binary_sensor.myfirewall_syslog_reception").state == "unknown"
    await hass.config_entries.async_unload(entry.entry_id)
    assert port_is_free(PORT)
    assert port_is_free(SYSLOG_PORT)


async def test_the_port_closes_when_home_assistant_stops(
    hass: HomeAssistant, entry: MockConfigEntry
) -> None:
    assert not port_is_free(PORT)
    hass.bus.async_fire(EVENT_HOMEASSISTANT_STOP)
    await hass.async_block_till_done()
    assert port_is_free(PORT)


async def test_a_taken_port_does_not_stop_the_entry(hass: HomeAssistant) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.bind((HOST, PORT))
        entry = make_entry(snmp_enabled=False, netflow_enabled=True, netflow_port=PORT)
        await setup_entry(hass, entry)
    assert entry.state is ConfigEntryState.LOADED
    assert entry.runtime_data.netflow is None
    assert issue(hass, "netflow_port_unavailable") is not None
    assert (await async_get_config_entry_diagnostics(hass, entry))["netflow"] is None
    await hass.config_entries.async_reload(entry.entry_id)
    assert issue(hass, "netflow_port_unavailable") is None
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_sender_that_is_no_address(hass: HomeAssistant) -> None:
    entry = make_entry(
        snmp_enabled=False, netflow_enabled=True, netflow_port=PORT, netflow_source="fw.invalid"
    )
    await setup_entry(hass, entry)
    found = issue(hass, "netflow_port_unavailable")
    assert found is not None
    assert found.translation_key == "netflow_no_address"


async def options(hass: HomeAssistant, entry: MockConfigEntry, page: str) -> Any:
    result = await hass.config_entries.options.async_init(entry.entry_id)
    for step in (page, f"{page}_here"):
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {"next_step_id": step}
        )
    return result


async def test_the_options_page_switches_it_on_and_off(hass: HomeAssistant) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    assert hass.states.get(RECEPTION) is None  # off by default
    flows = hass.config_entries.options
    for enabled in (True, False):
        result = await options(hass, entry, "netflow")
        if enabled:
            shown = {str(k): k.default() for k in result["data_schema"].schema if k != "sender"}
            assert shown == {"netflow_enabled": False, "netflow_port": DEFAULT_NETFLOW_PORT}
        result = await flows.async_configure(
            result["flow_id"],
            in_sections(result, {"netflow_enabled": enabled, "netflow_port": PORT}),
        )
        assert result["type"] is FlowResultType.MENU
        await flows.async_configure(result["flow_id"], {"next_step_id": "save"})
        await hass.async_block_till_done(wait_background_tasks=True)
        assert (hass.states.get(RECEPTION) is not None) is enabled
        assert port_is_free(PORT) is not enabled
    assert er.async_get(hass).async_get(RECEPTION) is None
    await hass.config_entries.async_unload(entry.entry_id)


async def test_errors_of_the_options_page(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    flows = hass.config_entries.options
    result = await options(hass, entry, "netflow")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.bind((HOST, PORT + 1000))
        for entered, errors in (
            ({"netflow_port": PORT + 1000}, {"netflow_port": "syslog_port_in_use"}),
            ({"netflow_source": "fw.invalid"}, {"base": "syslog_invalid_source"}),
        ):
            result = await flows.async_configure(
                result["flow_id"],
                in_sections(result, {"netflow_enabled": True, "netflow_port": PORT, **entered}),
            )
            assert result["errors"] == errors
    # Its own port, while the entry listens there.
    result = await flows.async_configure(
        result["flow_id"], in_sections(result, {"netflow_enabled": True, "netflow_port": PORT})
    )
    assert result["type"] is FlowResultType.MENU
    # Another sender on the same port: still its own.
    assert await async_test_port(entry, PORT, "127.0.0.9") == {}


async def test_one_port_for_syslog_and_netflow_is_an_error(
    hass: HomeAssistant, entry: MockConfigEntry
) -> None:
    """Also before either is saved."""
    flows = hass.config_entries.options
    result = await options(hass, entry, "syslog")
    syslog = {"syslog_enabled": True, "syslog_transport": "udp", "syslog_port": PORT}
    result = await flows.async_configure(result["flow_id"], in_sections(result, syslog))
    assert result["errors"] == {"syslog_port": "port_used_twice"}
    result = await flows.async_configure(
        result["flow_id"], in_sections(result, {**syslog, "syslog_port": SYSLOG_PORT})
    )
    for step in ("netflow", "netflow_here"):
        result = await flows.async_configure(result["flow_id"], {"next_step_id": step})
    result = await flows.async_configure(
        result["flow_id"],
        in_sections(result, {"netflow_enabled": True, "netflow_port": SYSLOG_PORT}),
    )
    assert result["errors"] == {"netflow_port": "port_used_twice"}


async def test_the_port_of_another_receiver(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    """Syslog of this entry holds the port, which the options do not show."""
    other = make_entry(snmp_enabled=False, syslog_enabled=True, syslog_port=SYSLOG_PORT)
    assert ENTRY_ID == other.entry_id
    from custom_components.sophos_firewall.syslog_receiver import async_start_syslog

    receiver = await async_start_syslog(hass, other)
    assert receiver is not None
    assert await async_test_port(entry, SYSLOG_PORT, HOST) == {
        "netflow_port": "port_used_twice"
    }
    await receiver.async_close()
    assert DOMAIN
