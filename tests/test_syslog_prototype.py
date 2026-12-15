"""PROTOTYPE: syslog receiver (gateway events, silence as a repair issue).

Real UDP sockets on the loopback interface; the sender is 127.0.0.1, the
fake firewall's API host too. The gateway lines follow the shape of the SFOS
syslog guides' samples (message ID 17814), with the other fields from a
real SFOS 22.0.3 Event line; log_id is invented.
"""
from __future__ import annotations

import asyncio
import socket
from typing import Any

import aio_syslog_netflow as asnf
import pytest
from aio_syslog_netflow import parsers, testing
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.helpers import issue_registry as ir

from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.syslog_receiver import (
    EVENT_GATEWAY,
    SILENT_AFTER,
    SyslogReceiver,
    async_test_port,
)

from .conftest import ENTRY_ID, make_entry, setup_entry
from .fake_sophos import HOST, FakeSophosApi

PORT = 25140
SILENT = f"syslog_silent_{ENTRY_ID}"
PORT_ISSUE = f"syslog_port_unavailable_{ENTRY_ID}"


def gateway_line(name: str, state: str) -> bytes:
    return (
        '<30>device_name="fw1" timestamp="2026-12-14T20:12:24+0100" device_model="SFVH" '
        'device_serial_id="X1" log_id="062709617814" log_type="Event" '
        'log_component="Gateway" log_subtype="System" severity="Information" '
        f'log_version=1 message="Gateway {name} is {state}"'
    ).encode()


def health_line() -> bytes:
    return (
        '<30>device_name="fw1" timestamp="2026-12-14T20:12:24+0100" device_model="SFVH" '
        'device_serial_id="X1" log_id="123526618011" log_type="System Health" '
        'log_component="CPU" log_subtype="Usage" severity="Information" log_version=1 '
        'system="1.20%" user="3.40%" idle="95.40%"'
    ).encode()


async def send(hass: HomeAssistant, *lines: bytes, port: int = PORT) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for line in lines:
            sock.sendto(line, (HOST, port))
    # Delivery is batched (at most ten times a second).
    for _ in range(20):
        await asyncio.sleep(0.05)
    await hass.async_block_till_done()


def options(**more: Any) -> dict[str, Any]:
    return {"syslog_enabled": True, "syslog_port": PORT, **more}


@pytest.fixture
async def gateway_events(hass: HomeAssistant) -> list[dict[str, Any]]:
    seen: list[dict[str, Any]] = []

    @callback
    def _seen(event: Event) -> None:
        seen.append(dict(event.data))

    hass.bus.async_listen(EVENT_GATEWAY, _seen)
    return seen


async def test_every_gateway_change_is_an_event(
    hass: HomeAssistant,
    socket_enabled: None,
    xml_api: FakeSophosApi,
    gateway_events: list[dict[str, Any]],
) -> None:
    entry = make_entry(snmp_enabled=False, **options())
    await setup_entry(hass, entry)
    receiver = entry.runtime_data.syslog
    assert receiver is not None

    await send(
        hass,
        gateway_line("WAN2", "Down"),
        gateway_line("WAN2", "Down"),  # a repeat is no change
        gateway_line("WAN2", "Up"),
        gateway_line("WAN2", "Down"),  # within the preset's 30 s cooldown
        health_line(),
    )
    assert [(e["gateway"], e["state"]) for e in gateway_events] == [
        ("WAN2", "down"),
        ("WAN2", "up"),
        ("WAN2", "down"),
    ]
    assert receiver.gateways == {"WAN2": "down"}
    await hass.config_entries.async_unload(entry.entry_id)
    assert receiver.handle is not None and receiver.handle.closed


def test_the_preset_rule_follows_each_change() -> None:
    """Down, Up, Down within the cooldown: three events, the last is Down."""
    detector = asnf.EventDetector([parsers.SOPHOS_SFOS.rule("gateway_status")])
    lines = [("Down", 0), ("Down", 1), ("Up", 2), ("Down", 3)]
    events = detector.feed(
        testing.message(gateway_line("WAN2", state), parser=parsers.SOPHOS_SFOS, received_at=1000.0 + n)
        for state, n in lines
    )
    assert [(event.key, event.state) for event in events] == [
        ("WAN2", "Down"),
        ("WAN2", "Up"),
        ("WAN2", "Down"),
    ]


async def test_silence_raises_an_issue_and_a_line_clears_it(
    hass: HomeAssistant,
    socket_enabled: None,
    xml_api: FakeSophosApi,
) -> None:
    entry = make_entry(snmp_enabled=False, **options())
    await setup_entry(hass, entry)
    receiver: SyslogReceiver = entry.runtime_data.syslog
    await send(hass, health_line())

    async def minutes(n: int) -> None:
        for _ in range(n):
            testing.advance_clock(receiver.handle, 60)
            # Home Assistant's timer is not moved (PHCC's freezer also
            # freezes the loop, so no datagram would arrive): the read the
            # timer makes is called directly.
            receiver._async_check_health()  # noqa: SLF001
            await hass.async_block_till_done()

    await minutes(int(SILENT_AFTER // 60) - 1)
    assert ir.async_get(hass).async_get_issue(DOMAIN, SILENT) is None
    await minutes(3)  # three reads in a row
    issue = ir.async_get(hass).async_get_issue(DOMAIN, SILENT)
    assert issue is not None
    assert issue.translation_placeholders["port"] == str(PORT)

    await send(hass, health_line())
    await minutes(1)
    assert ir.async_get(hass).async_get_issue(DOMAIN, SILENT) is None
    await hass.config_entries.async_unload(entry.entry_id)


async def test_port_taken_keeps_the_integration_running(
    hass: HomeAssistant, socket_enabled: None, xml_api: FakeSophosApi
) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.bind(("0.0.0.0", PORT))
        entry = make_entry(snmp_enabled=False, **options())
        await setup_entry(hass, entry)
        assert entry.runtime_data.syslog is None
        issue = ir.async_get(hass).async_get_issue(DOMAIN, PORT_ISSUE)
        assert issue is not None
        assert issue.translation_placeholders["reason"] == "PortInUseError"
        assert await async_test_port(None, PORT, HOST) == "port_in_use"
        await hass.config_entries.async_unload(entry.entry_id)


async def test_port_test_while_the_entry_runs(
    hass: HomeAssistant, socket_enabled: None, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False, **options())
    await setup_entry(hass, entry)
    # Same spec: the test shares the running listener, nothing to report.
    assert await async_test_port(entry, PORT, HOST) is None
    assert await async_test_port(entry, PORT, "fw.example") == "invalid_source"
    await hass.config_entries.async_unload(entry.entry_id)


async def test_api_host_as_name_needs_a_source(
    hass: HomeAssistant, socket_enabled: None, xml_api: FakeSophosApi
) -> None:
    """The library takes addresses only; a host name gives a ConfigError."""
    entry = make_entry(snmp_enabled=False, **options(syslog_source="fw.example"))
    await setup_entry(hass, entry)
    assert entry.runtime_data.syslog is None
    issue = ir.async_get(hass).async_get_issue(DOMAIN, PORT_ISSUE)
    assert issue.translation_placeholders["reason"] == "ConfigError"
    await hass.config_entries.async_unload(entry.entry_id)


async def test_diagnostics_have_counters_not_addresses(
    hass: HomeAssistant, socket_enabled: None, xml_api: FakeSophosApi
) -> None:
    from custom_components.sophos_firewall.diagnostics import (
        async_get_config_entry_diagnostics,
    )

    entry = make_entry(snmp_enabled=False, **options())
    await setup_entry(hass, entry)
    await send(hass, gateway_line("WAN1", "Up"), health_line())
    diag = await async_get_config_entry_diagnostics(hass, entry)
    syslog = diag["syslog"]
    assert syslog["health"]["status"] == "ok"
    assert syslog["stats"]["subscription"]["delivered"] == 2
    assert syslog["gateway_changes"] == 1
    assert HOST not in repr(syslog)
    await hass.config_entries.async_unload(entry.entry_id)
