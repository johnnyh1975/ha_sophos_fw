"""PROTOTYPE: syslog receiver (gateway events, silence as a repair issue).

Real UDP sockets on the loopback interface; the sender is 127.0.0.1, the
fake firewall's API host too. The gateway lines follow the shape of the SFOS
syslog guides' samples (message ID 17814), with the other fields from a
real SFOS 22.0.3 Event line; log_id is invented.
"""
from __future__ import annotations

import asyncio
import os
import socket
import time
from typing import Any

import aio_syslog_netflow as asnf
import pytest
import voluptuous as vol
from aio_syslog_netflow import parsers, testing
from aio_syslog_netflow.errors import (
    AddressNotAvailableError,
    ConfigError,
    ListenerConflictError,
    PermissionDeniedError,
)
from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir

from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.syslog_receiver import (
    DEFAULT_SYSLOG_PORT,
    EVENT_GATEWAY,
    SILENT_AFTER,
    SyslogReceiver,
    async_test_port,
)

from .conftest import ENTRY_ID, make_entry, setup_entry
from .fake_sophos import HOST, FakeSophosApi

#: One port per pytest-xdist worker (check_all.sh runs the tests in
#: parallel), so that two workers never bind the same port.
PORT = 25140 + int(os.environ.get("PYTEST_XDIST_WORKER", "gw0").removeprefix("gw") or 0)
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


# ── Library 1.2.0: off by default, the options page, due() and ambiguous ──────


def _port_is_free(port: int = PORT) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind(("0.0.0.0", port))
        except OSError:
            return False
    return True


async def _syslog_page(hass: HomeAssistant, entry_id: str) -> dict[str, Any]:
    result = await hass.config_entries.options.async_init(entry_id)
    return await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "syslog"}
    )


async def _submit_and_save(
    hass: HomeAssistant, result: dict[str, Any], user_input: dict[str, Any]
) -> dict[str, Any]:
    result = await hass.config_entries.options.async_configure(result["flow_id"], user_input)
    if result["type"] is FlowResultType.FORM:
        return result  # refused: the page again, with errors
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "save"}
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    return result


async def test_off_by_default_binds_nothing(
    hass: HomeAssistant, socket_enabled: None, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    assert entry.runtime_data.syslog is None
    assert _port_is_free(DEFAULT_SYSLOG_PORT)
    result = await _syslog_page(hass, entry.entry_id)
    assert result["step_id"] == "syslog"
    schema = {
        str(key): key.default()
        for key in result["data_schema"].schema
        if key.default is not vol.UNDEFINED
    }
    assert schema["syslog_enabled"] is False
    assert schema["syslog_port"] == DEFAULT_SYSLOG_PORT
    await hass.config_entries.async_unload(entry.entry_id)


async def test_switching_on_in_the_options_listens_and_off_closes(
    hass: HomeAssistant,
    socket_enabled: None,
    xml_api: FakeSophosApi,
    gateway_events: list[dict[str, Any]],
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await _syslog_page(hass, entry.entry_id)
    result = await _submit_and_save(
        hass, result, {"syslog_enabled": True, "syslog_port": PORT, "syslog_source": ""}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options["syslog_enabled"] is True
    receiver = entry.runtime_data.syslog
    assert receiver is not None and receiver.source == HOST
    await send(hass, gateway_line("WAN1", "Down"))
    assert [(e["gateway"], e["state"], e["previous"]) for e in gateway_events] == [
        ("WAN1", "down", None)
    ]

    # The page again while the entry listens on the port: the test shares it.
    result = await _syslog_page(hass, entry.entry_id)
    result = await _submit_and_save(
        hass, result, {"syslog_enabled": False, "syslog_port": PORT, "syslog_source": ""}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.runtime_data.syslog is None
    assert receiver.handle is not None and receiver.handle.closed
    assert _port_is_free()
    await hass.config_entries.async_unload(entry.entry_id)


async def test_options_page_refuses_a_taken_port_and_a_host_name(
    hass: HomeAssistant, socket_enabled: None, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.bind(("0.0.0.0", PORT))
        result = await _syslog_page(hass, entry.entry_id)
        result = await _submit_and_save(
            hass, result, {"syslog_enabled": True, "syslog_port": PORT, "syslog_source": ""}
        )
        assert result["type"] is FlowResultType.FORM
        assert result["errors"] == {"syslog_port": "syslog_port_in_use"}
    result = await _submit_and_save(
        hass,
        result,
        {"syslog_enabled": True, "syslog_port": PORT, "syslog_source": "fw.example"},
    )
    assert result["errors"] == {"syslog_source": "syslog_invalid_source"}
    assert "syslog_enabled" not in entry.options  # nothing saved
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_change_held_back_by_the_rate_limit_arrives_later(
    hass: HomeAssistant,
    socket_enabled: None,
    xml_api: FakeSophosApi,
    gateway_events: list[dict[str, Any]],
) -> None:
    """Finding 12 of the first prototype: 11 changes in a burst, the last
    Down. The preset allows 10 a minute; since library 1.0.0b1 the held-back
    change comes from due() at the next health read with room, although the
    firewall sends no further line."""
    entry = make_entry(snmp_enabled=False, **options())
    await setup_entry(hass, entry)
    receiver: SyslogReceiver = entry.runtime_data.syslog
    states = ["Down", "Up"] * 5 + ["Down"]
    await send(hass, *(gateway_line("WAN2", state) for state in states))
    assert len(gateway_events) == 10
    assert receiver.gateways == {"WAN2": "up"}  # wrong until due()

    receiver._clock = lambda: time.time() + 61  # noqa: SLF001 (a minute on)
    receiver._async_check_health()  # noqa: SLF001
    await hass.async_block_till_done()
    assert receiver.gateways == {"WAN2": "down"}
    assert gateway_events[-1]["state"] == "down"
    assert gateway_events[-1]["previous"] == "up"
    assert len(gateway_events) == 11
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_line_with_an_injected_pair_is_no_gateway_change(
    hass: HomeAssistant,
    socket_enabled: None,
    xml_api: FakeSophosApi,
    gateway_events: list[dict[str, Any]],
) -> None:
    """Sophos escapes no quote, so logged text can carry a pair of its own.
    A gateway line with log_component twice is left out (library 1.1.0,
    threat model I10) and counted in the diagnostics."""
    from custom_components.sophos_firewall.diagnostics import (
        async_get_config_entry_diagnostics,
    )

    entry = make_entry(snmp_enabled=False, **options())
    await setup_entry(hass, entry)
    forged = gateway_line("WAN1", "Down").replace(
        b'log_subtype="System"', b'log_component="Gateway" log_subtype="System"'
    )
    await send(hass, forged)
    assert gateway_events == []
    diag = await async_get_config_entry_diagnostics(hass, entry)
    assert diag["syslog"]["events_ambiguous"] == 1
    await hass.config_entries.async_unload(entry.entry_id)


@pytest.mark.parametrize(
    ("error", "key"),
    [
        (ConfigError("port", "out of range"), "invalid_port"),
        (PermissionDeniedError("below 1024", port=514), "port_privileged"),
        (AddressNotAvailableError("not here", port=PORT), "bind_unavailable"),
        (ListenerConflictError("other spec", owners=("someone.else",)), "port_used_by_other"),
    ],
)
async def test_port_test_names_each_bind_error(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
    key: str,
) -> None:
    """The library's bind errors, one form error each (the ones a socket on
    the loopback can't produce are raised by a stand-in hub)."""

    class Hub:
        async def subscribe(self, *_: Any) -> None:
            raise error

    monkeypatch.setattr(asnf, "get_hub", Hub)
    assert await async_test_port(None, PORT, HOST) == key


async def test_odd_gateway_lines_and_repeats_fire_nothing(
    hass: HomeAssistant,
    socket_enabled: None,
    xml_api: FakeSophosApi,
    gateway_events: list[dict[str, Any]],
) -> None:
    """A gateway line without name or state, and the same state again (as
    after the cooldown), are no change."""
    entry = make_entry(snmp_enabled=False, **options())
    await setup_entry(hass, entry)
    receiver: SyslogReceiver = entry.runtime_data.syslog

    def event(key: str | None, state: str | None) -> asnf.Event:
        message = testing.message(gateway_line("WAN1", "Up"), parser=parsers.SOPHOS_SFOS)
        return asnf.Event(
            rule="gateway_status", key=key, count=1, first=1.0, last=1.0,
            sample=message, state=state, previous=None,
        )

    receiver._fire([event(None, None), event("WAN1", "Up"), event("WAN1", "Up")])  # noqa: SLF001
    assert [e["state"] for e in gateway_events] == ["up"]
    await hass.config_entries.async_unload(entry.entry_id)


async def test_home_assistant_stop_closes_the_port(
    hass: HomeAssistant, socket_enabled: None, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False, **options())
    await setup_entry(hass, entry)
    receiver: SyslogReceiver = entry.runtime_data.syslog
    hass.bus.async_fire(EVENT_HOMEASSISTANT_STOP)
    await hass.async_block_till_done()
    assert receiver.handle is not None and receiver.handle.closed
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_receiver_not_started_reads_and_reports_nothing(hass: HomeAssistant) -> None:
    receiver = SyslogReceiver(hass, make_entry(), port=PORT, source=HOST)
    receiver._async_check_health()  # noqa: SLF001
    await receiver.async_close()
    assert receiver.diagnostics() == {"started": False}
