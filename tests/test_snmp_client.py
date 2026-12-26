"""SNMPClient against a real UDP SNMP agent (tests/fake_snmp.py).

Every test drives the real pysnmp stack over a real socket — encoding,
GETBULK walks, timeouts and error mapping are all exercised for real.
"""
from __future__ import annotations

import asyncio
import warnings
from collections.abc import Iterator
from datetime import timedelta
from typing import Any
from unittest.mock import patch

import pytest
from homeassistant.core import HomeAssistant

from custom_components.sophos_firewall.models import (
    DeviceInfo,
    HaStatus,
    SystemHealth,
    SystemStats,
    VpnTunnel,
)
from custom_components.sophos_firewall.snmp_client import (
    SnmpV3Credentials,
    SNMPClient,
    SophosSNMPError,
    table_column,
    tenths_to_celsius,
    timeticks_to_seconds,
    to_int,
    to_str,
)

from .fake_snmp import (
    FAN_SPEED,
    PSU_STATUS,
    SOPHOS,
    VPN_ENTRY,
    FakeSnmpAgent,
    Gauge,
    Integer,
    OctetString,
)


async def _client(hass: HomeAssistant, community: str = "public") -> SNMPClient:
    client = SNMPClient("127.0.0.1", community=community)
    await client.preload(hass)
    return client


@pytest.fixture(autouse=True)
def _close_clients(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Close every client a test preloads (in the integration, the entry does)."""
    clients: list[SNMPClient] = []
    preload = SNMPClient.preload

    async def tracked(self: SNMPClient, hass: HomeAssistant) -> None:
        clients.append(self)
        await preload(self, hass)

    monkeypatch.setattr(SNMPClient, "preload", tracked)
    yield
    for client in clients:
        client.close()


# ── Value helpers ─────────────────────────────────────────────────────────────


def test_value_helpers_keep_missing_as_none() -> None:
    """Missing values must stay None — never become a plausible 0 (v1.0.x bug)."""
    assert to_int(None) is None
    assert to_int("abc") is None
    assert to_int(True) is None
    assert to_int(Integer(7)) == 7
    assert to_int("42 %") == 42
    assert to_str(None) is None
    assert to_str("  ") is None
    assert to_str(b"x") == "x"
    assert timeticks_to_seconds(None) is None
    assert timeticks_to_seconds(timedelta(seconds=90)) == 90
    assert timeticks_to_seconds(12345) == 123
    assert tenths_to_celsius(None) is None
    assert tenths_to_celsius(0) is None
    assert tenths_to_celsius(425) == 42.5


def test_table_column_reads_index_not_column() -> None:
    table = "1.2.3"
    data = {
        "1.2.3.1.2.1": "a",
        ".1.2.3.1.2.2": "b",       # leading dot tolerated
        "1.2.3.1.2": "x",          # no index
        "1.2.3.1.2.4.9": "x",      # two-part index
        "1.2.3.1.3.1": "x",        # other column
        "1.2.3.2.2.1": "x",        # other entry
    }
    assert table_column(data, table, "2") == {"1": "a", "2": "b"}


# ── Setup ─────────────────────────────────────────────────────────────────────


def test_client_requires_preload() -> None:
    with pytest.raises(RuntimeError, match="preload"):
        SNMPClient("127.0.0.1", community="public")._get_session()


async def test_concurrent_preloads_get_their_own_engine(
    hass: HomeAssistant, snmp_agent: FakeSnmpAgent
) -> None:
    """Several entries set up in parallel: one engine each, all usable."""
    clients = [SNMPClient("127.0.0.1", community="public") for _ in range(3)]
    await asyncio.gather(*(c.preload(hass) for c in clients))
    assert len({id(c._get_session().engine) for c in clients}) == 3
    for client in clients:
        assert await client.test_connection() == "MyFirewall"


async def test_close_releases_the_engine(hass: HomeAssistant, snmp_agent: FakeSnmpAgent) -> None:
    client = await _client(hass)
    assert await client.test_connection() == "MyFirewall"
    client.close()
    client.close()  # idempotent
    with pytest.raises(RuntimeError, match="preload"):
        await client.test_connection()


# ── Data ──────────────────────────────────────────────────────────────────────


async def test_device_info(hass: HomeAssistant, snmp_agent: FakeSnmpAgent) -> None:
    client = await _client(hass)
    assert await client.get_device_info() == DeviceInfo(
        name="MyFirewall",
        model="SFVH_KV01_SFOS",
        firmware="22.0.2 MR-2-Build546",
        serial="C0100TESTSERIAL",
        webcat_version="1.0.1.1207",
        ips_version="18.25.61",
    )


async def test_stats(hass: HomeAssistant, snmp_agent: FakeSnmpAgent) -> None:
    client = await _client(hass)
    stats = await client.get_stats()
    assert stats == SystemStats(
        current_date="Sun Sep 27 09:00:00 2026",
        uptime_seconds=6502743,
        disk_capacity_mb=72383, disk_percent=27,
        memory_capacity_mb=11969, memory_percent=33,
        swap_capacity_mb=4095, swap_percent=23,
        live_users=1, http_hits=21355078, ftp_hits=0,
        smtp_hits=19, imap_hits=47, pop3_hits=12,
    )


async def test_unimplemented_oid_is_none_not_zero(hass: HomeAssistant, snmp_agent: FakeSnmpAgent) -> None:
    snmp_agent.remove_prefix(f"{SOPHOS}.2.7.0")  # HTTP hits
    stats = await (await _client(hass)).get_stats()
    assert stats.http_hits is None
    assert stats.memory_percent == 33


async def test_services(hass: HomeAssistant, snmp_agent: FakeSnmpAgent) -> None:
    services = await (await _client(hass)).get_services()
    assert len(services) == 21
    assert services["ips"] == 3
    assert services["antispam"] == 0
    assert services["ssl_vpn"] == 7
    assert services["tomcat"] is None  # not implemented by the agent


async def test_licenses(hass: HomeAssistant, snmp_agent: FakeSnmpAgent) -> None:
    licenses = await (await _client(hass)).get_licenses()
    assert len(licenses) == 9
    assert licenses["base_fw"].status_code == 3
    assert licenses["base_fw"].expiry_date == "Dec 31 2999"
    assert licenses["enh_support"].status_code == 0
    assert licenses["enh_support"].expiry_date is None


async def test_vpn_tunnels_come_from_the_tunnel_table(hass: HomeAssistant, snmp_agent: FakeSnmpAgent) -> None:
    """Regression #18: v1.0.2 walked the IPsec *policy* table."""
    tunnels = await (await _client(hass)).get_vpn_tunnels()
    assert tunnels == {
        "1": VpnTunnel("1", "Azure-VPN", conn_status=1, activated=1, tunnels_configured=1),
        "2": VpnTunnel("2", "Branch-VPN", conn_status=0, activated=1, tunnels_configured=1),
        "3": VpnTunnel("3", "DR-Site", conn_status=2, activated=1, tunnels_configured=3),
    }
    assert "IKEv2-Policy" not in {t.name for t in tunnels.values()}


async def test_vpn_rows_without_name_are_skipped(hass: HomeAssistant, snmp_agent: FakeSnmpAgent) -> None:
    snmp_agent.remove_prefix(f"{VPN_ENTRY}.2.2")
    tunnels = await (await _client(hass)).get_vpn_tunnels()
    assert set(tunnels) == {"1", "3"}


async def test_vpn_walk_uses_getbulk(hass: HomeAssistant, snmp_agent: FakeSnmpAgent) -> None:
    await (await _client(hass)).get_vpn_tunnels()
    assert "getbulk" in snmp_agent.requests
    assert "getnext" not in snmp_agent.requests


async def test_long_tables_are_walked_completely(hass: HomeAssistant, snmp_agent: FakeSnmpAgent) -> None:
    """Tables longer than one GETBULK answer must not be truncated.

    puresnmp 2.0.1 drops rows when several columns are bulk-walked in one
    call; the client walks each column on its own.
    """
    for i in range(4, 80):
        snmp_agent.set(f"{VPN_ENTRY}.2.{i}", OctetString(f"T{i}".encode()))
        snmp_agent.set(f"{VPN_ENTRY}.9.{i}", Integer(1))
    tunnels = await (await _client(hass)).get_vpn_tunnels()
    assert len(tunnels) == 79
    assert all(t.conn_status is not None for t in tunnels.values())


async def test_health_on_virtual_appliance(hass: HomeAssistant, snmp_agent: FakeSnmpAgent) -> None:
    health = await (await _client(hass)).get_system_health()
    assert health == SystemHealth()
    assert not health.has_hardware_sensors


async def test_health_on_hardware_parses_mib_layout(hass: HomeAssistant, hardware_agent: FakeSnmpAgent) -> None:
    """Regression (Befund 2): fan/PSU tables were keyed by column, not row."""
    health = await (await _client(hass)).get_system_health()
    assert health == SystemHealth(
        cpu_temperature_c=42.0,
        npu_temperature_c=65.0,
        fans={"fan_1": 3000, "fan_2": 3150, "fan_3": 2900},
        psus={"psu_1": True, "psu_2": False},
    )


async def test_health_ignores_foreign_columns(hass: HomeAssistant, hardware_agent: FakeSnmpAgent) -> None:
    hardware_agent.set(f"{SOPHOS}.9.3.1.3.1", Gauge(1))       # other column
    hardware_agent.set(f"{FAN_SPEED}.4.9", Gauge(9999))       # two-part index
    hardware_agent.set(f"{PSU_STATUS}.3", Integer(7))         # unknown status → down
    health = await (await _client(hass)).get_system_health()
    assert health.fans == {"fan_1": 3000, "fan_2": 3150, "fan_3": 2900}
    assert health.psus == {"psu_1": True, "psu_2": False, "psu_3": False}


async def test_ha_status(hass: HomeAssistant, snmp_agent: FakeSnmpAgent) -> None:
    assert await (await _client(hass)).get_ha_status() == HaStatus(
        enabled=False, current_state=0, peer_state=0
    )


# ── Failures ──────────────────────────────────────────────────────────────────


async def test_silent_agent_raises_instead_of_zeros(hass: HomeAssistant, snmp_agent: FakeSnmpAgent) -> None:
    """Regression (A1): v1.0.x turned a timeout into 0 % memory, 0 hits, …"""
    client = await _client(hass)
    snmp_agent.drop_all = True
    with pytest.raises(SophosSNMPError):
        await client.get_stats()


async def test_wrong_community_raises(hass: HomeAssistant, snmp_agent: FakeSnmpAgent) -> None:
    client = await _client(hass, community="wrong")
    with pytest.raises(SophosSNMPError):
        await client.test_connection()


async def test_walk_failing_half_way_raises(hass: HomeAssistant, snmp_agent: FakeSnmpAgent) -> None:
    """A partial table would make rows vanish and their entities be deleted."""
    for i in range(4, 60):
        snmp_agent.set(f"{VPN_ENTRY}.2.{i}", Integer(i))
    client = await _client(hass)
    snmp_agent.answer_limit = 1
    with pytest.raises(SophosSNMPError):
        await client.get_vpn_tunnels()


async def test_unexpected_errors_are_not_masked(hass: HomeAssistant, snmp_agent: FakeSnmpAgent, monkeypatch) -> None:
    """Programming errors must surface, not be reported as 'agent unreachable'."""
    client = await _client(hass)

    async def broken(*args, **kwargs):
        raise KeyError("bug")

    monkeypatch.setattr(client, "_request", broken)
    with pytest.raises(KeyError):
        await client.get_stats()


# ── UDP transport ─────────────────────────────────────────────────────────────


async def test_cancelled_requests_do_not_leak_sockets(
    hass: HomeAssistant, snmp_agent: FakeSnmpAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    """puresnmp leaked a socket per cancelled request (hence our old sender).

    pysnmp sends every request of an engine through one UDP transport; a
    request cancelled by the operation budget must not open more, and
    close() must close it.
    """
    from pysnmp.carrier.asyncio.dgram.base import DgramAsyncioProtocol

    from custom_components.sophos_firewall import snmp_client as module

    transports: list[asyncio.BaseTransport] = []
    original = DgramAsyncioProtocol.connection_made

    def track(self, transport):
        transports.append(transport)
        original(self, transport)

    monkeypatch.setattr(DgramAsyncioProtocol, "connection_made", track)
    monkeypatch.setattr(module, "SNMP_OPERATION_BUDGET", 0.2)  # cancels mid-attempt
    client = await _client(hass)
    snmp_agent.drop_all = True
    for _ in range(3):
        with pytest.raises(SophosSNMPError):
            await client.get_stats()
    client.close()
    # the fake agent's own server transport was opened before the patch
    assert len(transports) == 1
    assert transports[0].is_closing()


@pytest.mark.parametrize("v3", [False, True], ids=["v2c", "v3"])
async def test_no_file_io_in_the_event_loop_after_preload(
    hass: HomeAssistant, snmp_agent: FakeSnmpAgent, v3: bool
) -> None:
    """preload() loads every MIB module; requests never touch the disk in the loop.

    pysnmp loads MIB modules lazily: on the first request (var-binds) and the
    first received packet (rfc3412 imports snmpInPkts). Field test on SFOS
    22.0.3 MR-3 / HA 2026.12 logged "Detected blocking call" for both (#65).
    HA's detector skips open/listdir under tests, so count them here.
    """
    import builtins
    import os
    import threading

    snmp_agent.add_v3_user("ha", "sha256", "authpass1", "aes", "privpass1")
    cred = SnmpV3Credentials("ha", "sha256", "authpass1", "aes", "privpass1") if v3 else None
    # Warm up the fake agent, which shares the loop, so only the client's I/O counts.
    warm = SNMPClient("127.0.0.1", v3=cred)
    await warm.preload(hass)
    await warm.test_connection()

    client = SNMPClient("127.0.0.1", v3=cred)
    await client.preload(hass)
    loop_thread = threading.get_ident()
    calls: list[str] = []

    def recorder(name: str, real: Any) -> Any:
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            if threading.get_ident() == loop_thread:
                calls.append(f"{name}{args[:1]}")
            return real(*args, **kwargs)
        return wrapped

    with (
        patch.object(builtins, "open", recorder("open", builtins.open)),
        patch.object(os, "listdir", recorder("listdir", os.listdir)),
    ):
        assert await client.test_connection()
    assert calls == []


async def test_closed_port_raises_within_the_budget(
    hass: HomeAssistant, socket_enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A host without SNMP: an error within the time limits, never a hang.

    puresnmp failed at once on the ICMP port-unreachable; pysnmp ignores
    ICMP errors, so this now takes SNMP_TIMEOUT × SNMP_RETRIES.
    """
    import socket

    from custom_components.sophos_firewall import snmp_client as module

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    closed_port = sock.getsockname()[1]
    sock.close()
    monkeypatch.setattr(module, "SNMP_TIMEOUT", 0.2)
    client = SNMPClient("127.0.0.1", community="public", port=closed_port)
    await client.preload(hass)
    loop = asyncio.get_running_loop()
    start = loop.time()
    with pytest.raises(SophosSNMPError):
        await client.get_stats()
    assert loop.time() - start < 2


async def test_lost_packets_are_retried(
    hass: HomeAssistant, snmp_agent: FakeSnmpAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    from custom_components.sophos_firewall import snmp_client as module

    monkeypatch.setattr(module, "SNMP_RETRIES", 3)
    monkeypatch.setattr(module, "SNMP_OPERATION_BUDGET", 5)
    client = await _client(hass)
    snmp_agent.drop_next = 2  # first two attempts lost, third answered
    assert (await client.get_stats()).memory_percent == 33


async def test_failed_walk_cancels_sibling_walks(
    hass: HomeAssistant, snmp_agent: FakeSnmpAgent
) -> None:
    """One failing column must not leave the other column walks running."""
    for i in range(4, 80):
        snmp_agent.set(f"{VPN_ENTRY}.9.{i}", Integer(1))
    client = await _client(hass)
    snmp_agent.drop_prefixes = {f"{VPN_ENTRY}.2"}  # the name column never answers
    with pytest.raises(SophosSNMPError):
        await client.get_vpn_tunnels()
    pending = [
        t for t in asyncio.all_tasks()
        if getattr(t.get_coro(), "__qualname__", "").endswith("_walk_columns.<locals>._walk")
    ]
    assert not pending


async def test_startup_burst_against_a_serial_agent(
    hass: HomeAssistant, snmp_agent: FakeSnmpAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Field test 1.1 beta: every endpoint at once overloaded the SFOS agent.

    The agent answers one request at a time. Without a concurrency limit the
    tail of the burst waits longer than the per-attempt timeout and fails.
    """
    from custom_components.sophos_firewall import snmp_client as module

    monkeypatch.setattr(module, "SNMP_OPERATION_BUDGET", 10)
    snmp_agent.serial_delay = 0.2

    async def burst() -> list[object]:
        client = await _client(hass)
        return await asyncio.gather(
            client.get_stats(), client.get_services(), client.get_vpn_tunnels(),
            client.get_ha_status(), client.get_system_health(), client.get_licenses(),
            client.get_device_info(), return_exceptions=True,
        )

    monkeypatch.setattr(module, "SNMP_MAX_CONCURRENT", 12)  # first 1.1 beta
    assert any(isinstance(r, SophosSNMPError) for r in await burst())
    await asyncio.sleep(1.5)  # let the agent drain the retransmissions

    monkeypatch.setattr(module, "SNMP_MAX_CONCURRENT", 2)
    results = await burst()
    assert not any(isinstance(r, Exception) for r in results), results


async def test_placeholder_texts_are_missing_values(
    hass: HomeAssistant, snmp_agent: FakeSnmpAgent
) -> None:
    """Field test: SFOS 22.0.2 reports the webcat version as 'Not Available'."""
    snmp_agent.set(f"{SOPHOS}.1.5.0", OctetString(b"Not Available"))
    snmp_agent.set(f"{SOPHOS}.5.8.2.0", OctetString(b"fail"))
    client = await _client(hass)
    assert (await client.get_device_info()).webcat_version is None
    assert (await client.get_licenses())["enh_plus"].expiry_date is None


# ── pysnmp edge cases ─────────────────────────────────────────────────────────


def test_value_helpers_read_pysnmp_types() -> None:
    from pysnmp.proto.rfc1902 import IpAddress, ObjectName

    assert to_str(IpAddress("192.0.2.1")) == "192.0.2.1"
    assert to_str(ObjectName("1.3.6.1")) == "1.3.6.1"


async def test_unusable_target_raises(hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch) -> None:
    """An unresolvable host fails preload with SophosSNMPError, engine closed."""
    from pysnmp.hlapi.v3arch import asyncio as hlapi

    async def unresolvable(*args, **kwargs):
        raise OSError("name resolution failed")

    monkeypatch.setattr(hlapi.UdpTransportTarget, "create", unresolvable)
    client = SNMPClient("firewall.invalid", community="public")
    with pytest.raises(SophosSNMPError, match="unusable"):
        await client.preload(hass)
    with pytest.raises(RuntimeError, match="preload"):
        client._get_session()


async def test_error_status_raises(
    hass: HomeAssistant, snmp_agent: FakeSnmpAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An agent's error-status (e.g. genErr) is a failure, not a value."""
    from pysnmp.hlapi.v3arch import asyncio as hlapi

    client = await _client(hass)

    async def gen_err(*args, **kwargs):
        return None, 5, 1, ()

    monkeypatch.setattr(hlapi, "get_cmd", gen_err)
    with pytest.raises(SophosSNMPError, match="at index 1"):
        await client.get_stats()


async def test_walk_stops_on_empty_answer_and_refuses_loops(
    hass: HomeAssistant, snmp_agent: FakeSnmpAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = await _client(hass)
    root = f"{VPN_ENTRY}.2"

    async def empty(kind, oids):
        return []

    monkeypatch.setattr(client, "_request", empty)
    assert await client._walk_column(root) == []

    async def same_oid(kind, oids):
        return [(f"{root}.1", OctetString(b"a")), (f"{root}.1", OctetString(b"a"))]

    monkeypatch.setattr(client, "_request", same_oid)
    with pytest.raises(SophosSNMPError, match="not increasing"):
        await client._walk_column(root)


# ── SNMPv3 ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("auth", "priv"),
    [("sha256", "aes"), ("sha512", "aes"), ("sha512", "des"), ("md5", "none")],
)
@pytest.mark.usefixtures("snmp_waits_for_answers")
async def test_snmp_v3_combinations(
    hass: HomeAssistant, snmp_agent: FakeSnmpAgent, auth: str, priv: str
) -> None:
    """Every authentication/encryption pair SFOS offers (field data, #57)."""
    from custom_components.sophos_firewall.snmp_client import SnmpV3Credentials

    priv_key = None if priv == "none" else "privpass1"
    snmp_agent.add_v3_user("ha", auth, "authpass1", priv, priv_key)
    client = SNMPClient(
        "127.0.0.1",
        v3=SnmpV3Credentials("ha", auth, "authpass1", priv, priv_key),
    )
    await client.preload(hass)
    assert await client.test_connection() == "MyFirewall"
    assert (await client.get_vpn_tunnels())["1"].name == "Azure-VPN"  # GETBULK too


async def test_agent_and_client_never_share_an_engine_id(snmp_agent: FakeSnmpAgent) -> None:
    """pysnmp's default engine ID differs between two engines of one process
    only in 16 bits of a memory address. With the same ID the client drops
    every SNMPv3 answer: a flaky timeout (#236 CI). So all but these 16 bits
    must differ."""
    from pysnmp.entity.engine import SnmpEngine

    def engine_id(engine: SnmpEngine) -> bytes:
        (symbol,) = engine.get_mib_builder().import_symbols(
            "__SNMP-FRAMEWORK-MIB", "snmpEngineID"
        )
        return bytes(symbol.syntax.asOctets())

    assert engine_id(snmp_agent._engine)[:-2] != engine_id(SnmpEngine())[:-2]


@pytest.mark.usefixtures("snmp_waits_for_answers")
async def test_snmp_v3_wrong_user_is_an_auth_error(
    hass: HomeAssistant, snmp_agent: FakeSnmpAgent
) -> None:
    from custom_components.sophos_firewall.snmp_client import (
        SnmpV3Credentials,
        SophosSNMPAuthError,
    )

    snmp_agent.add_v3_user("ha", "sha256", "authpass1", "aes", "privpass1")
    client = SNMPClient(
        "127.0.0.1", v3=SnmpV3Credentials("nobody", "sha256", "authpass1", "aes", "privpass1")
    )
    await client.preload(hass)
    with pytest.raises(SophosSNMPAuthError, match="Unknown USM user"):
        await client.test_connection()


def test_options_without_protocol_mean_v2c() -> None:
    """Entries set up before 1.4 store no snmp_protocol: they stay on v2c."""
    from custom_components.sophos_firewall.snmp_client import snmp_client_from_options

    client = snmp_client_from_options("fw", {"snmp_enabled": True, "snmp_community": "c"})
    assert client._v3 is None
    assert client._community == "c"


# ── pysnmp's CFB warning (field log, 1.4.0b2) ─────────────────────────────────

_CFB_TEXT = (
    "CFB has been moved to cryptography.hazmat.decrepit.ciphers.modes.CFB and "
    "will be removed from cryptography.hazmat.primitives.ciphers.modes in 49.0.0."
)
_AES_MODULE = "pysnmp.proto.secmod.rfc3826.priv.aes"


def _warn_from(module: str) -> list[warnings.WarningMessage]:
    with warnings.catch_warnings(record=True) as caught:
        warnings.warn_explicit(_CFB_TEXT, UserWarning, "aes.py", 174, module=module, registry={})
    return caught


def test_cfb_warning_is_ignored_only_from_pysnmp_aes() -> None:
    from custom_components.sophos_firewall.snmp_client import _ignore_pysnmp_cfb_warning

    with warnings.catch_warnings():
        _ignore_pysnmp_cfb_warning()
        _ignore_pysnmp_cfb_warning()
        matching = [f for f in warnings.filters if f[0] == "ignore" and f[3] is not None
                    and f[3].pattern.startswith("pysnmp")]
        assert len(matching) == 1  # added once, not on every poll
        assert _warn_from(_AES_MODULE) == []
        assert len(_warn_from("some.other.module")) == 1  # nothing else hidden


def test_cfb_filter_comes_back_after_a_catch_warnings_block() -> None:
    """A filter added inside someone's catch_warnings() is gone when the block
    ends; the next request puts it back."""
    from custom_components.sophos_firewall.snmp_client import _ignore_pysnmp_cfb_warning

    with warnings.catch_warnings():
        with warnings.catch_warnings():
            _ignore_pysnmp_cfb_warning()
        assert len(_warn_from(_AES_MODULE)) == 1
        _ignore_pysnmp_cfb_warning()
        assert _warn_from(_AES_MODULE) == []


async def test_no_cfb_warning_on_every_aes_poll(
    hass: HomeAssistant, snmp_agent: FakeSnmpAgent
) -> None:
    """Real SNMPv3/AES polls, with something touching the warning filters in
    between, as in the field log: no CFB warning. On pysnmp 7.1.27 with a
    current cryptography the old code logged one per poll; where pysnmp or
    cryptography doesn't warn at all, this passes either way."""
    from custom_components.sophos_firewall.snmp_client import SnmpV3Credentials

    snmp_agent.add_v3_user("ha", "sha256", "authpass1", "aes", "privpass1")
    client = SNMPClient(
        "127.0.0.1", v3=SnmpV3Credentials("ha", "sha256", "authpass1", "aes", "privpass1")
    )
    await client.preload(hass)
    with warnings.catch_warnings(record=True) as caught:
        for _ in range(3):
            assert await client.test_connection() == "MyFirewall"
            with warnings.catch_warnings():  # resets "show once" for everyone
                pass
    assert [w for w in caught if "CFB has been moved" in str(w.message)] == []


# ── IPv6 (#116) ───────────────────────────────────────────────────────────────
# 2001:db8::/32 is the documentation prefix (RFC 3849). The test container may
# have no IPv6 stack, so these tests stop at the target pysnmp resolves; no
# packet is sent.


async def test_ipv6_address_gets_an_ipv6_target(hass: HomeAssistant) -> None:
    """UdpTransportTarget resolves IPv4 only; an IPv6 address needs Udp6 (#116)."""
    from pysnmp.hlapi.v3arch.asyncio import Udp6TransportTarget

    client = SNMPClient("2001:db8::1", community="public")
    await client.preload(hass)
    target = client._get_session().target
    assert isinstance(target, Udp6TransportTarget)
    assert target.transport_address[0] == "2001:db8::1"


async def test_ipv4_address_keeps_the_ipv4_target(hass: HomeAssistant) -> None:
    from pysnmp.hlapi.v3arch.asyncio import UdpTransportTarget

    client = await _client(hass)
    assert type(client._get_session().target) is UdpTransportTarget


def _fake_dns(hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, ipv6: dict[str, str]) -> None:
    """Resolve the given names to IPv6 only, like a host with just an AAAA record."""
    import socket

    real = hass.loop.getaddrinfo

    async def getaddrinfo(host: Any, port: Any, *, family: int = 0, **kwargs: Any) -> Any:
        if host in ipv6:
            if family == socket.AF_INET6:
                return [(socket.AF_INET6, socket.SOCK_DGRAM, 17, "", (ipv6[host], port, 0, 0))]
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return await real(host, port, family=family, **kwargs)

    monkeypatch.setattr(hass.loop, "getaddrinfo", getaddrinfo)


async def test_host_name_with_only_an_ipv6_address(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pysnmp.hlapi.v3arch.asyncio import Udp6TransportTarget

    _fake_dns(hass, monkeypatch, {"fw6.example": "2001:db8::1"})
    client = SNMPClient("fw6.example", community="public")
    await client.preload(hass)
    target = client._get_session().target
    assert isinstance(target, Udp6TransportTarget)
    assert target.transport_address[0] == "2001:db8::1"


async def test_unresolvable_host_reports_the_ipv4_error(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    import socket

    async def nowhere(host: Any, port: Any, **kwargs: Any) -> Any:
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(hass.loop, "getaddrinfo", nowhere)
    client = SNMPClient("nowhere.example", community="public")
    with pytest.raises(SophosSNMPError, match="IPv4"):
        await client.preload(hass)
