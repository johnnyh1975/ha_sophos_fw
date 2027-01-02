"""A minimal SNMP agent on a local UDP port, for tests (pysnmp responder).

The integration's real SNMPClient talks to this agent over real UDP sockets,
so tests exercise the actual transport, PDU encoding, GETBULK walks,
timeouts and error handling — nothing in the client is mocked.

The agent is pysnmp's own command responder (GET, GETNEXT, GETBULK), so
message processing, community checks and — later — SNMPv3 USM run through
the same code as a real agent. Only the MIB is ours: a static OID → value
dict served by ``_StaticMib``. Missing OIDs answer noSuchObject; walks past
the end answer endOfMibView — exactly like a real agent.

SNMPv3: ``agent.add_v3_user(name, auth, auth_key, priv, priv_key)`` adds a
USM user (protocols as in const.SNMP_*_PROTOCOLS: "sha256", "aes", …).
Like SFOS, the agent does not answer a request it cannot decrypt (wrong
encryption password or algorithm: a timeout; field data SFVH SFOS 22.0.1
MR-1, #57). pysnmp's agent would send a usmStatsDecryptionErrors report.

Test controls (applied per request, after the message is decoded):
    agent.drop_all = True        → never answer (timeout)
    agent.answer_limit = n       → answer n more requests, then go silent
                                   (a walk that fails half-way)
    agent.drop_next = n          → ignore the next n requests (lost packets)
    agent.drop_prefixes = {oid}  → ignore requests touching these subtrees
    agent.serial_delay = s       → answer one request at a time, s seconds
                                   each (like the SFOS agent under load)
    agent.reply_delay = s        → send every reply s seconds late, reports
                                   included (a busy machine or network)
"""
from __future__ import annotations

import asyncio
import socket
from collections.abc import Callable
from typing import Any

from pysnmp.carrier.asyncio.dgram import udp
from pysnmp.entity import config, engine
from pysnmp.entity.rfc3413 import cmdrsp, context
from pysnmp.proto import rfc1902
from pysnmp.proto.api import v2c
from pysnmp.smi import instrum

Counter64 = rfc1902.Counter64
Gauge = rfc1902.Gauge32
Integer = rfc1902.Integer
IpAddress = rfc1902.IpAddress
OctetString = rfc1902.OctetString
TimeTicks = rfc1902.TimeTicks

__all__ = [
    "Counter64", "FakeSnmpAgent", "Gauge", "Integer", "IpAddress", "OctetString", "TimeTicks",
]

# The agent's own engine ID: pysnmp's enterprise number and format 4, text
# (RFC 3411, SnmpEngineID). Without it, pysnmp builds one from the host name,
# the process ID and 16 bits of a memory address. Agent and client share the
# process here, so now and then both got the same ID; the client then drops
# every SNMPv3 answer, and an auth error looked like silence (#236 CI).
ENGINE_ID = bytes.fromhex("80004fb804") + b"fake-sfos-agent"


def _value(value: Any) -> Any:
    """Return ``value`` if it is an SNMP value (catches plain ints/strings)."""
    if not hasattr(value, "tagSet"):
        raise TypeError(f"not an SNMP value: {value!r} — use the types from fake_snmp")
    return value


def _key(oid: Any) -> tuple[int, ...]:
    return tuple(int(part) for part in str(oid).strip(".").split("."))


class _StaticMib(instrum.AbstractMibInstrumController):
    """Serves the agent's OID dict to pysnmp's command responders."""

    def __init__(self, agent: FakeSnmpAgent) -> None:
        self._agent = agent

    def read_variables(self, *var_binds: Any, **_context: Any) -> list[Any]:
        mib = self._agent.mib
        return [(name, mib.get(_key(name), v2c.NoSuchObject())) for name, _ in var_binds]

    def read_next_variables(self, *var_binds: Any, **_context: Any) -> list[Any]:
        out = []
        for name, _ in var_binds:
            nxt = self._agent._next(_key(name))
            if nxt is None:
                out.append((name, v2c.EndOfMibView()))
            else:
                out.append((rfc1902.ObjectName(nxt), self._agent.mib[nxt]))
        return out


def _controlled(base: type, kind: str) -> type:
    """A command responder that applies the agent's test controls first."""

    class Responder(base):  # type: ignore[misc, valid-type]
        def process_pdu(self, snmp_engine: Any, *args: Any) -> None:
            agent: FakeSnmpAgent = self.cbCtx
            pdu = args[7]
            if not agent._admit(kind, [name for name, _ in v2c.apiPDU.get_varbinds(pdu)]):
                return  # silence, like a lost packet or a busy agent
            if agent.serial_delay:
                agent._after_serial_delay(super().process_pdu, snmp_engine, *args)
            else:
                super().process_pdu(snmp_engine, *args)

    return Responder


# BER encoding of usmStatsDecryptionErrors.0 (1.3.6.1.6.3.15.1.1.6.0, RFC 3414),
# the var-bind of the report SFOS does not send.
_DECRYPTION_ERRORS_OID = bytes.fromhex("060a2b060106030f01010600")

_AUTH = {
    "sha256": config.USM_AUTH_HMAC192_SHA256,
    "sha512": config.USM_AUTH_HMAC384_SHA512,
    "md5": config.USM_AUTH_HMAC96_MD5,
}
_PRIV = {
    "aes": config.USM_PRIV_CFB128_AES,
    "des": config.USM_PRIV_CBC56_DES,
    "none": config.USM_PRIV_NONE,
}


def _add_v3_user(
    snmp_engine: Any, name: str, auth: str, auth_key: str, priv: str, priv_key: str | None
) -> None:
    config.add_v3_user(
        snmp_engine, name,
        _AUTH[auth], auth_key,
        _PRIV[priv], priv_key if priv != "none" else None,
    )


class FakeSnmpAgent:
    """UDP SNMP agent serving a static MIB."""

    def __init__(self, mib: dict[str, Any], community: str = "public") -> None:
        self.mib = {_key(oid): _value(value) for oid, value in mib.items()}
        self.community = community
        self.drop_all = False
        #: Whether the firewall lets the request through to the agent.
        self.let_in: Callable[[], bool] = lambda: True
        self.answer_limit: int | None = None
        self.drop_next = 0
        self.drop_prefixes: set[str] = set()
        self.serial_delay = 0.0
        self.reply_delay = 0.0
        self.requests: list[str] = []
        self.port = 0
        self._engine: Any = None
        self._v3_users: list[tuple[str, str, str, str, str | None]] = []
        self._busy_until = 0.0
        self._pending: set[asyncio.TimerHandle] = set()

    # ── lifecycle ─────────────────────────────────────────────────────────────

    async def start(self) -> FakeSnmpAgent:
        snmp_engine = engine.SnmpEngine(snmpEngineID=OctetString(ENGINE_ID))
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.setblocking(False)
        self.port = sock.getsockname()[1]
        transport = udp.UdpTransport().open_server_mode(sock=sock)
        send = transport.send_message

        def send_unless_decryption_report(message: Any, address: Any) -> None:
            if _DECRYPTION_ERRORS_OID in bytes(message):
                return
            if self.reply_delay:
                loop = asyncio.get_running_loop()
                handle = loop.call_later(self.reply_delay, lambda: send_later(message, address))
                self._pending.add(handle)
                late.append(handle)
            else:
                send(message, address)

        late: list[asyncio.TimerHandle] = []

        def send_later(message: Any, address: Any) -> None:
            for handle in [h for h in late if h.when() <= asyncio.get_running_loop().time()]:
                self._pending.discard(handle)
                late.remove(handle)
            send(message, address)

        transport.send_message = send_unless_decryption_report
        config.add_transport(snmp_engine, udp.DOMAIN_NAME, transport)
        config.add_v1_system(snmp_engine, "fake-area", self.community)
        for user in self._v3_users:
            _add_v3_user(snmp_engine, *user)
        snmp_context = context.SnmpContext(snmp_engine)
        snmp_context.unregister_context_name(b"")
        snmp_context.register_context_name(b"", _StaticMib(self))
        for base, kind in (
            (cmdrsp.GetCommandResponder, "get"),
            (cmdrsp.NextCommandResponder, "getnext"),
            (cmdrsp.BulkCommandResponder, "getbulk"),
        ):
            _controlled(base, kind)(snmp_engine, snmp_context, self)
        snmp_engine.open_dispatcher()
        self._engine = snmp_engine
        return self

    def stop(self) -> None:
        for handle in self._pending:
            handle.cancel()
        self._pending.clear()
        if self._engine is not None:
            self._engine.close_dispatcher()
            self._engine = None

    def add_v3_user(
        self, name: str, auth: str, auth_key: str, priv: str = "none", priv_key: str | None = None
    ) -> None:
        """Add an SNMPv3 (USM) user; works before and after start()."""
        self._v3_users.append((name, auth, auth_key, priv, priv_key))
        if self._engine is not None:
            _add_v3_user(self._engine, name, auth, auth_key, priv, priv_key)

    def set(self, oid: str, value: Any) -> None:
        self.mib[_key(oid)] = _value(value)

    def remove_prefix(self, prefix: str) -> None:
        p = _key(prefix)
        for key in [k for k in self.mib if k[: len(p)] == p]:
            del self.mib[key]

    # ── controls ──────────────────────────────────────────────────────────────

    def _next(self, key: tuple[int, ...]) -> tuple[int, ...] | None:
        candidates = [k for k in self.mib if k > key]
        return min(candidates) if candidates else None

    def _admit(self, kind: str, names: list[Any]) -> bool:
        """Apply the drop controls; record the request if it gets this far."""
        if self.drop_all or not self.let_in():
            return False
        if self.drop_next > 0:
            self.drop_next -= 1
            return False
        if self.answer_limit is not None:
            if self.answer_limit <= 0:
                return False
            self.answer_limit -= 1
        self.requests.append(kind)
        prefixes = [_key(p) for p in self.drop_prefixes]
        return not any(_key(n)[: len(p)] == p for n in names for p in prefixes)

    def _after_serial_delay(self, handler: Any, *args: Any) -> None:
        """Answer one request at a time, ``serial_delay`` seconds each."""
        loop = asyncio.get_running_loop()
        self._busy_until = max(self._busy_until, loop.time()) + self.serial_delay

        def run() -> None:
            self._pending.discard(handle)
            handler(*args)

        handle = loop.call_at(self._busy_until, run)
        self._pending.add(handle)


# ── A Sophos appliance MIB ────────────────────────────────────────────────────

SOPHOS = "1.3.6.1.4.1.2604.5.1"
VPN_ENTRY = f"{SOPHOS}.6.1.1.1.1"
VPN_POLICY_ENTRY = f"{SOPHOS}.6.1.2.1.1"
HR_PROCESSOR_LOAD = "1.3.6.1.2.1.25.3.3.1.2"  # HOST-RESOURCES-MIB
IFX_ENTRY = "1.3.6.1.2.1.31.1.1.1"             # IF-MIB ifXTable
# ifIndex → ifName exactly as a real SFVH (SFOS 22.0.2) reports them
IF_NAMES = {
    1: "lo", 2: "dummy0", 3: "ipsec0", 4: "sit0", 5: "ip6tnl0", 6: "PortA", 7: "PortB",
    10: "gre0", 11: "gretap0", 12: "erspan0", 13: "ifb0", 14: "dfq", 15: "GuestAP",
    16: "PortA.40", 17: "PortA.50", 18: "PortA.30", 26: "spq",
}
IF_ENTRY = "1.3.6.1.2.1.2.2.1"
IF_OPER = {
    1: 1, 2: 2, 3: 1, 4: 2, 5: 2, 6: 1, 7: 1, 10: 2, 11: 2, 12: 2, 13: 1, 14: 2, 15: 2,
    16: 1, 17: 1, 18: 1, 26: 2,
}
FAN_SPEED = f"{SOPHOS}.9.3.1.2"
PSU_STATUS = f"{SOPHOS}.9.4.1.2"


def sophos_mib(*, hardware: bool = False) -> dict[str, Any]:
    """Return an SFOS MIB as a real SFVH answers (hardware=True: XGS sensors).

    Values and SNMP types follow SOPHOS-XG-MIB and the field data of an SFVH
    on SFOS 22.0.2 MR-2 (diagnostics, 2026-09-27); the hardware part follows
    the MIB only (no hardware appliance was available).
    """
    mib: dict[str, Any] = {
        # device info
        f"{SOPHOS}.1.1.0": OctetString(b"MyFirewall"),
        f"{SOPHOS}.1.2.0": OctetString(b"SFVH_KV01_SFOS"),
        f"{SOPHOS}.1.3.0": OctetString(b"22.0.2 MR-2-Build546"),  # no "SFOS " prefix
        f"{SOPHOS}.1.4.0": OctetString(b"C0100TESTSERIAL"),
        f"{SOPHOS}.1.5.0": OctetString(b"1.0.1.1207"),
        f"{SOPHOS}.1.6.0": OctetString(b"18.25.61"),
        # stats
        f"{SOPHOS}.2.1.0": OctetString(b"Sun Sep 27 09:00:00 2026"),
        f"{SOPHOS}.2.2.0": TimeTicks(650274300),  # 75 d 6 h 19 min
        # Gauge32 per MIB; disk 72383 MB and memory 11969 MB as on the SFVH
        f"{SOPHOS}.2.4.1.0": Gauge(72383),
        f"{SOPHOS}.2.4.2.0": Gauge(27),
        f"{SOPHOS}.2.5.1.0": Gauge(11969),
        f"{SOPHOS}.2.5.2.0": Gauge(33),
        f"{SOPHOS}.2.5.3.0": Gauge(4095),
        f"{SOPHOS}.2.5.4.0": Gauge(23),
        f"{SOPHOS}.2.6.0": Gauge(1),
        f"{SOPHOS}.2.7.0": Counter64(21355078),
        f"{SOPHOS}.2.8.0": Counter64(0),
        f"{SOPHOS}.2.9.1.0": Counter64(12),
        f"{SOPHOS}.2.9.2.0": Counter64(47),
        f"{SOPHOS}.2.9.3.0": Counter64(19),
        # HA disabled: both roles 0 (not applicable), as on the SFVH
        f"{SOPHOS}.4.1.0": Integer(0),
        f"{SOPHOS}.4.4.0": Integer(0),
        f"{SOPHOS}.4.5.0": Integer(0),
        # VPN tunnel table (sfosIPSecVpnTunnelTable): name(2), tunnels(8), status(9), activated(10)
        f"{VPN_ENTRY}.2.1": OctetString(b"Azure-VPN"),
        f"{VPN_ENTRY}.2.2": OctetString(b"Branch-VPN"),
        f"{VPN_ENTRY}.2.3": OctetString(b"DR-Site"),
        f"{VPN_ENTRY}.8.1": Integer(1),
        f"{VPN_ENTRY}.8.2": Integer(1),
        f"{VPN_ENTRY}.8.3": Integer(3),
        f"{VPN_ENTRY}.9.1": Integer(1),
        f"{VPN_ENTRY}.9.2": Integer(0),
        f"{VPN_ENTRY}.9.3": Integer(2),
        f"{VPN_ENTRY}.10.1": Integer(1),
        f"{VPN_ENTRY}.10.2": Integer(1),
        f"{VPN_ENTRY}.10.3": Integer(1),
        # The IPsec *policy* table right behind it — must never be read as tunnels (#18)
        f"{VPN_POLICY_ENTRY}.2.1": OctetString(b"IKEv2-Policy"),
        f"{VPN_POLICY_ENTRY}.2.7": OctetString(b"Legacy-Policy"),
    }
    # standard MIBs: four cores (loads as seen on a real SFVH); ifName +
    # 64-bit octet counters (index * 1e9 received, index * 1e8 sent)
    for offset, load in enumerate((22, 21, 23, 18)):
        mib[f"{HR_PROCESSOR_LOAD}.{196608 + offset}"] = Integer(load)
    for index, name in IF_NAMES.items():
        mib[f"{IFX_ENTRY}.1.{index}"] = OctetString(name.encode())
        # ifTable: ifOperStatus as the SFVH answered the probe (2026-09-27);
        # ifAdminStatus was not probed, up(1) here
        mib[f"{IF_ENTRY}.7.{index}"] = Integer(1)
        mib[f"{IF_ENTRY}.8.{index}"] = Integer(IF_OPER[index])
        mib[f"{IFX_ENTRY}.6.{index}"] = Counter64(index * 1_000_000_000)
        mib[f"{IFX_ENTRY}.10.{index}"] = Counter64(index * 100_000_000)
    # services as on the SFVH: anti-spam and HA service untouched (0), SSL VPN
    # unregistered (7), the rest running; tomcat left out (missing OID case)
    for i in range(1, 22):
        if i != 13:
            mib[f"{SOPHOS}.3.{i}.0"] = Integer({7: 0, 9: 0, 14: 7}.get(i, 3))
    # licenses: base fw subscribed, net protect evaluating, enh plus not subscribed
    statuses = {1: 3, 2: 1, 3: 3, 4: 4, 5: 2, 6: 3, 7: 0, 8: 2, 9: 5}
    expiries = {1: b"Dec 31 2999", 2: b"Oct 15 2026", 3: b"Mar 1 2027", 4: b"Jan 5 2026"}
    for i, status in statuses.items():
        mib[f"{SOPHOS}.5.{i}.1.0"] = Integer(status)
        mib[f"{SOPHOS}.5.{i}.2.0"] = OctetString(expiries.get(i, b""))
    if hardware:
        mib.update({
            f"{SOPHOS}.9.1.0": Integer(650),   # NPU 65.0 °C
            f"{SOPHOS}.9.2.0": Integer(420),   # CPU 42.0 °C
            # fan/PSU index columns are not-accessible (MIB): never answered
            f"{FAN_SPEED}.1": Gauge(3000),
            f"{FAN_SPEED}.2": Gauge(3150),
            f"{FAN_SPEED}.3": Gauge(2900),
            f"{PSU_STATUS}.1": Integer(1),
            f"{PSU_STATUS}.2": Integer(2),
        })
    return mib
