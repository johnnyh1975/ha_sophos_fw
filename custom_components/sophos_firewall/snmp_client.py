"""SNMP client for Sophos Firewall system metrics (pysnmp 7.x, SNMP v2c/v3).

Key implementation notes
------------------------
1. **Blocking engine setup.** Creating pysnmp's ``SnmpEngine`` loads MIB
   modules from disk. ``preload()`` creates it once in the import executor,
   together with the transport target; nothing in the event loop touches the
   disk afterwards. Requests pass ``lookupMib=False``: we only use numeric
   OIDs, and MIB lookups would load more modules (#57).

2. **One engine per firewall, closed on unload** (``close()``): the engine's
   dispatcher owns a UDP transport and a timer task.

3. **Failures raise.** Any transport or protocol failure raises
   ``SophosSNMPError``. An OID the agent does not implement
   (noSuchObject/noSuchInstance) is *not* a failure: that single value
   becomes None. Up to v1.0.x every failure was swallowed and turned into 0,
   which showed plausible but false values and reset TOTAL_INCREASING
   statistics.

4. **Bounded time.** Every PDU uses ``SNMP_TIMEOUT`` × ``SNMP_RETRIES``
   attempts, at most ``SNMP_MAX_CONCURRENT`` PDUs are in flight, and every
   complete operation (GET or table walk) is bounded by
   ``SNMP_OPERATION_BUDGET``. A walk that fails half-way raises instead of
   returning a partial table — a partial table would make rows disappear
   and their entities be removed from the registry.

5. **Walks use GETBULK**, one column at a time, and fetch only the columns
   that are needed.

OID source: SOPHOS-XG-MIB / SFOS-FIREWALL-MIB, base 1.3.6.1.4.1.2604.5.1.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
import warnings
from collections.abc import Awaitable, Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING, Any, NamedTuple

from .const import (
    CONF_SNMP_COMMUNITY,
    CONF_SNMP_PROTOCOL,
    CONF_SNMP_V3_AUTH_KEY,
    CONF_SNMP_V3_AUTH_PROTOCOL,
    CONF_SNMP_V3_PRIV_KEY,
    CONF_SNMP_V3_PRIV_PROTOCOL,
    CONF_SNMP_V3_USER,
    DEFAULT_SNMP_AUTH_PROTOCOL,
    DEFAULT_SNMP_COMMUNITY,
    DEFAULT_SNMP_PORT,
    DEFAULT_SNMP_PRIV_PROTOCOL,
    SNMP_PRIV_NONE,
    SNMP_V3,
    HEALTH_COL_VALUE,
    HR_COL_PROCESSOR_LOAD,
    INTERNAL_INTERFACE_RE,
    IF_COL_ADMIN,
    IF_COL_OPER,
    IFX_COL_HC_IN,
    IFX_COL_HC_OUT,
    IFX_COL_NAME,
    LICENSE_OIDS,
    OID_CPU_TEMPERATURE,
    OID_CURRENT_DATE,
    OID_DEVICE_APP_KEY,
    OID_DEVICE_FW_VERSION,
    OID_DEVICE_NAME,
    OID_DEVICE_TYPE,
    OID_DISK_CAPACITY,
    OID_DISK_PERCENT,
    OID_FAN_TABLE,
    OID_FTP_HITS,
    OID_HA_CURRENT_STATE,
    OID_HA_PEER_STATE,
    OID_HA_STATUS,
    OID_HR_PROCESSOR_TABLE,
    OID_HTTP_HITS,
    OID_AP_TABLE,
    OID_IF_TABLE,
    OID_POE_TABLE,
    AP_COL_CLIENTS,
    AP_COL_IP,
    AP_COL_MODEL,
    AP_COL_NAME,
    AP_COL_STATUS,
    AP_CONNECTED,
    POE_COL_ENABLED,
    POE_COL_LABEL,
    POE_COL_LIMIT,
    POE_COL_USAGE,
    POE_ENABLED,
    OID_IFX_TABLE,
    OID_IMAP_HITS,
    OID_IPS_VERSION,
    OID_LIVE_USERS,
    OID_MEMORY_CAPACITY,
    OID_MEMORY_PERCENT,
    OID_NPU_TEMPERATURE,
    OID_POP3_HITS,
    OID_PSU_TABLE,
    OID_SMTP_HITS,
    OID_SWAP_CAPACITY,
    OID_SWAP_PERCENT,
    OID_UPTIME,
    OID_VPN_TABLE,
    OID_WEBCAT_VERSION,
    PSU_UP,
    SERVICE_OIDS,
    SNMP_BULK_SIZE,
    SNMP_MAX_CONCURRENT,
    SNMP_OPERATION_BUDGET,
    SNMP_RETRIES,
    SNMP_TIMEOUT,
    VPN_COL_ACTIVATED,
    VPN_COL_NAME,
    VPN_COL_STATUS,
    VPN_COL_TUNNELS,
)
from .models import (
    DeviceInfo,
    HaStatus,
    InterfaceCounters,
    InterfaceLink,
    PoePort,
    AccessPoint,
    License,
    SystemHealth,
    SystemStats,
    TrafficSample,
    VpnTunnel,
)

if TYPE_CHECKING:
    from homeassistant.core import HomeAssistant

_LOGGER = logging.getLogger(__name__)

# pysnmp 7.1.27, the version Home Assistant pins, takes CFB from its old place
# in cryptography (pysnmp/proto/secmod/rfc3826/priv/aes.py:174), which logs a
# CryptographyDeprecationWarning on SNMPv3 with AES; pysnmp 7.1.30 fixed it.
# Python shows such a warning once per code location, but that "once" is reset
# whenever any code changes the warning filters (warnings.catch_warnings does),
# so in a real install it came back with every poll, every 30 s (field log,
# SFOS 22.0.3, HA 2026.12, 1.4.0b2). Ignore exactly this message from exactly
# that module; every other warning stays visible.
# Remove this filter once Home Assistant pins pysnmp 7.1.30 or later.
_CFB_WARNING_MESSAGE = "CFB has been moved"
_CFB_WARNING_MODULE = r"pysnmp\.proto\.secmod\.rfc3826\.priv\.aes\Z"


def _ignore_pysnmp_cfb_warning() -> None:
    """Make sure the filter above is in place; add it only if it is missing.

    Checked before every request rather than once at import: a filter added
    inside someone else's catch_warnings() is dropped when that block ends.
    Adding it only when missing keeps us from resetting the filters (and with
    them every "once" warning) on each poll.

    It is added again only after such a block ended that was open when we
    added it. If a component holds catch_warnings() across an await, that
    happens on the next poll, and the addition is itself a filter change:
    other "once" warnings may then show again. That is rare, and far less
    than the reset on every poll before (review of #92).
    """
    for action, message, _category, module, _lineno in warnings.filters:
        if (
            action == "ignore"
            and getattr(message, "pattern", None) == _CFB_WARNING_MESSAGE
            and getattr(module, "pattern", None) == _CFB_WARNING_MODULE
        ):
            return
    warnings.filterwarnings("ignore", message=_CFB_WARNING_MESSAGE, module=_CFB_WARNING_MODULE)


class SophosSNMPError(Exception):
    """The SNMP agent did not answer, or answered with a protocol error."""


class SophosSNMPAuthError(SophosSNMPError):
    """The agent rejected the SNMPv3 user or its authentication."""


# pysnmp error indications that are the agent's answer to wrong SNMPv3
# credentials. Field data (SFVH, SFOS 22.0.1 MR-1, pysnmp 7.x, #57): a wrong
# user answers "Unknown USM user" (UnknownUserName) at once, a wrong auth
# password or algorithm "Wrong SNMP PDU digest" (WrongDigest). A wrong
# encryption password or algorithm gets no answer at all — a timeout, like an
# unreachable agent. UnsupportedSecurityLevel (a user that needs encryption,
# asked without) is the same kind of mistake (RFC 3414, 3.2 step 5).
_AUTH_ERRORS = frozenset({"UnknownUserName", "WrongDigest", "UnsupportedSecurityLevel"})


@dataclass(frozen=True)
class SnmpV3Credentials:
    """An SNMPv3 USM user; protocols as in const.SNMP_*_PROTOCOLS."""

    user: str
    auth_protocol: str
    auth_key: str
    priv_protocol: str
    priv_key: str | None = None


# ── Value conversion ──────────────────────────────────────────────────────────


def _py(value: Any) -> Any:
    """Convert a pysnmp value to a plain Python value.

    noSuchObject / noSuchInstance / endOfMibView / NULL become None.
    OctetStrings are decoded as UTF-8; numbers become int. Plain Python
    values pass through unchanged.
    """
    if value is None:
        return None
    kind = type(value).__name__
    if kind in _NO_VALUE:
        return None
    if kind == "IpAddress":
        return _ip_str(value)
    if hasattr(value, "asOctets"):
        value = value.asOctets()
    elif kind in ("ObjectIdentifier", "ObjectName"):
        return str(value)
    elif hasattr(value, "tagSet"):  # INTEGER, Gauge32, Counter64, TimeTicks …
        return int(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


# pysnmp's classes for "no value" (rfc1905 exceptions and rfc1902 Null).
_NO_VALUE = frozenset({"NoSuchObject", "NoSuchInstance", "EndOfMibView", "Null"})


def to_int(value: Any) -> int | None:
    """Return an SNMP value as int, or None if missing or not numeric."""
    v = _py(value)
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    try:
        return int(str(v).split()[0])
    except (ValueError, IndexError):
        _LOGGER.debug("Cannot convert SNMP value %r to int", v)
        return None


def to_str(value: Any) -> str | None:
    """Return an SNMP value as stripped str, or None if missing or empty."""
    v = _py(value)
    if v is None:
        return None
    s = str(v).strip()
    return s or None


# Placeholder texts SFOS returns instead of a value (field test: webcat
# version "Not Available" on SFOS 22.0.2; license expiry "fail").
_PLACEHOLDERS = frozenset({"not available", "n/a", "na", "fail", "unknown", "none", "-"})


def to_value_str(value: Any) -> str | None:
    """Like to_str(), but a placeholder text such as "Not Available" is None."""
    text = to_str(value)
    return None if text is None or text.lower() in _PLACEHOLDERS else text


def timeticks_to_seconds(value: Any) -> int | None:
    """Convert TimeTicks (hundredths of a second, or a timedelta) to seconds."""
    v = _py(value)
    if v is None:
        return None
    if isinstance(v, timedelta):
        return int(v.total_seconds())
    ticks = to_int(v)
    return None if ticks is None else ticks // 100


def tenths_to_celsius(value: Any) -> float | None:
    """Convert a temperature in tenths of °C; non-positive means 'no sensor'."""
    v = to_int(value)
    return round(v / 10, 1) if v is not None and v > 0 else None


def _ip_str(value: Any) -> str | None:
    """An IpAddress value as dotted string (pysnmp keeps the 4 raw octets)."""
    v = value.asOctets() if hasattr(value, "asOctets") else value
    if isinstance(v, bytes):
        return ".".join(str(b) for b in v) if len(v) == 4 else None
    return str(v) if v not in (None, "") else None


def _milli(value: Any) -> float | None:
    """A milli-unit Gauge32 (mW, mV, mA) in base units, one decimal."""
    v = to_int(value)
    return None if v is None else round(v / 1000, 1)


def table_column(
    data: dict[str, Any], table: str, column: str, *, compound_index: bool = False
) -> dict[str, Any]:
    """Pick one column out of walked table rows, keyed by row index.

    SMI tables are laid out as ``<table>.1.<column>.<index>``. Only rows whose
    remainder after ``<table>.1.<column>.`` is a single numeric component are
    returned, so other columns, other entries and malformed OIDs are skipped
    instead of being misread (up to v1.1 the fan/PSU parser confused column
    and row index). ``compound_index`` accepts dotted indexes of any length,
    for tables indexed by a string.
    """
    prefix = f"{table.strip('.')}.1.{column}."
    rows: dict[str, Any] = {}
    for oid, value in data.items():
        oid = str(oid).lstrip(".")
        if not oid.startswith(prefix):
            continue
        idx = oid[len(prefix):]
        if compound_index:  # a string or multi-part INDEX (e.g. the AP name)
            valid = bool(idx) and all(part.isdigit() for part in idx.split("."))
        else:
            valid = idx.isdigit()
        if valid:
            rows[idx] = value
    return rows


def _key(oid: Any) -> tuple[int, ...]:
    return tuple(int(part) for part in str(oid).strip(".").split("."))


async def _all_or_nothing[T](*aws: Awaitable[T]) -> list[T]:
    """Run awaitables concurrently; on the first failure cancel the others.

    Plain ``asyncio.gather`` re-raises the first exception but leaves the
    remaining walks running, unbounded by the operation budget.
    """
    tasks = [asyncio.ensure_future(aw) for aw in aws]
    try:
        return list(await asyncio.gather(*tasks))
    except BaseException:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise


def _is_transport_error(exc: BaseException) -> bool:
    """Return True for exceptions that mean 'no usable answer'."""
    from pysnmp.error import PySnmpError
    from pyasn1.error import PyAsn1Error

    # TimeoutError: operation budget exceeded; OSError: socket-level failure;
    # PySnmpError/PyAsn1Error: pysnmp could not send or decode.
    return isinstance(exc, (TimeoutError, OSError, PySnmpError, PyAsn1Error))


async def _transport_target(host: str, port: int) -> Any:
    """The pysnmp UDP target for the firewall, over IPv4 or IPv6 (#116).

    ``UdpTransportTarget`` resolves with ``family=socket.AF_INET`` only and
    ``Udp6TransportTarget`` with ``AF_INET6`` only
    (``pysnmp/hlapi/v3arch/asyncio/transport.py``, ``_resolve_address``), so
    an IPv6 address needs the second. A host name tries IPv4 first, as
    before, and IPv6 only when it has no IPv4 address; if neither resolves,
    the IPv4 error is the one reported.
    """
    from pysnmp.error import PySnmpError
    from pysnmp.hlapi.v3arch.asyncio import Udp6TransportTarget, UdpTransportTarget

    # pysnmp counts retries after the first attempt; SNMP_RETRIES counts attempts.
    options: dict[str, Any] = {"timeout": SNMP_TIMEOUT, "retries": max(SNMP_RETRIES - 1, 0)}
    try:
        version: int | None = ipaddress.ip_address(host).version
    except ValueError:
        version = None  # a host name
    if version == 6:
        return await Udp6TransportTarget.create((host, port), **options)
    try:
        return await UdpTransportTarget.create((host, port), **options)
    except PySnmpError:
        try:
            return await Udp6TransportTarget.create((host, port), **options)
        except PySnmpError:
            pass
        raise


class _Session(NamedTuple):
    """pysnmp objects for one firewall (created in preload)."""

    engine: Any
    auth: Any
    target: Any
    context: Any


# ── Client ────────────────────────────────────────────────────────────────────


def _usm_user(cred: SnmpV3Credentials) -> Any:
    """pysnmp's UsmUserData for the credentials (runs in the executor).

    AES and DES use the ``cryptography`` package, which Home Assistant
    itself depends on; pysnmp lists it only as an optional extra.
    """
    from pysnmp.hlapi.v3arch import asyncio as hlapi

    auth = {
        "sha256": hlapi.USM_AUTH_HMAC192_SHA256,
        "sha512": hlapi.USM_AUTH_HMAC384_SHA512,
        "md5": hlapi.USM_AUTH_HMAC96_MD5,
    }[cred.auth_protocol]
    priv = {
        # SFOS calls it "AES"; AES-128 (CFB) is what ha-sophos used live (#57).
        "aes": hlapi.USM_PRIV_CFB128_AES,
        "des": hlapi.USM_PRIV_CBC56_DES,
        SNMP_PRIV_NONE: hlapi.USM_PRIV_NONE,
    }[cred.priv_protocol]
    priv_key = cred.priv_key if cred.priv_protocol != SNMP_PRIV_NONE else None
    return hlapi.UsmUserData(
        cred.user, authKey=cred.auth_key, privKey=priv_key,
        authProtocol=auth, privProtocol=priv,
    )


def snmp_client_from_options(host: str, options: Mapping[str, Any]) -> SNMPClient:
    """The SNMP client an entry's options describe (no protocol stored: v2c)."""
    if options.get(CONF_SNMP_PROTOCOL) == SNMP_V3:
        return SNMPClient(
            host,
            v3=SnmpV3Credentials(
                user=options[CONF_SNMP_V3_USER],
                auth_protocol=options.get(CONF_SNMP_V3_AUTH_PROTOCOL, DEFAULT_SNMP_AUTH_PROTOCOL),
                auth_key=options[CONF_SNMP_V3_AUTH_KEY],
                priv_protocol=options.get(CONF_SNMP_V3_PRIV_PROTOCOL, DEFAULT_SNMP_PRIV_PROTOCOL),
                priv_key=options.get(CONF_SNMP_V3_PRIV_KEY),
            ),
        )
    return SNMPClient(host, community=options.get(CONF_SNMP_COMMUNITY, DEFAULT_SNMP_COMMUNITY))


class SNMPClient:
    """Async SNMP client (v2c, or v3 with ``v3`` credentials) for one firewall.

    Call ``await client.preload(hass)`` once during setup before any request,
    and ``client.close()`` when the client is no longer needed.
    """

    def __init__(
        self,
        host: str,
        community: str = DEFAULT_SNMP_COMMUNITY,
        port: int | None = None,
        *,
        v3: SnmpV3Credentials | None = None,
    ) -> None:
        self._host = host
        self._community = community
        self._v3 = v3
        self._port = DEFAULT_SNMP_PORT if port is None else port
        self._session: _Session | None = None
        self._in_flight = asyncio.Semaphore(SNMP_MAX_CONCURRENT)

    # ── Setup ─────────────────────────────────────────────────────────────────

    async def preload(self, hass: HomeAssistant) -> None:
        """Create the pysnmp engine in the import executor and the target.

        ``SnmpEngine()`` loads MIB modules from disk, and pysnmp loads more
        lazily: on the first request (var-binds) and the first received
        packet (rfc3412 imports ``snmpInPkts``). Field test on SFOS 22.0.3
        MR-3 / HA 2026.12 logged "Detected blocking call" for both (#65).
        So everything is loaded here, in the executor, exactly as HA core's
        ``snmp`` integration does (``homeassistant/components/snmp/util.py``,
        ``_get_snmp_engine``). The hlapi reuses ``engine.cache["mibViewController"]``
        (``pysnmp/hlapi/varbinds.py``). ``UdpTransportTarget.create``
        resolves the host (asynchronously).
        """

        def _load() -> tuple[Any, Any, Any]:
            from pysnmp.hlapi.v3arch.asyncio import CommunityData, ContextData, SnmpEngine
            from pysnmp.smi import view

            engine = SnmpEngine()
            mib_view_controller = view.MibViewController(
                engine.message_dispatcher.mib_instrum_controller.get_mib_builder()
            )
            engine.cache["mibViewController"] = mib_view_controller
            mib_view_controller.mibBuilder.load_modules()
            auth = _usm_user(self._v3) if self._v3 else CommunityData(self._community, mpModel=1)
            return engine, auth, ContextData()

        engine, auth, context = await hass.async_add_import_executor_job(_load)
        try:
            target = await _transport_target(self._host, self._port)
        except Exception as exc:
            engine.close_dispatcher()
            if _is_transport_error(exc):
                raise SophosSNMPError(
                    f"SNMP target {self._host} unusable: {type(exc).__name__}: {exc}"
                ) from exc
            raise
        self._session = _Session(engine, auth, target, context)
        _LOGGER.debug("SNMP client for %s preloaded", self._host)

    def close(self) -> None:
        """Release the engine's UDP transport and timer (idempotent)."""
        if self._session is not None:
            self._session.engine.close_dispatcher()
            self._session = None

    def _get_session(self) -> _Session:
        """Return the pysnmp session; preload() must have run."""
        if self._session is None:
            raise RuntimeError(
                "SNMPClient used before preload() — this would block the event loop"
            )
        return self._session

    # ── Low-level operations ──────────────────────────────────────────────────

    async def _request(self, kind: str, oids: Sequence[str]) -> list[tuple[str, Any]]:
        """Send one GET or GETBULK PDU; return its var-binds or raise."""
        from pysnmp.hlapi.v3arch.asyncio import ObjectIdentity, ObjectType, bulk_cmd, get_cmd

        _ignore_pysnmp_cfb_warning()
        session = self._get_session()
        var_binds = [ObjectType(ObjectIdentity(oid)) for oid in oids]
        async with self._in_flight:
            if kind == "get":
                result = await get_cmd(
                    session.engine, session.auth, session.target, session.context,
                    *var_binds, lookupMib=False,
                )
            else:
                result = await bulk_cmd(
                    session.engine, session.auth, session.target, session.context,
                    0, SNMP_BULK_SIZE, *var_binds, lookupMib=False,
                )
        error_indication, error_status, error_index, answer = result
        if error_indication:
            error = (
                SophosSNMPAuthError
                if type(error_indication).__name__ in _AUTH_ERRORS
                else SophosSNMPError
            )
            raise error(f"SNMP {kind} to {self._host} failed: {error_indication}")
        if error_status:
            raise SophosSNMPError(
                f"SNMP {kind} to {self._host} failed: {error_status} at index {error_index}"
            )
        return [(str(vb[0]), vb[1]) for vb in answer]

    async def _multiget(self, oids: Sequence[str]) -> dict[str, Any]:
        """GET several scalar OIDs in one PDU; unimplemented OIDs map to None."""
        try:
            async with asyncio.timeout(SNMP_OPERATION_BUDGET):
                answer = await self._request("get", oids)
        except Exception as exc:
            if _is_transport_error(exc):
                raise SophosSNMPError(
                    f"SNMP GET to {self._host} failed: {type(exc).__name__}: {exc}"
                ) from exc
            raise
        if len(answer) != len(oids):
            raise SophosSNMPError(
                f"SNMP GET to {self._host}: {len(answer)} values for {len(oids)} OIDs"
            )
        return {oid: _py(value) for oid, (_name, value) in zip(oids, answer, strict=True)}

    async def _walk_column(self, root: str) -> list[tuple[str, Any]]:
        """GETBULK through one column until it leaves the subtree."""
        prefix = _key(root)
        rows: list[tuple[str, Any]] = []
        last = prefix
        while True:
            answer = await self._request("bulk", [".".join(map(str, last))])
            if not answer:
                return rows
            for name, value in answer:
                key = _key(name)
                if key[: len(prefix)] != prefix or type(value).__name__ in _NO_VALUE:
                    return rows
                if key <= last:  # a broken agent would make us loop forever
                    raise SophosSNMPError(
                        f"SNMP walk of {root} on {self._host}: OID {name} not increasing"
                    )
                rows.append((name, value))
                last = key

    async def _walk_columns(self, table: str, columns: Sequence[str]) -> dict[str, Any]:
        """Walk selected columns of a table with GETBULK; all-or-nothing.

        Each column is walked separately (concurrently) and stops at the end
        of its own subtree.
        """
        try:
            async with asyncio.timeout(SNMP_OPERATION_BUDGET):
                columns_data = await _all_or_nothing(
                    *(self._walk_column(f"{table}.1.{col}") for col in columns)
                )
        except Exception as exc:
            if _is_transport_error(exc):
                raise SophosSNMPError(
                    f"SNMP walk of {table} on {self._host} failed: "
                    f"{type(exc).__name__}: {exc}"
                ) from exc
            raise
        return {oid: value for column in columns_data for oid, value in column}

    # ── Connection test ───────────────────────────────────────────────────────

    async def test_connection(self) -> str | None:
        """Return the device name; raise SophosSNMPError if unreachable."""
        return to_str((await self._multiget([OID_DEVICE_NAME]))[OID_DEVICE_NAME])

    # ── Data fetch methods ────────────────────────────────────────────────────

    async def get_device_info(self) -> DeviceInfo:
        """Return static appliance information."""
        raw = await self._multiget([
            OID_DEVICE_NAME, OID_DEVICE_TYPE, OID_DEVICE_FW_VERSION,
            OID_DEVICE_APP_KEY, OID_WEBCAT_VERSION, OID_IPS_VERSION,
        ])
        return DeviceInfo(
            name=to_str(raw[OID_DEVICE_NAME]),
            model=to_str(raw[OID_DEVICE_TYPE]),
            firmware=to_value_str(raw[OID_DEVICE_FW_VERSION]),
            serial=to_value_str(raw[OID_DEVICE_APP_KEY]),
            webcat_version=to_value_str(raw[OID_WEBCAT_VERSION]),
            ips_version=to_value_str(raw[OID_IPS_VERSION]),
        )

    async def get_stats(self) -> SystemStats:
        """Return resource usage and protocol hit counters."""
        raw = await self._multiget([
            OID_CURRENT_DATE, OID_UPTIME, OID_DISK_CAPACITY, OID_DISK_PERCENT,
            OID_MEMORY_CAPACITY, OID_MEMORY_PERCENT, OID_SWAP_CAPACITY,
            OID_SWAP_PERCENT, OID_LIVE_USERS, OID_HTTP_HITS, OID_FTP_HITS,
            OID_SMTP_HITS, OID_IMAP_HITS, OID_POP3_HITS,
        ])
        return SystemStats(
            current_date=to_str(raw[OID_CURRENT_DATE]),
            uptime_seconds=timeticks_to_seconds(raw[OID_UPTIME]),
            disk_capacity_mb=to_int(raw[OID_DISK_CAPACITY]),
            disk_percent=to_int(raw[OID_DISK_PERCENT]),
            memory_capacity_mb=to_int(raw[OID_MEMORY_CAPACITY]),
            memory_percent=to_int(raw[OID_MEMORY_PERCENT]),
            swap_capacity_mb=to_int(raw[OID_SWAP_CAPACITY]),
            swap_percent=to_int(raw[OID_SWAP_PERCENT]),
            live_users=to_int(raw[OID_LIVE_USERS]),
            http_hits=to_int(raw[OID_HTTP_HITS]),
            ftp_hits=to_int(raw[OID_FTP_HITS]),
            smtp_hits=to_int(raw[OID_SMTP_HITS]),
            imap_hits=to_int(raw[OID_IMAP_HITS]),
            pop3_hits=to_int(raw[OID_POP3_HITS]),
        )

    async def get_services(self) -> dict[str, int | None]:
        """Return the ServiceStatsType code of every monitored service."""
        raw = await self._multiget(list(SERVICE_OIDS))
        return {key: to_int(raw[oid]) for oid, (key, _) in SERVICE_OIDS.items()}

    async def get_licenses(self) -> dict[str, License]:
        """Return status and expiry of every subscription module."""
        oids: list[str] = []
        for status_oid, (_, _, expiry_oid) in LICENSE_OIDS.items():
            oids += [status_oid, expiry_oid]
        raw = await self._multiget(oids)
        return {
            key: License(
                key=key,
                name=friendly,
                status_code=to_int(raw[status_oid]),
                expiry_date=to_value_str(raw[expiry_oid]),
            )
            for status_oid, (key, friendly, expiry_oid) in LICENSE_OIDS.items()
        }

    async def get_vpn_tunnels(self) -> dict[str, VpnTunnel]:
        """Return IPsec connections from sfosIPSecVpnTunnelTable, keyed by row index."""
        data = await self._walk_columns(
            OID_VPN_TABLE, [VPN_COL_NAME, VPN_COL_TUNNELS, VPN_COL_STATUS, VPN_COL_ACTIVATED]
        )
        names = table_column(data, OID_VPN_TABLE, VPN_COL_NAME)
        configured = table_column(data, OID_VPN_TABLE, VPN_COL_TUNNELS)
        status = table_column(data, OID_VPN_TABLE, VPN_COL_STATUS)
        activated = table_column(data, OID_VPN_TABLE, VPN_COL_ACTIVATED)
        tunnels: dict[str, VpnTunnel] = {}
        for idx in sorted(names, key=int):
            if (name := to_str(names[idx])) is None:
                continue
            tunnels[idx] = VpnTunnel(
                index=idx,
                name=name,
                conn_status=to_int(status.get(idx)),
                activated=to_int(activated.get(idx)),
                tunnels_configured=to_int(configured.get(idx)),
            )
        return tunnels

    async def get_system_health(self) -> SystemHealth:
        """Return temperatures, fan speeds and PSU states."""
        temps, fan_data, psu_data = await _all_or_nothing(
            self._multiget([OID_CPU_TEMPERATURE, OID_NPU_TEMPERATURE]),
            self._walk_columns(OID_FAN_TABLE, [HEALTH_COL_VALUE]),
            self._walk_columns(OID_PSU_TABLE, [HEALTH_COL_VALUE]),
        )
        fans = table_column(fan_data, OID_FAN_TABLE, HEALTH_COL_VALUE)
        psus = table_column(psu_data, OID_PSU_TABLE, HEALTH_COL_VALUE)
        return SystemHealth(
            cpu_temperature_c=tenths_to_celsius(temps[OID_CPU_TEMPERATURE]),
            npu_temperature_c=tenths_to_celsius(temps[OID_NPU_TEMPERATURE]),
            fans={f"fan_{i}": to_int(fans[i]) for i in sorted(fans, key=int)},
            psus={
                f"psu_{i}": None if (code := to_int(psus[i])) is None else code == PSU_UP
                for i in sorted(psus, key=int)
            },
        )

    async def get_cpu_load(self) -> dict[str, int | None]:
        """Return the load of every processor core (HOST-RESOURCES-MIB).

        Cores are numbered 1, 2, … in table order: hrDeviceIndex values
        (196608, …) mean nothing to a user. Empty if the agent lacks the table.
        """
        data = await self._walk_columns(OID_HR_PROCESSOR_TABLE, [HR_COL_PROCESSOR_LOAD])
        loads = table_column(data, OID_HR_PROCESSOR_TABLE, HR_COL_PROCESSOR_LOAD)
        return {
            str(core): to_int(loads[idx])
            for core, idx in enumerate(sorted(loads, key=int), start=1)
        }

    async def get_traffic(self) -> TrafficSample:
        """Return the octet counters of every interface, keyed by ifName.

        Keyed by name, not ifIndex: the index is not guaranteed to survive a
        reboot or an interface change. The sample time is taken after the
        walk, the same way for every sample, so the difference between two
        samples is the real time between them.
        """
        data = await self._walk_columns(
            OID_IFX_TABLE, [IFX_COL_NAME, IFX_COL_HC_IN, IFX_COL_HC_OUT]
        )
        sampled_at = time.monotonic()
        names = table_column(data, OID_IFX_TABLE, IFX_COL_NAME)
        rx = table_column(data, OID_IFX_TABLE, IFX_COL_HC_IN)
        tx = table_column(data, OID_IFX_TABLE, IFX_COL_HC_OUT)
        counters: dict[str, InterfaceCounters] = {}
        for idx in sorted(names, key=int):
            name = to_str(names[idx])
            if name is None or INTERNAL_INTERFACE_RE.match(name) or name in counters:
                continue
            counters[name] = InterfaceCounters(
                in_octets=to_int(rx.get(idx)), out_octets=to_int(tx.get(idx))
            )
        return TrafficSample(sampled_at=sampled_at, counters=counters)

    async def get_links(self) -> dict[str, InterfaceLink]:
        """Return admin and operational state of every interface, keyed by ifName.

        ifTable and ifXTable share the ifIndex; the name comes from ifXTable
        as for the traffic counters.
        """
        names_data, status_data = await _all_or_nothing(
            self._walk_columns(OID_IFX_TABLE, [IFX_COL_NAME]),
            self._walk_columns(OID_IF_TABLE, [IF_COL_ADMIN, IF_COL_OPER]),
        )
        names = table_column(names_data, OID_IFX_TABLE, IFX_COL_NAME)
        admin = table_column(status_data, OID_IF_TABLE, IF_COL_ADMIN)
        oper = table_column(status_data, OID_IF_TABLE, IF_COL_OPER)
        links: dict[str, InterfaceLink] = {}
        for idx in sorted(names, key=int):
            name = to_str(names[idx])
            if name is None or INTERNAL_INTERFACE_RE.match(name) or name in links:
                continue
            links[name] = InterfaceLink(
                admin_status=to_int(admin.get(idx)), oper_status=to_int(oper.get(idx))
            )
        return links

    async def get_access_points(self) -> dict[str, AccessPoint]:
        """Return the access points managed by the firewall, keyed by name.

        Not field-tested (no appliance with Sophos APs): per SOPHOS-XG-MIB
        sfosDeviceAPTable. The row index is the AP name encoded as a string
        index; the name column is read instead of decoding it. A firewall
        without access points answers an empty table.
        """
        data = await self._walk_columns(
            OID_AP_TABLE, [AP_COL_NAME, AP_COL_MODEL, AP_COL_IP, AP_COL_STATUS, AP_COL_CLIENTS]
        )
        def column(col: str) -> dict[str, Any]:
            return table_column(data, OID_AP_TABLE, col, compound_index=True)

        names, models, ips = column(AP_COL_NAME), column(AP_COL_MODEL), column(AP_COL_IP)
        status, clients = column(AP_COL_STATUS), column(AP_COL_CLIENTS)
        aps: dict[str, AccessPoint] = {}
        for idx, raw_name in names.items():
            if (name := to_str(raw_name)) is None or name in aps:
                continue
            code = to_int(status.get(idx))
            aps[name] = AccessPoint(
                name=name,
                model=to_str(models.get(idx)),
                ip_address=_ip_str(ips.get(idx)),
                connected=None if code is None else code == AP_CONNECTED,
                clients=to_int(clients.get(idx)),
            )
        return aps

    async def get_poe(self) -> dict[str, PoePort]:
        """Return PoE power per port (watts), keyed by port label.

        Not field-tested (no PoE model available): per SOPHOS-XG-MIB
        sfosPoEConsumptionTable, UNITS milliwatts. The index column is
        not-accessible, so rows are matched by their OID index.
        """
        data = await self._walk_columns(
            OID_POE_TABLE, [POE_COL_LABEL, POE_COL_ENABLED, POE_COL_LIMIT, POE_COL_USAGE]
        )
        labels = table_column(data, OID_POE_TABLE, POE_COL_LABEL)
        enabled = table_column(data, OID_POE_TABLE, POE_COL_ENABLED)
        limit = table_column(data, OID_POE_TABLE, POE_COL_LIMIT)
        usage = table_column(data, OID_POE_TABLE, POE_COL_USAGE)
        ports: dict[str, PoePort] = {}
        for idx in sorted(labels, key=int):
            if (label := to_str(labels[idx])) is None or label in ports:
                continue
            code = to_int(enabled.get(idx))
            ports[label] = PoePort(
                label=label,
                enabled=None if code is None else code == POE_ENABLED,
                usage_w=_milli(usage.get(idx)),
                limit_w=_milli(limit.get(idx)),
            )
        return ports

    async def get_ha_status(self) -> HaStatus:
        """Return the HA cluster state."""
        raw = await self._multiget([OID_HA_STATUS, OID_HA_CURRENT_STATE, OID_HA_PEER_STATE])
        enabled = to_int(raw[OID_HA_STATUS])
        return HaStatus(
            enabled=None if enabled is None else enabled == 1,
            current_state=to_int(raw[OID_HA_CURRENT_STATE]),
            peer_state=to_int(raw[OID_HA_PEER_STATE]),
        )
