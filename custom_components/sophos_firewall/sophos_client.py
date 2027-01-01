"""Async client for the Sophos Firewall XML API.

The XML API is a single HTTPS POST endpoint that takes an XML request and
returns an XML response. The client parses responses into the typed models
of ``models.py`` — callers never see raw XML.

Connection strategy
-------------------
The client uses an aiohttp session injected by the caller
(``inject-websession``). Two firewall-specific constraints apply:

* **One request at a time.** The firewall answers XML requests strictly one
  after another (5-10 s each, measured). A second request in flight only
  waits on the firewall while its own timeout runs — that is how requests
  timed out. A semaphore in the client enforces the limit for every caller
  (XML_MAX_CONCURRENT_REQUESTS).
* **No connection reuse.** A request sent on a reused keep-alive connection
  hangs or fails on the firewall. The integration therefore injects a
  session whose connector never pools (see session.py); every request also
  sends ``Connection: close``.

Error model
-----------
``SophosError`` is the base class. Callers distinguish:

* ``SophosConnectionError`` — network failure or timeout (transient).
* ``SophosAuthError``       — credentials rejected (reauth can fix it).
* ``SophosAccessError``     — API disabled or client IP not allowed
                               (codes 532/534; only the firewall admin can fix it).
* ``SophosAPIError``        — any other API-level failure.
"""
from __future__ import annotations

import asyncio
import contextlib
import itertools
import logging
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape as _xml_escape

import aiohttp

from .const import (
    DEFAULT_TIMEOUT,
    WRITE_READBACK_ATTEMPTS,
    WRITE_READBACK_INTERVAL,
    XML_WRITE_TIMEOUT,
    XML_API_PATH,
    XML_MAX_RECORDS_PER_SET,
    XML_MAX_CONCURRENT_REQUESTS,
    XML_TAG_ADMIN,
    XML_TAG_IP_HOST,
    XML_TAG_IP_HOST_GROUP,
    XML_TAG_URL_GROUP,
    XML_TAG_MAC_HOST,
    XML_TAG_WIRELESS_NETWORKS,
    XML_TAG_BACKUP,
    XML_TAG_BACKUP_NOW,
    XML_TAG_DHCP_SERVER,
    XML_TAG_FIREWALL_RULE,
    XML_TAG_INTERFACE,
    XML_TAG_NAT_RULE,
    XML_TAG_USER,
    XML_TAG_ZONE,
    XML_TAG_WEB_FILTER,
)
from .models import (
    AdminSettings,
    BackupSettings,
    DhcpServer,
    FirewallRule,
    Interface,
    MacHost,
    NatRule,
    WebFilterPolicy,
    WirelessNetwork,
)
from .nat import classify_nat_rule
from .rights import READ_AREA_OF_TAG, read_label, write_label

_LOGGER = logging.getLogger(__name__)

#: Description of the block rule create_block_rule adds; a timed-out add is
#: recognised by it, among others (_is_new_block_rule).
BLOCK_RULE_DESCRIPTION = "Parental control of Home Assistant"

# Response-level <Status> codes that are no error. Only for that element:
# a write is confirmed by an explicit 2xx code, see _is_success().
_RESPONSE_OK_CODES = frozenset({"200", "201", "202", ""})
_ACCESS_DENIED_CODES = frozenset({"532", "534"})
_AUTH_FAILED_CODES = frozenset({"535"})
# Record-level: the account's admin profile lacks the right (#151).
NO_PRIVILEGE_CODE = "599"


def _is_success(code: str) -> bool:
    """A write succeeded only with an explicit 2xx code (SDK: any 2xx)."""
    return len(code) == 3 and code.isdigit() and code.startswith("2")


def _raise_unless_success(root: ET.Element, status_el: ET.Element, what: str, tag: str) -> None:
    """Raise SophosWriteError unless ``status_el`` carries a 2xx code."""
    code = status_el.get("code", "")
    if _is_success(code):
        return
    params = " ".join(p.text or "" for p in root.iter("Params")).strip()
    detail = f"{status_el.text or ''} {params}".strip()
    if code == NO_PRIVILEGE_CODE:
        # "Not having privilege to add/modify configuration.", sent in the
        # place of any other status (SFOS 22.0.3, #151).
        raise SophosWriteError(
            f"{what} failed (code {code}): {detail}", code=code, area=write_label(tag),
        )
    raise SophosWriteError(f"{what} failed (code {code or '?'}): {detail}", code=code)


class SophosError(Exception):
    """Base class for all errors raised by the XML client."""

    #: After a failed write of several records: which of them the firewall
    #: has now, read back in the same request slot (``set_nat_rules_status``).
    #: None when there was nothing to read back or the read failed too.
    partial: PartialWrite | None = None
    #: After a failed write of several targets in one record: those the
    #: firewall had before the write, so the failure doesn't concern them
    #: (``set_internet_access_of``).
    already: tuple[str, ...] = ()
    #: The firewall may have a write that this error reports as failed: it
    #: went out, but no answer came that says what became of it (#323). Not
    #: for a refusal, nor for a request that failed before, like the read in
    #: front of the write.
    maybe_written: bool = False


@dataclass(frozen=True, slots=True)
class PartialWrite:
    """What a failed write of several records left behind (#286 review)."""

    #: records that now have the target the write asked for
    changed: tuple[str, ...]
    #: records the write asked for that don't have it
    unchanged: tuple[str, ...]


class SophosConnectionError(SophosError):
    """The firewall could not be reached or did not answer in time."""


class SophosCertificateError(SophosConnectionError):
    """The firewall's TLS certificate failed verification.

    Only possible with "Verify TLS certificate" on; the firewall's own
    certificate is self-signed. A connection error like any other for the
    coordinator, but setup names the cause, because "not reachable" would
    send the user looking at the network.
    """


class SophosCertificateChangedError(SophosError):
    """The firewall presented another certificate than the pinned one (#151).

    No request was sent: aiohttp checks the pin right after the handshake.
    Not a connection error, so the coordinator doesn't treat it as an
    outage that retrying fixes; the user has to confirm the new certificate.
    """

    def __init__(self, message: str, *, expected: str, got: str) -> None:
        super().__init__(message)
        self.expected = expected
        self.got = got


class SophosTimeoutError(SophosConnectionError):
    """The firewall did not answer in time.

    For a write this does not mean the write failed: the firewall answers
    a <Set> only after applying it, and often applies it after the client
    has given up (field data, #46).
    """


class SophosAuthError(SophosError):
    """The firewall rejected the credentials."""


class SophosNotSentError(SophosAuthError):
    """Not sent, because the firewall has just rejected the login."""


class SophosAccessError(SophosError):
    """API access is denied by firewall configuration.

    Code 532: the XML API is not enabled. Code 534: the client IP is not in
    the API access list. HTTP 403 is treated the same way. New credentials
    cannot fix this — the firewall administrator has to change the setting.
    """

    def __init__(self, message: str, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code


class SophosAPIError(SophosError):
    """Any other API-level failure."""

    def __init__(self, message: str, *, maybe_written: bool = False) -> None:
        super().__init__(message)
        self.maybe_written = maybe_written


class SophosPermissionError(SophosAPIError):
    """The account's admin profile may not read this object type (#233).

    The type itself carries the refusal, the request as a whole succeeds:
    <FirewallRule><Status code="599">You do not have permission for the
    requested entity</Status></FirewallRule> (measured with a restricted
    account on SFOS 22.0.3, #151). ``area`` is the area of the admin profile
    that opens the type, or the type's own name if that is not known;
    ``write_area`` is the one to open for changing it.
    """

    def __init__(self, tag: str, code: str) -> None:
        self.area = read_label(tag)
        self.write_area = write_label(tag)
        super().__init__(
            f"The account may not read {tag} (code {code}); its admin profile on the"
            f" firewall needs at least read-only for {self.area!r}"
        )


class SophosNotFoundError(SophosAPIError):
    """The named record does not exist on the firewall."""


class SophosWriteError(SophosAPIError):
    """A write the firewall rejected, with its record-level status code.

    Codes (SFOS API documentation, "Status Code and Description"): 502 same
    name exists, 522-525 maximum limit reached, 526 record does not exist,
    528 default entity not editable, 599 no privilege.

    ``area`` is set for 599: the area of the admin profile that has to be
    "Read-write" for this change (#233).
    """

    def __init__(
        self, message: str, code: str | None = None, area: str | None = None
    ) -> None:
        super().__init__(message)
        self.code = code
        self.area = area


# ── XML → dict helpers ────────────────────────────────────────────────────────


def _elem_to_dict(element: ET.Element) -> dict[str, Any]:
    """Recursively convert an XML element to a nested dict.

    Repeated sibling tags become lists.
    """
    result: dict[str, Any] = {}
    for child in element:
        value: Any = _elem_to_dict(child) if len(child) else (child.text or "")
        if child.tag in result:
            if not isinstance(result[child.tag], list):
                result[child.tag] = [result[child.tag]]
            result[child.tag].append(value)
        else:
            result[child.tag] = value
    return result


def _text(record: Mapping[str, Any], key: str) -> str | None:
    """Return a leaf value as stripped str, or None if missing or not a leaf.

    The XML→dict conversion yields a dict when an element unexpectedly has
    children; such values are treated as missing instead of crashing callers.
    """
    value = record.get(key)
    if isinstance(value, str):
        value = value.strip()
        return value or None
    return None


def _path(record: Mapping[str, Any], *keys: str) -> Mapping[str, Any]:
    """Descend into nested dicts, returning {} for anything unexpected."""
    current: Any = record
    for key in keys:
        current = current.get(key) if isinstance(current, Mapping) else None
    return current if isinstance(current, Mapping) else {}


def _child_ci(elem: ET.Element, tag: str) -> ET.Element | None:
    """Direct child by tag, ignoring case (SFOS spells some tags both ways)."""
    wanted = tag.lower()
    return next((child for child in elem if child.tag.lower() == wanted), None)


def _child_text(elem: ET.Element, tag: str) -> str | None:
    """Stripped text of a direct child, or None."""
    child = elem.find(tag)
    if child is None or child.text is None:
        return None
    return child.text.strip() or None


def _is_status_only(elem: ET.Element) -> bool:
    """True for a record element that carries only a <Status>.

    That is a per-record error (<Status code="529">…) or the empty-result
    marker, which has no code: <Status>No. of records Zero.</Status> on
    SFOS 22.0.1 MR-1 (#176), "Number of records Zero." in the Sophos SDK
    test fixtures. The text is not checked, so both work. A real record has
    fields besides Status.
    """
    children = list(elem)
    return len(children) == 1 and children[0].tag == "Status"


def _check_permission(root: ET.Element, tag: str) -> None:
    """Raise if the answer refuses this object type for lack of a right."""
    for elem in root.iter(tag):
        if not _is_status_only(elem):
            continue
        code = elem[0].get("code", "")
        if code == NO_PRIVILEGE_CODE:
            raise SophosPermissionError(tag, code)


@dataclass(frozen=True, slots=True)
class TypeAnswer:
    """What the firewall sent for one object type; no names, no values.

    ``code``: the refusal, None if there was none. ``fields``: the names of
    the records' fields, to see what another SFOS version adds or leaves out.
    ``sent``: whether the answer mentions the type at all.
    """

    count: int
    code: str | None
    fields: tuple[str, ...]
    sent: bool = True


def _type_answer(root: ET.Element, tag: str) -> TypeAnswer:
    records = []
    code = None
    elements = root.findall(tag)
    for elem in elements:
        if _is_status_only(elem):
            # "No. of records Zero." has no code (#176).
            sent = elem[0].get("code", "")
            code = code or (sent if sent and not _is_success(sent) else None)
        else:
            records.append(elem)
    return TypeAnswer(
        len(records), code, tuple(sorted({child.tag for elem in records for child in elem})),
        bool(elements),
    )


def _mac_key(mac: str) -> str:
    """A MAC address reduced to its hex digits, for case- and separator-blind
    comparison (SFOS stores uppercase with colons, #49; others differ)."""
    return "".join(c for c in mac.lower() if c in "0123456789abcdef")


def _is_new_block_rule(
    record: Mapping[str, Any], name: str, source_zone: str, destination_zone: str
) -> bool:
    """Whether ``record`` is the rule create_block_rule just sent.

    The name alone is not enough: an existing rule may have it, and taking
    that one as the block rule would let the switches change the user's own
    rule (#193 review).
    """
    rule = parse_firewall_rule(record)
    policy = _path(record, "NetworkPolicy")
    return (
        rule is not None
        and rule.name == name
        and _text(record, "Description") == BLOCK_RULE_DESCRIPTION
        and rule.enabled is False
        and (rule.action or "").lower() == "drop"
        and not rule.source_networks
        and _child_names(policy, "SourceZones", "Zone") == (source_zone,)
        and _child_names(policy, "DestinationZones", "Zone") == (destination_zone,)
    )


def _is_new_mac_list(record: Mapping[str, Any], name: str, macs: list[str]) -> bool:
    """Whether ``record`` is the MAC list create_mac_list just sent: the same
    name and addresses. An existing list may have the name (#193 review)."""
    host = parse_mac_host(record)
    return (
        host is not None
        and host.name == name
        and host.is_list
        and {_mac_key(mac) for mac in host.macs} == {_mac_key(mac) for mac in macs}
    )


def _equals(value: str | None, expected: str) -> bool | None:
    """Case-insensitive comparison that keeps 'unknown' as None."""
    if value is None:
        return None
    return value.lower() == expected.lower()


def _switched(value: str | None, on: str, off: str) -> bool | None:
    """True for ``on``, False for ``off``, None for anything else or nothing.

    Unlike ``_equals``, a value we don't know stays unknown, so it is not
    shown as off or closed.
    """
    return {on.lower(): True, off.lower(): False}.get((value or "").lower())


# ── Record parsers ────────────────────────────────────────────────────────────


def parse_interface(record: Mapping[str, Any]) -> Interface | None:
    """Parse one <Interface> record."""
    if (name := _text(record, "Name")) is None:
        return None
    return Interface(
        name=name,
        is_up=_equals(_text(record, "InterfaceStatus"), "on"),
        hardware=_text(record, "Hardware"),
        zone=_text(record, "NetworkZone"),
        ipv4_assignment=_text(record, "IPv4Assignment"),
        speed=_text(record, "InterfaceSpeed"),
        mtu=_text(record, "MTU"),
    )


def _field_paths(record: Mapping[str, Any], prefix: str = "") -> set[str]:
    """Paths of all leaf fields of a record, without their values."""
    paths: set[str] = set()
    for key, value in record.items():
        path = f"{prefix}{key}"
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, Mapping) and item:
                paths |= _field_paths(item, f"{path}/")
            else:
                paths.add(path)
    return paths


def _rule_source_networks(record: Mapping[str, Any]) -> tuple[str, ...]:
    """Names under <SourceNetworks><Network> in the policy block (SFOS 18+).

    The same shape the rule writes use (Sophos API docs, firewall rule;
    ha-sophos field data; see _rule_policy). No block means "Any".
    """
    for block in ("NetworkPolicy", "UserPolicy"):
        if (policy := _path(record, block)):
            networks = _path(policy, "SourceNetworks").get("Network")
            items = networks if isinstance(networks, list) else [networks]
            return tuple(n.strip() for n in items if isinstance(n, str) and n.strip())
    return ()


def parse_firewall_rule(record: Mapping[str, Any]) -> FirewallRule | None:
    """Parse one <FirewallRule> record.

    Position and After are mandatory in an update (Sophos Migration Utility
    tmpl/FirewallRule.tmpl, Sophos SDK updatefwrule.j2); whether a Get
    returns them, and in which shape, is what the diagnostics are to show
    from real firewalls (#175), so they are read leniently.
    """
    if (name := _text(record, "Name")) is None:
        return None
    return FirewallRule(
        name=name,
        enabled=_equals(_text(record, "Status"), "enable"),
        # SFOS 22 nests the action in the policy-type block.
        action=_text(record, "Action")
        or _text(_path(record, "NetworkPolicy"), "Action")
        or _text(_path(record, "UserPolicy"), "Action"),
        policy_type=_text(record, "PolicyType"),
        ip_family=_text(record, "IPFamily"),
        source_networks=_rule_source_networks(record),
        position=_text(record, "Position"),
        after=_text(_path(record, "After"), "Name"),
        fields=tuple(sorted(_field_paths(record))),
    )


def parse_web_filter_policy(record: Mapping[str, Any]) -> WebFilterPolicy | None:
    """Parse one <WebFilterPolicy> record."""
    if (name := _text(record, "Name")) is None:
        return None
    return WebFilterPolicy(name=name, default_action=_text(record, "DefaultAction"))


def _minutes(record: Mapping[str, Any], key: str) -> int | None:
    """Return a whole number of minutes, or None if missing or not a number."""
    value = _text(record, key)
    return int(value) if value is not None and value.isdigit() else None


def parse_dhcp_server(record: Mapping[str, Any]) -> DhcpServer | None:
    """Parse one <DHCPServer> record including its static leases.

    SFOS wraps every static MAC-IP mapping in its own element::

        <StaticLease>
          <Lease><HostName>…</HostName><MACAddress>…</MACAddress><IPAddress>…</IPAddress></Lease>
          <Lease>…</Lease>
        </StaticLease>

    so ``StaticLease`` arrives as ``{"Lease": {...}}`` (one mapping) or
    ``{"Lease": [{...}, ...]}`` (several), and as "" when there are none.
    Up to v1.1.0 the leases were expected directly under ``StaticLease``: all
    mappings of a server then counted as one lease without fields (#29).
    The lease times are DefaultLeaseTime and MaxLeaseTime, in minutes.

    ``Status`` is "1" for a running server (recorded on SFOS 22.0.3,
    tests/fixtures/answers_sfos_22_0_3.xml) and "0" for a stopped one (recorded
    on a second firewall, tests/fixtures/answers_second_firewall.xml).
    """
    if (name := _text(record, "Name")) is None:
        return None
    container = record.get("StaticLease")
    raw = container.get("Lease", []) if isinstance(container, Mapping) else []
    raw_leases = [raw] if isinstance(raw, Mapping) else raw if isinstance(raw, list) else []
    leases: list[dict[str, str]] = []
    for lease in raw_leases:
        if not isinstance(lease, Mapping):
            continue
        normalised = {k: v for k, v in lease.items() if isinstance(v, str)}
        if "MACAddress" in normalised:
            normalised["MACAddress"] = normalised["MACAddress"].lower()
        leases.append(normalised)
    return DhcpServer(
        name=name,
        running=_switched(_text(record, "Status"), "1", "0"),
        interface=_text(record, "Interface"),
        default_lease_time=_minutes(record, "DefaultLeaseTime"),
        max_lease_time=_minutes(record, "MaxLeaseTime"),
        static_leases=tuple(leases),
    )


def parse_backup(record: Mapping[str, Any]) -> BackupSettings:
    """Parse the <BackupRestore> record."""
    schedule = _path(record, "ScheduleBackup")
    return BackupSettings(
        mode=_text(schedule, "BackupMode"),
        frequency=_text(schedule, "BackupFrequency"),
    )


def parse_wireless_network(record: Mapping[str, Any]) -> WirelessNetwork | None:
    """Parse one <WirelessNetworks> record (keyed by HardwareName, e.g. wlnet1)."""
    if (hardware := _text(record, "HardwareName")) is None:
        return None
    return WirelessNetwork(
        hardware_name=hardware,
        name=_text(record, "Name") or hardware,
        ssid=_text(record, "SSID"),
        enabled=_equals(_text(record, "Status"), "enable"),
    )


def _rule_policy(rule: ET.Element) -> ET.Element:
    """The NetworkPolicy or UserPolicy block of a firewall rule (SFOS 18+)."""
    for tag in ("NetworkPolicy", "UserPolicy"):
        if (policy := rule.find(tag)) is not None:
            return policy
    raise SophosWriteError("The firewall rule has no NetworkPolicy or UserPolicy")


def parse_mac_host(record: Mapping[str, Any]) -> MacHost | None:
    """Parse one <MACHost> record.

    Sophos API documentation, "Add/Edit Mac Host" (SFOS 21.0): Name (max. 60
    characters), Description, Type "MACAddress" with one <MACAddress>, or a
    list: <MACList><MACAddress>…</MACAddress>…</MACList>. The page's field
    table says "MACLIST", its sample "MACList"; a real firewall answers
    "MACLIST" (field data, SFOS 22.0.1 MR-1, #47) — compared case-blind.
    What an empty list looks like is not known; it yields no addresses.
    """
    if (name := _text(record, "Name")) is None:
        return None
    is_list = (_text(record, "Type") or "").lower() == "maclist"
    if is_list:
        container = record.get("MACList")
        raw = container.get("MACAddress", []) if isinstance(container, Mapping) else []
        values = [raw] if isinstance(raw, str) else raw if isinstance(raw, list) else []
        macs = tuple(v.strip() for v in values if isinstance(v, str) and v.strip())
    else:
        mac = _text(record, "MACAddress")
        macs = (mac,) if mac else ()
    return MacHost(
        name=name, description=_text(record, "Description"), is_list=is_list, macs=macs
    )


def _child_names(record: Mapping[str, Any], container: str, child: str) -> tuple[str, ...]:
    """Texts of ``<container><child>…</child>…</container>``: one, several or none."""
    holder = record.get(container)
    raw = holder.get(child, []) if isinstance(holder, Mapping) else []
    values = [raw] if isinstance(raw, str) else raw if isinstance(raw, list) else []
    return tuple(v.strip() for v in values if isinstance(v, str) and v.strip())


def parse_nat_rule(record: Mapping[str, Any]) -> NatRule | None:
    """Parse one <NATRule> record (#67).

    Shape from a real firewall (SFVH, SFOS 22.0.1 MR-1, 17 rules, #67):
    Status Enable/Disable, LinkedFirewallrule "None" or a rule name,
    TranslatedDestination/TranslatedSource/TranslatedService a host or
    service object or "Original", OriginalServices/Service,
    InboundInterfaces/Interface, OriginalDestinationNetworks/Network and
    OriginalSourceNetworks/Network with one or several children. Every field
    may be missing (reflexive rules have no services; the MTA rule no
    networks; no forward or loopback rule there has source networks); a
    missing translation counts as "Original".
    """
    if (name := _text(record, "Name")) is None:
        return None
    destination = _text(record, "TranslatedDestination")
    return NatRule(
        name=name,
        enabled=_switched(_text(record, "Status"), "enable", "disable"),
        kind=classify_nat_rule(
            _text(record, "LinkedFirewallrule"), destination,
            _text(record, "TranslatedSource"),
        ),
        translated_destination=destination,
        translated_service=_text(record, "TranslatedService"),
        services=_child_names(record, "OriginalServices", "Service"),
        inbound_interfaces=_child_names(record, "InboundInterfaces", "Interface"),
        ip_family=_text(record, "IPFamily"),
        destinations=_child_names(record, "OriginalDestinationNetworks", "Network"),
        sources=_child_names(record, "OriginalSourceNetworks", "Network"),
    )


def parse_admin(record: Mapping[str, Any]) -> AdminSettings:
    """Parse the <AdminSettings> record."""
    return AdminSettings(hostname=_text(_path(record, "HostnameSettings"), "HostName"))


def url_host(host: str) -> str:
    """The host as it goes into a URL: an IPv6 address in brackets (#116).

    RFC 3986, section 3.2.2: an IPv6 literal in a URL is written in square
    brackets, or its colons read as the port separator
    (``https://2001:db8::1:4444/…``). Host names and IPv4 addresses never
    contain a colon, so they stay as they are.
    """
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


# ── Client ────────────────────────────────────────────────────────────────────


class SophosClient:
    """Thin async client for the Sophos Firewall XML API."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        host: str,
        port: int,
        username: str,
        password: str,
        timeout: float = DEFAULT_TIMEOUT,
        slot: asyncio.Semaphore | None = None,
    ) -> None:
        self._session = session
        self._host = host
        self._port = port
        self._username = username
        self._password = password
        self._url = f"https://{url_host(host)}:{port}{XML_API_PATH}"
        self._timeout = aiohttp.ClientTimeout(total=timeout)
        #: From the newest answer, e.g. "2200.1" for SFOS 22.0.1 to 22.0.3.
        self.api_version: str | None = None
        self._write_timeout = aiohttp.ClientTimeout(total=XML_WRITE_TIMEOUT)
        # One request at a time. The integration passes its entry's slot, which
        # outlives a reload, so a write of the old client still running holds
        # off the new one (#143).
        self._semaphore = slot or asyncio.Semaphore(XML_MAX_CONCURRENT_REQUESTS)
        self._rejections = 0  # logins the firewall rejected, see _post
        self._login_refused = False  # see refuse_login

    def refuse_login(self) -> None:
        """Send nothing more, writes included: the password is wrong for good.

        An automation in a loop would otherwise repeat the rejected login
        until SFOS locks the address out (#125, #282). There is no way back:
        the new password comes with a reload, which makes a new client.
        """
        self._login_refused = True

    def request_slot(self) -> asyncio.Semaphore:
        """The request slot, for a caller that must know when its write is sent.

        ``async with client.request_slot():`` waits for the slot; whatever
        runs inside goes to the firewall next, and calls made there pass
        ``slot_held=True``. Until the slot is held, nothing has been sent, so
        a switch can still drop a write the user already took back (#94).
        """
        return self._semaphore

    # ── Low-level request ─────────────────────────────────────────────────────

    def _login_block(self) -> str:
        """Return the XML Login block with escaped credentials."""
        return (
            "<Login>"
            f"<Username>{_xml_escape(self._username)}</Username>"
            f"<Password>{_xml_escape(self._password)}</Password>"
            "</Login>"
        )

    def _request(self, body: str = "") -> str:
        """Wrap an operation in the standard request envelope."""
        return f"<Request>{self._login_block()}{body}</Request>"

    async def _post(
        self,
        xml: str,
        label: str = "request",
        *,
        slot_held: bool = False,
        write: bool = False,
        attachment: tuple[str, str, bytes] | None = None,
    ) -> ET.Element:
        """POST an XML request and return the parsed <Response> element.

        Logs at debug level how long the request waited for its turn
        (XML_MAX_CONCURRENT_REQUESTS) and how long the firewall took.
        ``slot_held``: the caller already holds the request slot (a read and
        the write that depends on it must not let other requests in between).
        ``write``: a <Set>, or the setup's big reads: XML_WRITE_TIMEOUT.
        ``attachment``: (part, file name, content) of a file sent along. The
        request is a multipart form then, both parts named as Sophos' Ansible
        collection does it (sfos_certificate_authority.py; SFOS 22.0.3
        accepted a CA this way on 27.12.2026).

        A read that waited while the firewall rejected the login is not sent.
        Every request carries the login, and SFOS locks an address out after
        a few rejected ones, over the XML API too: after five on 22.0.1 MR-1
        (#125). After ``refuse_login`` nothing is sent at all.
        """
        data: dict[str, str] | aiohttp.FormData = {"reqxml": xml}
        if attachment is not None:
            part, file_name, content = attachment
            data = aiohttp.FormData()
            # As text: aiohttp would turn bytes into a file.
            data.add_field("reqxml", xml, content_type="application/xml")
            data.add_field(
                part, content, filename=file_name, content_type="application/x-x509-ca-cert"
            )
        rejections = self._rejections
        queued = time.monotonic()
        started: float | None = None
        outcome = "failed"
        slot: contextlib.AbstractAsyncContextManager[Any] = (
            contextlib.nullcontext() if slot_held else self._semaphore
        )
        try:
            async with slot:
                if self._login_refused or (self._rejections != rejections and not write):
                    raise SophosNotSentError("Not sent, the firewall rejected the login")
                started = time.monotonic()
                async with self._session.post(
                    self._url,
                    data=data,
                    headers={"Connection": "close"},
                    timeout=self._write_timeout if write else self._timeout,
                ) as resp:
                    if resp.status == 403:
                        raise SophosAccessError(
                            f"HTTP 403 from {self._host}: API access forbidden", code="403"
                        )
                    if resp.status not in (200, 201):
                        raise SophosAPIError(
                            f"Unexpected HTTP {resp.status} from {self._host}:{self._port}",
                            maybe_written=write and resp.status >= 500,
                        )
                    text = await resp.text()
                    outcome = f"{len(text)} bytes"
        except TimeoutError as exc:
            # aiohttp raises the builtin TimeoutError (not a ClientError) when
            # the total timeout expires — it must not escape as a raw exception.
            timed_out = SophosTimeoutError(f"Timeout talking to {self._host}:{self._port}")
            timed_out.maybe_written = write
            raise timed_out from exc
        except aiohttp.ServerFingerprintMismatch as exc:
            # A ServerConnectionError: caught before ClientError, or a changed
            # certificate would look like an outage (#151).
            raise SophosCertificateChangedError(
                f"Certificate of {self._host}:{self._port} has changed",
                expected=exc.expected.hex(), got=exc.got.hex(),
            ) from exc
        except aiohttp.ClientConnectorCertificateError as exc:
            raise SophosCertificateError(
                f"Certificate of {self._host}:{self._port} not trusted: {exc}"
            ) from exc
        except aiohttp.ClientError as exc:
            failed = SophosConnectionError(f"Cannot talk to {self._host}:{self._port}: {exc}")
            # A ClientConnectorError is raised before anything is sent.
            failed.maybe_written = write and not isinstance(exc, aiohttp.ClientConnectorError)
            raise failed from exc
        finally:
            done = time.monotonic()
            _LOGGER.debug(
                "XML %s on %s: waited %.2f s for a slot, request %.2f s (%s)",
                label, self._host, (started or done) - queued,
                done - started if started is not None else 0.0, outcome,
            )

        try:
            root = ET.fromstring(text)
        except ET.ParseError as exc:
            raise SophosAPIError(
                f"Invalid XML response: {exc}", maybe_written=write
            ) from exc

        self.api_version = root.get("APIVersion") or self.api_version
        login_el = root.find("Login/status")
        if login_el is not None:
            status_text = (login_el.text or "").lower()
            if "fail" in status_text or "invalid" in status_text:
                self._rejections += 1
                raise SophosAuthError(f"Authentication failed: {login_el.text}")

        # Response-level status (direct child only — nested record-level
        # <Status> elements are handled per record).
        status_el = root.find("Status")
        if status_el is not None:
            code = status_el.get("code", "")
            message = f"(code {code}) {status_el.text or ''}".strip()
            if code in _ACCESS_DENIED_CODES:
                raise SophosAccessError(f"API access denied {message}", code=code)
            if code in _AUTH_FAILED_CODES:
                self._rejections += 1
                raise SophosAuthError(f"Authentication failed {message}")
            if code not in _RESPONSE_OK_CODES:
                raise SophosAPIError(f"API request failed {message}")
        return root

    async def _get_records(self, tag: str, *, slot_held: bool = False) -> list[dict[str, Any]]:
        """Fetch all records for an XML tag, skipping per-record errors.

        A missing right is not skipped: read as "no records" it left the
        entities without a value and nothing said why (#233).
        """
        root = await self._post(
            self._request(f"<Get><{tag}/></Get>"), label=f"Get {tag}", slot_held=slot_held
        )
        _check_permission(root, tag)
        records: list[dict[str, Any]] = []
        for elem in root.iter(tag):
            if _is_status_only(elem):
                continue
            if record := _elem_to_dict(elem):
                records.append(record)
        return records

    async def _get_record_elements(self, tag: str) -> list[ET.Element]:
        """Fetch all records of a tag unparsed (per-record errors skipped)."""
        root = await self._post(self._request(f"<Get><{tag}/></Get>"), label=f"Get {tag}")
        _check_permission(root, tag)
        return [elem for elem in root.iter(tag) if not _is_status_only(elem)]

    async def _get_record_element(self, tag: str, name: str) -> ET.Element:
        """Fetch one record as the firewall sent it, unparsed (slot held by caller)."""
        root = await self._post(
            self._request(f"<Get><{tag}/></Get>"), label=f"Get {tag}", slot_held=True
        )
        _check_permission(root, tag)
        error: ET.Element | None = None
        for elem in root.iter(tag):
            if _is_status_only(elem):
                status = elem.find("Status")
                if status is not None and status.get("code"):
                    error = status
                continue
            if (elem.findtext("Name") or "").strip() == name:
                return elem
        if error is not None:
            raise SophosAPIError(
                f"Reading {tag} failed (code {error.get('code')}): {error.text or ''}".strip()
            )
        raise SophosNotFoundError(f"{tag} {name!r} not found on the firewall")

    # ── Connection test ───────────────────────────────────────────────────────

    async def test_connection(self) -> str:
        """Verify credentials and connectivity; return the API version."""
        root = await self._post(self._request(), label="login")
        return root.get("APIVersion", "unknown")

    async def may_read_accounts(self) -> bool:
        """Whether this login sees the admin accounts, as only a full
        administrator does: with the profile for this integration the
        answer is 599 (measured, SFOS 22.0.3 and 22.0.1 MR-1). Any other
        failure is raised: taken for "no", it would store a full
        administrator without asking."""
        try:
            await self._get_records(XML_TAG_USER)
        except SophosPermissionError:
            return False
        return True

    async def read_types(self) -> dict[str, TypeAnswer]:
        """The answer for every type the integration reads that needs a right.

        Up to seven types per request were measured (SFOS 22.0.3 and 22.0.1
        MR-1).
        """
        answers: dict[str, TypeAnswer] = {}
        for tags in itertools.batched(READ_AREA_OF_TAG, 7):
            root = await self._post(
                self._request(f"<Get>{''.join(f'<{tag}/>' for tag in tags)}</Get>"),
                label="Get of all types", write=True,
            )
            answers.update({tag: _type_answer(root, tag) for tag in tags})
        return answers

    async def check_rights(self) -> tuple[dict[str, int], tuple[str, ...]]:
        """(records per readable type, labels of the areas that are closed)."""
        answers = await self.read_types()
        closed = dict.fromkeys(
            read_label(tag) for tag, answer in answers.items() if answer.code == NO_PRIVILEGE_CODE
        )
        return {
            tag: answer.count for tag, answer in answers.items()
            if answer.code != NO_PRIVILEGE_CODE
        }, tuple(closed)

    # ── Data fetch methods ────────────────────────────────────────────────────

    async def get_interfaces(self) -> dict[str, Interface]:
        """Return all interfaces keyed by name."""
        return _by_name(parse_interface(r) for r in await self._get_records(XML_TAG_INTERFACE))

    async def get_firewall_rules(self) -> dict[str, FirewallRule]:
        """Return all firewall rules keyed by name."""
        return _by_name(
            parse_firewall_rule(r) for r in await self._get_records(XML_TAG_FIREWALL_RULE)
        )

    async def get_web_filter_policies(self) -> dict[str, WebFilterPolicy]:
        """Return all web filter policies keyed by name."""
        return _by_name(
            parse_web_filter_policy(r) for r in await self._get_records(XML_TAG_WEB_FILTER)
        )

    async def get_dhcp_servers(self) -> dict[str, DhcpServer]:
        """Return all DHCP servers keyed by name."""
        return _by_name(
            parse_dhcp_server(r) for r in await self._get_records(XML_TAG_DHCP_SERVER)
        )

    async def get_mac_hosts(self) -> dict[str, MacHost]:
        """Return all MAC host objects keyed by name."""
        return _by_name(parse_mac_host(r) for r in await self._get_records(XML_TAG_MAC_HOST))

    async def get_nat_rules(self) -> dict[str, NatRule]:
        """Return all NAT rules keyed by name (#67)."""
        return _by_name(parse_nat_rule(r) for r in await self._get_records(XML_TAG_NAT_RULE))

    async def get_backup(self) -> BackupSettings:
        """Return the scheduled-backup configuration."""
        records = await self._get_records(XML_TAG_BACKUP)
        return parse_backup(records[0] if records else {})

    async def get_admin_settings(self) -> AdminSettings:
        """Return administration settings (hostname).

        Without the right to read them there is just no name: the smallest
        profile leaves "System" closed on purpose, and nothing else depends
        on it (#151, #233).
        """
        try:
            records = await self._get_records(XML_TAG_ADMIN)
        except SophosPermissionError as err:
            _LOGGER.debug("No device name: %s", err)
            records = []
        return parse_admin(records[0] if records else {})

    # ── Write methods ─────────────────────────────────────────────────────────

    def _confirm(self, root: ET.Element, what: str, *paths: str) -> None:
        """Raise unless the answer confirms the write with a 2xx code.

        The status sits under the entity element (Response/<Tag>/Status); a
        few writes answer elsewhere (IPsec actions), hence several paths.
        """
        status_el = next(
            (el for path in paths if (el := root.find(path)) is not None), None
        )
        if status_el is None:
            raise SophosAPIError(
                f"{what}: the firewall did not confirm the change", maybe_written=True
            )
        _raise_unless_success(root, status_el, what, paths[0].partition("/")[0])

    def _confirm_each(self, root: ET.Element, what: str, tag: str, count: int) -> None:
        """``_confirm`` for a <Set> with ``count`` records of ``tag``.

        SFOS answers one <Tag> per record, each with its own <Status> and
        without the record's name (two NAT rules in one <Set>, SFVH, SFOS
        22.0.1 MR-1, #67). So every status must be a success, and there must
        be one per record: a missing one is no confirmation.
        """
        statuses = [elem.find("Status") for elem in root.findall(tag)]
        for status_el in statuses:
            if status_el is not None:
                _raise_unless_success(root, status_el, what, tag)
        if len(statuses) != count or any(el is None for el in statuses):
            raise SophosAPIError(
                f"{what}: the firewall confirmed {sum(el is not None for el in statuses)}"
                f" of {count} records",
                maybe_written=True,
            )

    async def _modify_record(
        self,
        tag: str,
        name: str,
        change: Callable[[ET.Element], bool],
        verify: Callable[[ET.Element], bool] | None = None,
        applied: Callable[[ET.Element], bool] | None = None,
        *,
        slot_held: bool = False,
    ) -> bool:
        """Read one record unparsed, let ``change`` edit it, write it all back.

        ``change`` returns False when there is nothing to write (e.g. the URL
        is already in the group); then no Set is sent. Returns whether a Set
        was sent (and confirmed), so callers report only real changes.
        """
        if slot_held:
            return await self._modify_record_held(tag, name, change, verify, applied)
        async with self._semaphore:
            return await self._modify_record_held(tag, name, change, verify, applied)

    async def _modify_record_held(
        self,
        tag: str,
        name: str,
        change: Callable[[ET.Element], bool],
        verify: Callable[[ET.Element], bool] | None = None,
        applied: Callable[[ET.Element], bool] | None = None,
    ) -> bool:
        """``_modify_record`` for a caller that already holds the request slot.

        ``verify`` (group memberships) reads the record again after the
        write and checks that the change is really there: an answer of 200
        alone does not prove that SFOS applied an update the way it was
        sent (e.g. when the last member is removed). If the change is not
        visible the write counts as failed.

        ``applied`` (default: ``verify``) is only used when the write's reply
        times out: the record is then read back until the change shows up
        (see ``_read_back_after_timeout``). Without either, a timeout is
        reported as it is.
        """
        elem = await self._get_record_element(tag, name)
        if not change(elem):
            return False
        body = ET.tostring(elem, encoding="unicode")
        try:
            root = await self._post(
                self._request(f'<Set operation="update">{body}</Set>'),
                label=f"Set {tag}", slot_held=True, write=True,
            )
        except SophosTimeoutError as err:
            if (check := applied or verify) is None:
                raise

            async def probe() -> bool:
                return check(await self._get_record_element(tag, name))

            await self._read_back_after_timeout(f"{tag} {name!r}", probe, err)
            return True
        self._confirm(root, f"Set {tag} {name!r}", f"{tag}/Status")
        if verify is None:
            return True
        try:
            after = await self._get_record_element(tag, name)
        except SophosError as err:
            _LOGGER.warning("Could not read %s %r back after the change: %s", tag, name, err)
            return True
        if not verify(after):
            raise SophosWriteError(
                f"{tag} {name!r}: the firewall confirmed the change, "
                "but reading it back shows it was not applied",
                code="not_applied",
            )
        return True

    async def _read_back_after_timeout(
        self, what: str, probe: Callable[[], Awaitable[bool]], err: SophosError
    ) -> None:
        """After a write timed out: wait for the change to show up, or re-raise.

        The firewall answers a <Set> only after applying it and often applies
        it after the client gave up (field data, #46). Read back up to
        WRITE_READBACK_ATTEMPTS times, WRITE_READBACK_INTERVAL apart; only if
        the change never shows up is the timeout reported. The caller keeps
        the request slot meanwhile, so no poll reads a half-applied state.
        """
        for attempt in range(1, WRITE_READBACK_ATTEMPTS + 1):
            await asyncio.sleep(WRITE_READBACK_INTERVAL)
            try:
                if await probe():
                    _LOGGER.info(
                        "%s: the write timed out, but reading it back (attempt %d) "
                        "shows it was applied", what, attempt,
                    )
                    return
            except SophosError as read_err:
                _LOGGER.debug("%s: read-back %d after a timed-out write failed: %s",
                              what, attempt, read_err)
        raise err

    async def start_backup(self) -> None:
        """Make a backup now and send it where the schedule's backups go.

        An empty <ScheduleBackup/> uses the stored settings and changes none
        of them: hdcoffeeboy's test on SFOS 22.0.1 MR-1 with FTP, where the
        file arrived, 200 came only after the upload, and a failed upload was
        541. The block is needed: without it SFOS 22.0.3 answered 200 too,
        but no mail came. With it the mail came (22.0.3, #251). 200 doesn't
        prove that: with a mail server that didn't deliver it was 200 as well.
        Local is not tested.
        Without the right System/Backup it is 599 (SFOS 22.0.3, #233).

        After a timeout there is nothing to read back, and sending it again
        could make a second backup, so the timeout goes to the caller.
        """
        root = await self._post(
            self._request(
                f'<Set operation="update"><{XML_TAG_BACKUP_NOW}><ScheduleBackup/>'
                f'</{XML_TAG_BACKUP_NOW}></Set>'
            ),
            label="Backup now", write=True,
        )
        self._confirm(root, "Backup now", f"{XML_TAG_BACKUP_NOW}/Status")

    async def _update_field(
        self, tag: str, name: str, field: str, value: str, *, slot_held: bool = False
    ) -> bool:
        """Change one field of a record and write the whole record back.

        Returns whether it was written: False when the record already held
        the value.

        SFOS updates replace the object: the API documentation marks fields
        such as a rule's PolicyType and Position or a web filter policy's
        DownloadFileSizeRestriction as mandatory, and Sophos staff and
        partners state that an update must contain every element of the
        object. Up to v1.1.0 only Name and the changed field were sent.
        The record is therefore read unparsed and sent back as the firewall
        delivered it, with nothing but this one field changed — the same
        read-modify-write as Sophos' SDK, without re-building the object
        from a template that knows only some of its fields.
        """
        # One slot for read and write (in _modify_record): a poll queued in
        # between would let an edit made in the web admin meanwhile be
        # overwritten by our copy.
        # The record is read inside the slot, so it is the firewall's current
        # state: if it already holds the value (changed in the web admin, or a
        # switch tapped off and on again before its write went out, #94),
        # there is nothing to write, and the caller is spared 10-60 s.
        def change(elem: ET.Element) -> bool:
            target = elem.find(field)
            if target is None:
                raise SophosAPIError(f"{tag} {name!r} has no <{field}> element")
            if (target.text or "").strip() == value:
                return False
            target.text = value
            return True

        return await self._modify_record(
            tag, name, change, applied=lambda e: (_child_text(e, field) or "") == value,
            slot_held=slot_held,
        )

    async def set_firewall_rule_status(
        self, name: str, enable: bool, *, slot_held: bool = False
    ) -> bool:
        """Enable or disable a firewall rule by name; False: it already was."""
        status = "Enable" if enable else "Disable"
        written = await self._update_field(
            XML_TAG_FIREWALL_RULE, name, "Status", status, slot_held=slot_held
        )
        _LOGGER.debug("FirewallRule %r → %s", name, status)
        return written

    async def set_nat_rules_status(
        self,
        pick: Callable[[Mapping[str, NatRule]], Sequence[str]],
        enable: bool,
        *,
        slot_held: bool = False,
    ) -> list[str]:
        """Enable or disable the NAT rules that ``pick`` chooses (#67).

        ``pick`` gets every rule as read inside the request slot, so the
        choice follows the firewall as it is now, not a poll minutes old: a
        rule that points to another server by now, or was deleted, or was
        added, is seen (review of #286). It returns the names in the order
        to write them. Returns the rules written: those that didn't have
        the target yet.

        Each record is sent back whole with only <Status> changed, up to
        XML_MAX_RECORDS_PER_SET in one <Set operation="update">. On SFVH,
        SFOS 22.0.1 MR-1 (#67, test rules pointing at an unused address):
        one rule answered 200 in 6-9 s, two in one <Set> 200 and 200 in
        12-14 s; read back, only <Status> had changed and the order of the
        rules (Position/After) was kept. A profile with only Firewall on
        Read-write was enough.

        The answer names no record, so every record is read back afterwards
        and must have the target; a timed-out <Set> is read back the same
        way and never sent again. If a write fails, the error carries what
        the firewall has now (``SophosError.partial``), read back in the
        same slot, so the caller knows which rules did change.
        """
        if slot_held:
            return await self._set_nat_rules_status_held(pick, enable)
        async with self._semaphore:
            return await self._set_nat_rules_status_held(pick, enable)

    async def _set_nat_rules_status_held(
        self, pick: Callable[[Mapping[str, NatRule]], Sequence[str]], enable: bool
    ) -> list[str]:
        tag, target = XML_TAG_NAT_RULE, "Enable" if enable else "Disable"

        async def read() -> dict[str, ET.Element]:
            root = await self._post(
                self._request(f"<Get><{tag}/></Get>"), label=f"Get {tag}", slot_held=True
            )
            _check_permission(root, tag)
            return {
                name: elem for elem in root.iter(tag)
                if not _is_status_only(elem) and (name := (elem.findtext("Name") or "").strip())
            }

        def done(records: Mapping[str, ET.Element], name: str) -> bool:
            return name in records and (_child_text(records[name], "Status") or "") == target

        records = await read()
        rules = {
            name: rule for name, elem in records.items()
            if (rule := parse_nat_rule(_elem_to_dict(elem))) is not None
        }
        todo = [name for name in pick(rules) if name in records and not done(records, name)]
        if not todo:
            return todo
        confirmed = False
        try:
            for start in range(0, len(todo), XML_MAX_RECORDS_PER_SET):
                batch = todo[start:start + XML_MAX_RECORDS_PER_SET]
                await self._set_nat_batch(records, batch, target, read, done)
                confirmed = True
            after = await read()
        except SophosError as err:
            try:
                now = await read()
            except SophosError:
                # An earlier <Set> went through, or this one was refused, which
                # may be true of one of its rules only.
                err.maybe_written |= confirmed or (
                    isinstance(err, SophosWriteError) and len(todo) > 1
                )
                raise err from None
            err.partial = PartialWrite(
                tuple(n for n in todo if done(now, n)), tuple(n for n in todo if not done(now, n))
            )
            raise
        if missed := [name for name in todo if not done(after, name)]:
            not_applied = SophosWriteError(
                f"{tag} {', '.join(map(repr, missed))}: the firewall confirmed the change, "
                "but reading it back shows it was not applied",
                code="not_applied",
            )
            not_applied.partial = PartialWrite(
                tuple(n for n in todo if n not in missed), tuple(missed)
            )
            raise not_applied
        _LOGGER.debug("NATRule %s → %s", todo, target)
        return todo

    async def _set_nat_batch(
        self,
        records: Mapping[str, ET.Element],
        batch: list[str],
        target: str,
        read: Callable[[], Awaitable[dict[str, ET.Element]]],
        done: Callable[[Mapping[str, ET.Element], str], bool],
    ) -> None:
        """One <Set> of ``set_nat_rules_status``; the slot is held."""
        tag = XML_TAG_NAT_RULE
        for name in batch:
            status = records[name].find("Status")
            if status is None:
                raise SophosAPIError(f"{tag} {name!r} has no <Status> element")
            status.text = target
        body = "".join(ET.tostring(records[name], encoding="unicode") for name in batch)
        what = f"Set {tag} {', '.join(map(repr, batch))}"
        try:
            root = await self._post(
                self._request(f'<Set operation="update">{body}</Set>'),
                label=f"Set {tag}", slot_held=True, write=True,
            )
        except SophosTimeoutError as err:
            async def probe() -> bool:
                now = await read()
                return all(done(now, name) for name in batch)

            await self._read_back_after_timeout(what, probe, err)
            return
        self._confirm_each(root, what, tag, len(batch))

    async def set_web_filter_default_action(
        self, name: str, allow: bool, *, slot_held: bool = False
    ) -> bool:
        """Set the DefaultAction of a web filter policy; False: it already was."""
        action = "Allow" if allow else "Deny"
        written = await self._update_field(
            XML_TAG_WEB_FILTER, name, "DefaultAction", action, slot_held=slot_held
        )
        _LOGGER.debug("WebFilterPolicy %r → %s", name, action)
        return written

    # ── Firewall rules: source networks ───────────────────────────────────────

    async def set_rule_source(
        self, rule: str, networks: Sequence[str], present: bool
    ) -> dict[str, bool]:
        """Add network objects to a firewall rule's source networks, or remove them.

        ``networks`` are names of host objects the firewall offers there
        (IP host, IP host group, MAC host …), all changed in one
        read-modify-write: one read, one write, one read-back (#165).
        Duplicates count once. Shape: the rule's NetworkPolicy
        (or UserPolicy) holds <SourceNetworks><Network>name</Network>…; no
        SourceNetworks means "Any" (Sophos API docs, firewall rule; field data
        behind ha-sophos `modify_firewall_rule_source_networks`, SFOS 22.0.1).

        Two changes are refused because they would change what the rule
        means (guards from ha-sophos, field-proven); they apply to the
        result of the whole call, and nothing is written then:
        - adding to a rule whose source is "Any": it would then match the
          added objects only (code "source_any")
        - removing every remaining source network: the rule would match
          "Any" (code "last_source")
        Returns, per network, whether it had to change.
        """
        wanted = list(dict.fromkeys(networks))  # dedupe, keep the order
        changed: dict[str, bool] = dict.fromkeys(wanted, False)

        def sources(elem: ET.Element) -> list[str]:
            networks = _rule_policy(elem).find("SourceNetworks")
            if networks is None:
                return []
            return [(n.text or "").strip() for n in networks.findall("Network") if (n.text or "").strip()]

        def change(elem: ET.Element) -> bool:
            current = sources(elem)
            source = _rule_policy(elem).find("SourceNetworks")
            if present:
                todo = [n for n in wanted if n not in current]
                if todo:
                    if source is None or not current:
                        raise SophosWriteError(
                            f"The source of rule {rule!r} is 'Any'; adding {todo!r} would "
                            "restrict it to these objects only",
                            code="source_any",
                        )
                    for name in todo:
                        ET.SubElement(source, "Network").text = name
            else:
                todo = [n for n in wanted if n in current]
                if todo and source is not None:  # todo implies source (current is not empty)
                    if not set(current) - set(todo):
                        raise SophosWriteError(
                            f"Removing {todo!r} would leave rule {rule!r} without source "
                            "networks and open it to 'Any'",
                            code="last_source",
                        )
                    for entry in source.findall("Network"):
                        if (entry.text or "").strip() in todo:
                            source.remove(entry)
            changed.update({n: n in todo for n in wanted})
            return bool(todo)

        await self._modify_record(
            XML_TAG_FIREWALL_RULE, rule, change,
            verify=lambda e: all((n in sources(e)) == present for n in wanted),
        )
        return changed

    # ── Parental control: the integration's own block rule (R12) ──────────────

    async def set_internet_access(
        self, rule: str, network: str, allowed: bool, *, slot_held: bool = False
    ) -> bool:
        """Block or allow one MAC host or MAC list (``set_internet_access_of``).

        Returns False if the firewall already had the target.
        """
        return bool(
            await self.set_internet_access_of(rule, {network: allowed}, slot_held=slot_held)
        )

    async def set_internet_access_of(
        self, rule: str, targets: Mapping[str, bool], *, slot_held: bool = False
    ) -> list[str]:
        """Block MAC hosts or MAC lists in the parental-control rule, or allow
        them, all in one write (#268). ``targets`` maps each to ``allowed``.

        The rule is the integration's own (agreed in #175): its source
        networks are the blocked objects and its status follows them, both in
        the one read-modify-write:
        - blocking puts the network into the sources and enables the rule;
        - allowing takes it out; when no source is left, the rule is
          disabled and its <SourceNetworks> block dropped.
        The rule is never left enabled without sources: SFOS stores a rule
        whose sources were emptied without a <SourceNetworks> block, the
        shape of a rule with source "Any" (field data SFOS 22.0.3, #175), so
        it would block every device. A rule found in that state is disabled
        by the next allow, too.

        Source and status in one update, a missing <SourceNetworks> block
        appended to the policy, and a MAC list as source were all accepted
        and read back as sent on SFOS 22.0.3 (write test, #175). On SFOS
        22.0.1 MR-1 this method, run against the rule and MAC list that
        create_block_rule and create_mac_list made, blocked the device in the
        list within 5 s and let it through again after the allow (field data
        #193). Several networks in the sources are what the switches
        produce one by one already (#175, #193); writing them in one update
        is the same record shape. Not timed on a real firewall yet (#268).

        Returns the networks the write changed; one the firewall already
        had at its target is left out. When the write fails after it may
        have changed something (a timeout whose read-back never showed all
        targets, or a write confirmed but not visible), the error carries
        which networks the last read-back showed at their target
        (``SophosError.partial``), so each caller gets its own result.
        Networks that were at their target before the write are in
        ``SophosError.already``: the write changed nothing for them, so its
        failure is not theirs.
        """

        def sources(elem: ET.Element) -> list[str]:
            block = _rule_policy(elem).find("SourceNetworks")
            if block is None:
                return []
            return [(n.text or "").strip() for n in block.findall("Network") if (n.text or "").strip()]

        def enabled(elem: ET.Element) -> bool:
            return (_child_text(elem, "Status") or "").lower() == "enable"

        def at_target(elem: ET.Element, network: str) -> bool:
            current = sources(elem)
            if not targets[network]:
                return network in current and enabled(elem)
            return network not in current and (bool(current) or not enabled(elem))

        todo: list[str] = []
        already: list[str] = []

        def change(elem: ET.Element) -> bool:
            already[:] = [network for network in targets if at_target(elem, network)]
            todo[:] = [network for network in targets if network not in already]
            if not todo:
                return False
            status = elem.find("Status")
            if status is None:
                raise SophosAPIError(f"FirewallRule {rule!r} has no <Status> element")
            policy = _rule_policy(elem)
            block = policy.find("SourceNetworks")
            for network in todo:
                if targets[network]:
                    if block is not None:
                        for entry in block.findall("Network"):
                            if (entry.text or "").strip() == network:
                                block.remove(entry)
                    continue
                if block is None:
                    block = ET.SubElement(policy, "SourceNetworks")
                if network not in sources(elem):
                    ET.SubElement(block, "Network").text = network
                status.text = "Enable"
            if not sources(elem):
                if block is not None:
                    policy.remove(block)
                status.text = "Disable"
            return True

        # The record as the last read-back after the write showed it.
        seen: ET.Element | None = None

        def done(elem: ET.Element) -> bool:
            nonlocal seen
            seen = elem
            return all(at_target(elem, network) for network in targets)

        try:
            await self._modify_record(
                XML_TAG_FIREWALL_RULE, rule, change, verify=done, slot_held=slot_held
            )
        except SophosError as err:
            # Not one that a read-back shows changed on the firewall since.
            err.already = tuple(n for n in already if seen is None or at_target(seen, n))
            if seen is not None and todo:
                err.partial = PartialWrite(
                    tuple(n for n in todo if at_target(seen, n)),
                    tuple(n for n in todo if not at_target(seen, n)),
                )
            raise
        _LOGGER.debug(
            "Parental rule %r: %s", rule,
            ", ".join(f"{n!r} {'allowed' if targets[n] else 'blocked'}" for n in todo) or "unchanged",
        )
        return list(todo)

    # ── URL groups: block / unblock a site ────────────────────────────────────

    async def set_url_in_group(self, group: str, url: str, present: bool) -> bool:
        """Add a domain to a web filter URL group, or remove it.

        Real shape (Sophos SDK functional test, Ansible integration tests):
        <WebFilterURLGroup><Name/><Description/><IsDefault>No</IsDefault>
        <URLlist><URL>a.com</URL>…</URLlist></WebFilterURLGroup>; URLlist is
        missing when the group is empty, and its tag case varies
        ("URLlist"/"URLList"), so it is matched case-insensitively and
        written back as read. Returns False if nothing had to change.
        """
        wanted = url.strip().lower()
        changed = True

        def urls(elem: ET.Element) -> list[ET.Element]:
            url_list = _child_ci(elem, "URLlist")
            if url_list is None:
                return []
            return [
                e for e in url_list
                if e.tag.lower() == "url" and (e.text or "").strip().lower() == wanted
            ]

        def change(elem: ET.Element) -> bool:
            nonlocal changed
            if (_child_text(elem, "IsDefault") or "No").lower() != "no":
                raise SophosWriteError(
                    f"URL group {group!r} is a built-in group and cannot be edited", code="528"
                )
            url_list = _child_ci(elem, "URLlist")
            existing = urls(elem)
            if present:
                changed = not existing
                if changed:
                    if url_list is None:
                        url_list = ET.SubElement(elem, "URLlist")
                    ET.SubElement(url_list, "URL").text = wanted
                return changed
            changed = bool(existing) and url_list is not None
            if changed and url_list is not None:
                for entry in existing:
                    url_list.remove(entry)
                if not len(url_list):  # an empty group has no URLlist (SDK, Ansible)
                    elem.remove(url_list)
            return changed

        await self._modify_record(
            XML_TAG_URL_GROUP, group, change, verify=lambda e: bool(urls(e)) == present
        )
        return changed

    # ── IP host groups: block / unblock a device ──────────────────────────────

    async def _ip_hosts_held(self, ip: str) -> list[str]:
        """Names of all IPHosts (HostType IP) with this address (slot held)."""
        root = await self._post(
            self._request(f"<Get><{XML_TAG_IP_HOST}/></Get>"),
            label=f"Get {XML_TAG_IP_HOST}", slot_held=True,
        )
        _check_permission(root, XML_TAG_IP_HOST)
        return [
            name
            for elem in root.iter(XML_TAG_IP_HOST)
            if not _is_status_only(elem)
            and (_child_text(elem, "HostType") or "") == "IP"
            and (_child_text(elem, "IPAddress") or "") == ip
            and (name := _child_text(elem, "Name"))
        ]

    @staticmethod
    def _host_members(elem: ET.Element) -> list[str]:
        host_list = elem.find("HostList")
        if host_list is None:
            return []
        return [(e.text or "").strip() for e in host_list.findall("Host")]

    @staticmethod
    def _check_ipv4_group(elem: ET.Element, group: str) -> None:
        if (_child_text(elem, "IPFamily") or "IPv4") != "IPv4":
            raise SophosWriteError(f"IP host group {group!r} is not an IPv4 group")

    async def block_ip_in_group(self, group: str, ip: str, name: str) -> tuple[bool, str]:
        """Put the device with ``ip`` into an IP host group; return (changed, host).

        An IPHost with that address is reused whatever its name; otherwise
        one named ``name`` is created. Everything runs in one request slot:
        the group is checked first (so a wrong group name leaves no new
        host behind), and two calls for the same address cannot both
        create the host.

        The documented and tested way to change a group (Sophos SDK, Ansible
        integration tests) is to update it with its complete HostList.
        """
        async with self._semaphore:
            group_elem = await self._get_record_element(XML_TAG_IP_HOST_GROUP, group)
            self._check_ipv4_group(group_elem, group)
            hosts = await self._ip_hosts_held(ip)
            members = self._host_members(group_elem)
            if member := next((h for h in hosts if h in members), None):
                return False, member
            host = hosts[0] if hosts else await self._add_ip_host_held(ip, name)

            def change(elem: ET.Element) -> bool:
                self._check_ipv4_group(elem, group)
                if host in self._host_members(elem):
                    return False
                host_list = elem.find("HostList")
                if host_list is None:
                    host_list = ET.Element("HostList")
                    # keep the documented element order: HostList before IPFamily
                    family = elem.find("IPFamily")
                    index = list(elem).index(family) if family is not None else len(elem)
                    elem.insert(index, host_list)
                ET.SubElement(host_list, "Host").text = host
                return True

            await self._modify_record_held(
                XML_TAG_IP_HOST_GROUP, group, change,
                verify=lambda e: host in self._host_members(e),
            )
        return True, host

    async def unblock_ip_in_group(self, group: str, ip: str) -> tuple[bool, list[str]]:
        """Take every IPHost with ``ip`` out of an IP host group.

        Returns (changed, removed host names). The hosts themselves stay:
        they may be used elsewhere. An empty group has no HostList element
        (XSOAR recording of a real firewall).
        """
        removed: list[str] = []
        async with self._semaphore:
            hosts = set(await self._ip_hosts_held(ip))

            def change(elem: ET.Element) -> bool:
                self._check_ipv4_group(elem, group)
                host_list = elem.find("HostList")
                if host_list is None:
                    return False
                for entry in host_list.findall("Host"):
                    if (entry.text or "").strip() in hosts:
                        removed.append((entry.text or "").strip())
                        host_list.remove(entry)
                if not removed:
                    return False
                if not len(host_list):
                    elem.remove(host_list)
                return True

            await self._modify_record_held(
                XML_TAG_IP_HOST_GROUP, group, change,
                verify=lambda e: not hosts.intersection(self._host_members(e)),
            )
        return bool(removed), removed

    async def _add_ip_host_held(self, ip: str, name: str) -> str:
        """Create an IPHost (HostType IP) for ``ip`` named ``name`` (slot held)."""
        try:
            root = await self._post(
                self._request(
                    '<Set operation="add"><IPHost>'
                    f"<Name>{_xml_escape(name)}</Name><IPFamily>IPv4</IPFamily>"
                    f"<HostType>IP</HostType><IPAddress>{_xml_escape(ip)}</IPAddress>"
                    "<Description>Created by Home Assistant</Description>"
                    "</IPHost></Set>"
                ),
                label="Set IPHost", slot_held=True, write=True,
            )
        except SophosTimeoutError as err:

            async def probe() -> bool:
                return name in await self._ip_hosts_held(ip)

            await self._read_back_after_timeout(f"IP host {name!r}", probe, err)
            return name
        try:
            self._confirm(root, f"Add IP host {name!r}", "IPHost/Status")
        except SophosWriteError as err:
            if err.code == "502":  # "same name exists" — used for another address
                raise SophosWriteError(
                    f"An IP host named {name!r} already exists with another address",
                    code="502",
                ) from err
            raise
        return name

    # ── MAC hosts: create one for a device (#52) ──────────────────────────────

    async def _single_mac_hosts_held(self) -> list[tuple[str, str]]:
        """(name, MAC) of every single-MAC host, as the firewall sends it (slot held)."""
        root = await self._post(
            self._request(f"<Get><{XML_TAG_MAC_HOST}/></Get>"),
            label=f"Get {XML_TAG_MAC_HOST}", slot_held=True,
        )
        _check_permission(root, XML_TAG_MAC_HOST)  # refused is not "none there"
        return [
            (name, mac)
            for elem in root.iter(XML_TAG_MAC_HOST)
            if not _is_status_only(elem)
            # Type "MACAddress" (API docs), compared case-blind; a real firewall
            # matched it (field test of create_mac_host, SFOS 22.0.1 MR-1).
            and (_child_text(elem, "Type") or "").lower() == "macaddress"
            and (name := _child_text(elem, "Name"))
            and (mac := _child_text(elem, "MACAddress"))
        ]

    async def create_mac_host(self, mac: str, name: str) -> tuple[bool, str]:
        """Create a single-MAC host ``name`` for ``mac``; return (changed, host).

        A single-MAC host with this address is returned instead, whatever its
        name: SFOS accepts a second host with the same MAC (field data,
        SFOS 22.0.1 MR-1, #52), so the check is ours. Addresses are compared
        case- and separator-blind; ``mac`` is sent as given, which the caller
        makes uppercase with colons, the format SFOS stores (#49). Read and
        add share one request slot, so two calls cannot both create it.

        Shape per the Sophos API documentation "Add/Edit Mac Host" (SFOS
        21.0): Name, Description, Type "MACAddress", MACAddress. A name used
        by any IP or MAC host is refused with 502 "Entity having same name
        already exists." (field data, SFOS 22.0.1 MR-1, #52).
        """
        wanted = _mac_key(mac)
        async with self._semaphore:
            for host, existing in await self._single_mac_hosts_held():
                if _mac_key(existing) == wanted:
                    return False, host
            try:
                root = await self._post(
                    self._request(
                        f'<Set operation="add"><{XML_TAG_MAC_HOST}>'
                        f"<Name>{_xml_escape(name)}</Name>"
                        "<Description>Created by Home Assistant</Description>"
                        f"<Type>MACAddress</Type><MACAddress>{_xml_escape(mac)}</MACAddress>"
                        f"</{XML_TAG_MAC_HOST}></Set>"
                    ),
                    label=f"Set {XML_TAG_MAC_HOST}", slot_held=True, write=True,
                )
            except SophosTimeoutError as err:

                async def probe() -> bool:
                    return any(
                        host == name and _mac_key(existing) == wanted
                        for host, existing in await self._single_mac_hosts_held()
                    )

                await self._read_back_after_timeout(f"MAC host {name!r}", probe, err)
                return True, name
            self._confirm(root, f"Add MAC host {name!r}", f"{XML_TAG_MAC_HOST}/Status")
        return True, name

    # ── Objects for parental control ──────────────────────────────────────────

    async def get_zone_names(self) -> list[str]:
        """Names of the firewall's zones, in the firewall's order.

        Entity "Zone" with a Name (Sophos API documentation, Zone; SFOS ships
        the zones LAN, WAN, DMZ, VPN, WiFi). Field data SFOS 22.0.1 MR-1:
        7 zones, LAN and WAN among them (#193).
        """
        return [
            name for record in await self._get_records(XML_TAG_ZONE)
            if (name := str(record.get("Name") or "").strip())
        ]

    async def create_block_rule(self, name: str, source_zone: str, destination_zone: str) -> None:
        """Add the parental-control block rule: first of all rules, Drop, off.

        Read back as sent on SFOS 22.0.1 MR-1: first rule, the old first one
        now "After" it (field data #193). Fields as every rule carries them on
        SFOS 22.0.3 (Name, Description, IPFamily, Status, Position, PolicyType,
        NetworkPolicy with Action, LogTraffic, SkipLocalDestined, zones and
        Schedule; field data #175); "Position Top" places it before all
        others (Sophos API documentation, FirewallRule: Top, Bottom, After,
        Before). Created switched off and without source networks: the first
        "Internet access" switch turned off fills and enables it
        (set_internet_access). A missing mandatory field is named by SFOS in
        <Params> of a 501 answer, which _confirm passes on. After a timeout
        only the rule as sent counts as created (_is_new_block_rule).
        """
        async with self._semaphore:
            try:
                root = await self._post(
                    self._request(
                        f'<Set operation="add"><{XML_TAG_FIREWALL_RULE}>'
                        f"<Name>{_xml_escape(name)}</Name>"
                        f"<Description>{BLOCK_RULE_DESCRIPTION}</Description>"
                        "<IPFamily>IPv4</IPFamily><Status>Disable</Status>"
                        "<Position>Top</Position><PolicyType>Network</PolicyType>"
                        "<NetworkPolicy><Action>Drop</Action><LogTraffic>Disable</LogTraffic>"
                        "<SkipLocalDestined>Disable</SkipLocalDestined>"
                        f"<SourceZones><Zone>{_xml_escape(source_zone)}</Zone></SourceZones>"
                        "<DestinationZones>"
                        f"<Zone>{_xml_escape(destination_zone)}</Zone></DestinationZones>"
                        "<Schedule>All The Time</Schedule></NetworkPolicy>"
                        f"</{XML_TAG_FIREWALL_RULE}></Set>"
                    ),
                    label=f"Set {XML_TAG_FIREWALL_RULE}", slot_held=True, write=True,
                )
            except SophosTimeoutError as err:

                async def probe() -> bool:
                    records = await self._get_records(XML_TAG_FIREWALL_RULE, slot_held=True)
                    return any(
                        _is_new_block_rule(record, name, source_zone, destination_zone)
                        for record in records
                    )

                await self._read_back_after_timeout(f"Firewall rule {name!r}", probe, err)
                return
            self._confirm(root, f"Add firewall rule {name!r}", f"{XML_TAG_FIREWALL_RULE}/Status")

    async def create_mac_list(self, name: str, macs: list[str]) -> None:
        """Add a MAC list ``name`` with ``macs`` (uppercase with colons).

        Read back as sent on SFOS 22.0.1 MR-1 (field data #193). Shape per
        the Sophos API documentation
        "Add/Edit Mac Host": Type "MACLIST" (the value a real firewall
        returns for lists, SFOS 22.0.1 MR-1, #47) and MACList/MACAddress per
        address. SFOS stores MACs uppercase with colons (#49). A name any IP
        or MAC host already has is refused with 502 (field data, #52). After a
        timeout only a list with these addresses counts as created.
        """
        addresses = "".join(f"<MACAddress>{_xml_escape(mac)}</MACAddress>" for mac in macs)
        async with self._semaphore:
            try:
                root = await self._post(
                    self._request(
                        f'<Set operation="add"><{XML_TAG_MAC_HOST}>'
                        f"<Name>{_xml_escape(name)}</Name>"
                        "<Description>Created by Home Assistant</Description>"
                        f"<Type>MACLIST</Type><MACList>{addresses}</MACList>"
                        f"</{XML_TAG_MAC_HOST}></Set>"
                    ),
                    label=f"Set {XML_TAG_MAC_HOST}", slot_held=True, write=True,
                )
            except SophosTimeoutError as err:

                async def probe() -> bool:
                    records = await self._get_records(XML_TAG_MAC_HOST, slot_held=True)
                    return any(_is_new_mac_list(record, name, macs) for record in records)

                await self._read_back_after_timeout(f"MAC list {name!r}", probe, err)
                return
            self._confirm(root, f"Add MAC list {name!r}", f"{XML_TAG_MAC_HOST}/Status")

    # ── Wireless networks (untested: no appliance with wireless available) ────

    async def get_wireless_networks(
        self, *, slot_held: bool = False
    ) -> dict[str, WirelessNetwork]:
        """Return the wireless networks keyed by their HardwareName.

        Fields per the Add/Update Wireless Network page (HardwareName, Name,
        SSID) and a third-party module (Status Enable/Disable on a Get).
        """
        networks: dict[str, WirelessNetwork] = {}
        for record in await self._get_records(XML_TAG_WIRELESS_NETWORKS, slot_held=slot_held):
            if network := parse_wireless_network(record):
                networks.setdefault(network.hardware_name, network)
        return networks

    async def set_wireless_network_status(
        self, hardware_name: str, enable: bool, *, slot_held: bool = False
    ) -> None:
        """Switch a wireless network on or off.

        <WirelessNetworkStatus> with the network's HardwareName (API docs:
        "Enter the name of Interface", max 10 characters; Status "Enable",
        "Disable"). The display name is rejected (526).
        """
        status = "Enable" if enable else "Disable"
        try:
            root = await self._post(
                self._request(
                    '<Set operation="update"><WirelessNetworkStatus>'
                    f"<Name>{_xml_escape(hardware_name)}</Name><Status>{status}</Status>"
                    "</WirelessNetworkStatus></Set>"
                ),
                label="Set WirelessNetworkStatus", slot_held=slot_held, write=True,
            )
        except SophosTimeoutError as err:

            async def probe() -> bool:
                network = (
                    await self.get_wireless_networks(slot_held=slot_held)
                ).get(hardware_name)
                return network is not None and network.enabled is enable

            await self._read_back_after_timeout(
                f"Wireless network {hardware_name!r}", probe, err
            )
            return
        self._confirm(root, f"Wireless network {hardware_name!r}", "WirelessNetworkStatus/Status")

    # ── IPsec (untested: no appliance with IPsec available) ───────────────────

    async def set_ipsec_connection_active(
        self, name: str, active: bool, *, slot_held: bool = False
    ) -> None:
        """Activate or deactivate an IPsec connection.

        <VPNIPSecConnection><Active|DeActive><Name/></…> needs only the name
        (Sophos support in the Sophos Community, thread 142169; the Sophos
        Ansible collection sends the same elements). Where the answer puts
        its status is not documented, hence the several paths.
        """
        action = "Active" if active else "DeActive"
        root = await self._post(
            self._request(
                f'<Set operation="update"><VPNIPSecConnection><{action}>'
                f"<Name>{_xml_escape(name)}</Name>"
                f"</{action}></VPNIPSecConnection></Set>"
            ),
            # No read-back after a timeout: the XML API offers no documented
            # way to read a connection's active state (it comes from SNMP).
            label=f"Set VPNIPSecConnection {action}", slot_held=slot_held, write=True,
        )
        self._confirm(
            root, f"IPsec connection {name!r}",
            f"VPNIPSecConnection/{action}/Status", "VPNIPSecConnection/Status",
            f"{action}/Status", "Configuration/Status",
        )


def _by_name[T: (Interface, FirewallRule, WebFilterPolicy, DhcpServer, MacHost, NatRule)](
    items: Iterable[T | None],
) -> dict[str, T]:
    """Collect parsed records into a dict keyed by name, dropping None."""
    result: dict[str, T] = {}
    for item in items:
        if item is not None and item.name not in result:
            result[item.name] = item
    return result
