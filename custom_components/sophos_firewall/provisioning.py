"""Create what Home Assistant needs on the firewall with a one-time admin login.

A profile with the smallest rights, an account with it, an SNMPv3 user, and if
needed the SNMP agent and SNMP for this one address (#151, #233, #325). No
dialog in here:
``Provisioner`` does the work step by step, remembers what it changed, and
``undo`` takes exactly that back.

Rules that hold throughout:
- Nothing that was there before is changed or removed, except the agent's
  switch and the rights in the profile of an earlier setup, and only when
  the plan says so.
- The names are read again right before the first write, so an object somebody
  else made meanwhile is never taken for ours (and never removed).
- A write that times out, or whose answer gets lost, is read back, never sent
  again (#46). If it still can't be seen, it may show up later: ``undo`` looks
  again and names it if in doubt.
- Everything is handed to ``note`` before it is sent, so it can be written
  down in case Home Assistant stops halfway (setup_journal.py).
- Passwords are generated here and never logged.

Sources: measured with the tester script of #233 on SFOS 22.0.3 and
22.0.1 MR-1, everything below unless a comment says otherwise. Shapes of
<User> and <AdministrationProfile>: Sophos SDK (createuser.j2,
createadminprofile.j2). <SNMPv3User> is not in Sophos' API documentation;
its fields are those of Sophos' Ansible collection
(plugins/modules/sfos_snmp_user.py).
"""
from __future__ import annotations

import asyncio
import contextlib
import copy
import ipaddress
import logging
import re
import secrets
import string
from collections.abc import Awaitable, Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
from enum import Enum, auto
from typing import Any, Protocol
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape as _xml_escape

from .const import (
    SYSLOG_TLS,
    SYSLOG_UDP,
    XML_TAG_CA,
    XML_TAG_NETFLOW,
    XML_TAG_ACCESS_RULE,
    XML_TAG_ADMIN,
    XML_TAG_ADMIN_PROFILE,
    XML_TAG_INTERFACE,
    XML_TAG_IPSEC_ACTION,
    XML_TAG_IP_HOST,
    XML_TAG_MAC_HOST,
    XML_TAG_SNMP_AGENT,
    XML_TAG_SNMP_USER,
    XML_TAG_SYSLOG_SERVER,
    XML_TAG_USER,
    XML_TAG_USER_GROUP,
    XML_TAG_VLAN,
    XML_TAG_WIRELESS_NETWORKS,
    XML_TAG_ZONE,
)
from .netflow_servers import (
    NetflowServer,
    NetflowServers,
    NetflowLostError,
    body as netflow_body,
    is_applied,
    resembles,
    parse as parse_netflow,
    with_server,
    without_server,
)
from .rights import READ_AREAS, WRITE_AREA, Area, WriteFunction
from .setup_journal import Objects
from .sophos_client import (
    SophosAPIError,
    SophosAuthError,
    SophosCertificateError,
    SophosClient,
    SophosConnectionError,
    SophosError,
    SophosPermissionError,
    SophosTimeoutError,
    SophosWriteError,
)
from .syslog_tls import AUTHORITY, authority_name

_LOGGER = logging.getLogger(__name__)

ACCOUNT_NAME = "homeassistant"
PROFILE_NAME = "Home Assistant"
SNMP_USER_NAME = "homeassistant"
SYSLOG_SERVER_NAME = "HomeAssistant"
#: The exception rule for SNMP and the IP host it names.
SNMP_RULE_NAME = "Home Assistant SNMP"
SNMP_HOST_NAME = "Home Assistant"

NONE, READ, WRITE = "None", "Read-Only", "Read-Write"

#: What the SNMP agent's record gets where it is empty. SFOS has no agent
#: without these three (mandatory, up to 100 characters: API documentation
#: 21.5 and 22.0, "SNMP Agent Configuration"), but they are empty on a factory
#: firewall, which refuses its own record back: 501, all three under
#: <InvalidParams> (XGS, SFOS 21.5, #300). Neutral on purpose: what they say
#: is the owner's business. No spaces: "Sophos Firewall" as the name was refused
#: with 400 (XGS, SFOS 22.0.3, #303). That the space was the reason is a guess;
#: the example of Sophos' Ansible collection has none ("testfirewall",
#: sfos_snmp_agent). A factory XGS took these and stored them as sent (same
#: SFOS, #303).
AGENT_PLACEHOLDERS = {
    "Name": "SophosFirewall", "Location": "Unspecified", "ContactPerson": "Unspecified",
}
#: SFOS' own zones no Home Assistant can be in: the firewall itself, and the
#: one of ports that only listen. Names as on a factory XGS (SFOS 22.0.3, #303).
ZONES_WITHOUT_HOSTS = frozenset({"local", "discover"})
#: The new agent answers 5 to 10 s after it was switched on.
SNMP_ANSWER_WITHIN = 60.0
SNMP_RETRY_EVERY = 3.0
#: The first syslog line came within a second of the server's creation, over
#: UDP and TLS (SFOS 22.0.3, 27.12.2026). Each request of the admin login
#: writes one more line, so between the waits something is read.
SYSLOG_LINE_WITHIN = 60.0
SYSLOG_ASK_EVERY = 10.0
#: Refused logins of the new account before giving up: the firewall can block
#: this computer after a few (Administration > Admin and user settings).
LOGIN_ATTEMPTS = 2
LOGIN_RETRY_AFTER = 5.0
#: Names tried for an object when others were faster.
NAME_ATTEMPTS = 3

_OK_READ_CODES = frozenset({"", "526"})  # 526: record does not exist
#: Seconds until an empty list of NetFlow servers is asked for again.
NETFLOW_ASK_AGAIN = 5.0
#: Seconds the list has to stay the same before ours is taken out of one that
#: nobody has seen. An update takes 13 to 15 s (measured on SFOS 22.0.3).
NETFLOW_STEADY_FOR = 20.0
#: Types whose names decide what is created and removed: an answer without
#: them is an error, not "none there". Other types may be unknown to a model.
_MUST_ANSWER = frozenset({
    XML_TAG_USER, XML_TAG_ADMIN_PROFILE, XML_TAG_SNMP_USER, XML_TAG_IP_HOST, XML_TAG_ACCESS_RULE,
})
#: What an object goes by in <Remove>. SNMPv3 users: Name on SFOS 22, Username
#: is the older key. Exception rules: Sophos' Ansible collection,
#: sfos_service_acl_exception.py; done so on SFOS 22.0.3 (#325).
_KEYS = {XML_TAG_SNMP_USER: ("Name", "Username"), XML_TAG_ACCESS_RULE: ("RuleName",)}
#: In the order they can be removed: the rule uses the host.
_SNMP_ACCESS = (XML_TAG_ACCESS_RULE, XML_TAG_IP_HOST)

#: Areas and items of <AdministrationProfile> (Sophos SDK, createadminprofile.j2;
#: API documentation 22.0). An area with items has no value of its own, so all
#: its items are sent. What the firewall itself names in its profiles is added.
PROFILE_TREE: dict[str, tuple[str, ...]] = {
    "Dashboard": (),
    "Wizard": (),
    "System": (
        "Profile", "Password", "CentralManagement", "Backup", "Restore", "Firmware",
        "Licensing", "Services", "Updates", "RebootShutdown", "HA",
        "DownloadCertificates", "OtherCertificateConfiguration", "Diagnostics",
        "OtherSystemConfiguration",
    ),
    "Objects": (),
    "Network": (),
    "Identity": (
        "Authentication", "Groups", "ExportUsers", "Users", "AdministratorUsers",
        "GuestUsersManagement", "OtherGuestUserSettings", "Policy",
        "TestExternalServerConnectivity", "ManageLiveUser",
    ),
    "Firewall": (),
    "VPN": ("ConnectTunnel", "OtherVPNConfigurations"),
    "IPS": (),
    "WebFilter": (),
    "CloudApplicationDashboard": (),
    "ZeroDayProtection": (),
    "ApplicationFilter": (),
    "WAF": ("Alerts", "OtherWAFConfiguration"),
    "IM": (),
    "QoS": (),
    "AntiVirus": ("DownloadQuarantineMail", "OtherAntiVirusConfigurations"),
    "AntiSpam": ("DownloadReleaseQuarantineMail", "OtherAntiSpamConfigurations"),
    "TrafficDiscovery": (),
    "LogsReports": (
        "Configuration", "LogViewer", "ReportsAccess",
        "Four-EyeAuthenticationSettings", "De-Anonymization",
    ),
}


class NameTakenError(SophosError):
    """An object with a planned name appeared since the preview."""


class ProfileNotStoredError(SophosError):
    """The firewall keeps other rights than the ones sent."""


class RuleNotStoredError(SophosError):
    """The exception rule on the firewall is not the one that was sent."""


class AddressNotStoredError(SophosError):
    """The firewall lets the new account log in from everywhere."""


class AccountLoginError(SophosError):
    """The new account can't log in.

    Known cause: the firewall sees Home Assistant under another address than
    the only one the account may log in from (a container network, NAT).
    """


def free_name(wanted: str, taken: Collection[str], separator: str) -> str:
    """``wanted``, or with the first free number behind it."""
    name, number = wanted, 2
    while name.casefold() in taken:
        name, number = f"{wanted}{separator}{number}", number + 1
    return name


class Restored(Enum):
    """What became of putting the old profile back."""

    WRITTEN = auto()
    #: Its rights were there already.
    NOT_NEEDED = auto()
    #: Somebody else changed them meanwhile, so nothing was written.
    CHANGED_BY_OTHERS = auto()


@dataclass(frozen=True, slots=True)
class Survey:
    """What the admin login shows before anything is planned."""

    #: The login may not read the admin accounts: it can't create one either.
    restricted: bool
    accounts: frozenset[str] = frozenset()
    profiles: frozenset[str] = frozenset()
    snmp_users: frozenset[str] = frozenset()
    agent_on: bool = False
    #: What the setup will fill into the agent's record (AGENT_PLACEHOLDERS).
    agent_fills: tuple[str, ...] = ()
    #: The networks of the interfaces, each with its zone.
    networks: tuple[tuple[ipaddress.IPv4Network, str], ...] = ()
    zones_without_snmp: tuple[str, ...] = ()
    #: (zone, address) that an exception rule lets use SNMP all the same.
    snmp_exceptions: frozenset[tuple[str, str]] = frozenset()
    has_wireless: bool = False
    has_vpn: bool = False
    hostname: str | None = None
    #: The account of an earlier setup can stay, and other rights go into its
    #: profile; and the addresses it may log in from, if the firewall names them.
    account_usable: bool = False
    account_addresses: tuple[str, ...] = ()

    def zone_of(self, address: str) -> str | None:
        """The zone ``address`` is in, if an interface tells."""
        return _zone_of(address, self.networks)

    def closed_zone(self, address: str) -> str | None:
        """The zone ``address`` is in, if SNMP is not allowed from there."""
        zone = self.zone_of(address)
        if zone not in self.zones_without_snmp or self._excepted(zone, address):
            return None
        return zone

    def zones_to_offer(self, address: str) -> tuple[str, ...]:
        """Where allowing SNMP may help, if nothing tells the zone of
        ``address``. Known, any other one would be wrong."""
        if self.zone_of(address) is not None or self._excepted(None, address):
            return ()
        return self.zones_without_snmp

    def _excepted(self, zone: str | None, address: str) -> bool:
        return any(
            allowed == address and zone in (None, source)
            for source, allowed in self.snmp_exceptions
        )


class SyslogPortError(Exception):
    """Home Assistant can't listen on the port. ``key``: the form's error."""

    def __init__(self, key: str) -> None:
        super().__init__(key)
        self.key = key


class SyslogPort(Protocol):
    """What the setup needs of the port (syslog_receiver.FirstLine)."""

    async def async_wait(self, seconds: float) -> bool: ...
    async def async_close(self) -> None: ...


@dataclass(frozen=True, slots=True)
class SyslogPlan:
    """A syslog server on the firewall that sends to Home Assistant (#125)."""

    transport: str
    port: int
    #: Its name on the firewall, as the preview showed it.
    name: str
    #: The server of an earlier setup: it goes once the new one is in use.
    replaces: str | None = None
    #: Or it stays, because it is just what is wanted; then nothing is written.
    keeps: bool = False
    #: Over TLS: the user's own certificate, else one is made; and the name its
    #: CA has on the firewall already, from an earlier setup.
    certificate: Mapping[str, Any] | None = field(default=None, repr=False)
    authority: str | None = None
    #: Add it again all the same: that it is there can't be asked, and a try
    #: that relied on it failed.
    adds_authority: bool = False


@dataclass(frozen=True, slots=True)
class SyslogServer:
    """What tells whether a syslog server on the firewall sends to us."""

    name: str
    address: str
    port: str
    secure: bool


def kept_server(
    plan: SyslogPlan, address: str, servers: Collection[SyslogServer]
) -> SyslogServer | None:
    """Our own server of an earlier setup, if it is just what is wanted.

    A second one would send every line twice, and its first line could not be
    told from this one's. Over TLS there is always a new one: the firewall
    connects when a server is saved, and otherwise only after up to 45 minutes,
    so the line that is waited for would not come from the old one.
    """
    if plan.transport != SYSLOG_UDP or plan.replaces is None:
        return None
    wanted = SyslogServer(plan.replaces, address, str(plan.port), secure=False)
    return next((server for server in servers if server == wanted), None)


@dataclass(frozen=True, slots=True)
class NetflowPlan:
    """A NetFlow server on the firewall that sends to Home Assistant (#125)."""

    #: As the preview showed it, or the one of an earlier setup that stays.
    server: NetflowServer
    #: It stays: nothing is written.
    keeps: bool = False
    #: The list as the preview showed it.
    seen: NetflowServers = ()


def plan_netflow(
    address: str, port: int, servers: NetflowServers, ours: str | None
) -> NetflowPlan:
    """``ours``: the label of the server of an earlier setup."""
    for server in servers:
        if server.label == ours and (server.address, server.port) == (address, str(port)):
            return NetflowPlan(server, keeps=True, seen=servers)
    name = free_name(SYSLOG_SERVER_NAME, {s.name.casefold() for s in servers}, "_")
    return NetflowPlan(NetflowServer(name, address, str(port)), seen=servers)


@dataclass(frozen=True, slots=True)
class Plan:
    """What to create: exactly what the user confirmed."""

    account: str
    profile: str
    #: The only IPv4 address the account can log in from. The SNMP user names
    #: it too, but SFOS does not enforce that for SNMPv3 (#108).
    address: str
    functions: frozenset[WriteFunction] = frozenset()
    snmp_user: str | None = None
    #: Zone in which an exception rule lets ``address`` use SNMP, or None for
    #: no rule. The zone itself stays closed (#325).
    snmp_zone: str | None = None
    syslog: SyslogPlan | None = None
    netflow: NetflowPlan | None = None
    #: The password of ``account`` if it is there already and stays: then only
    #: the rights in its profile change.
    password: str | None = field(default=None, repr=False)

    @property
    def keeps_account(self) -> bool:
        """The account stays; ``account`` and ``profile`` are on the firewall."""
        return self.password is not None


@dataclass(slots=True)
class Outcome:
    """What came out. The passwords go into the config entry, nowhere else."""

    password: str = field(repr=False)
    auth_password: str = field(repr=False)
    priv_password: str = field(repr=False)
    #: Areas the new account can't read although its profile was stored.
    missing: tuple[str, ...] = ()
    #: Records per object type the new account read.
    found: dict[str, int] = field(default_factory=dict)
    snmp_works: bool = False
    #: Why SNMP doesn't work, for the log and the dialog.
    snmp_error: str | None = None
    #: The firewall took everything: what is left is its answer.
    snmp_ready: bool = False
    #: The exception rule and its IP host, if they are ours.
    snmp_rule: str | None = None
    snmp_host: str | None = None
    #: What was filled into the agent's record. It stays there.
    agent_filled: tuple[str, ...] = ()
    #: What the syslog step made; the names only while it works.
    syslog_works: bool = False
    syslog_server: str | None = None
    syslog_ca: str | None = None
    syslog_certificate: dict[str, Any] | None = field(default=None, repr=False)
    #: Why it doesn't work: in words, and the form's error for the port.
    syslog_error: str | None = None
    syslog_port_error: str | None = None
    #: The same for NetFlow. "Works": the firewall has the server; whether
    #: NetFlow arrives depends on its rules, and a sensor tells.
    netflow_works: bool = False
    netflow_server: NetflowServer | None = None
    netflow_error: str | None = None
    netflow_port_error: str | None = None


# ── Passwords ─────────────────────────────────────────────────────────────────


def new_password() -> str:
    """32 characters with every kind the firewall's password rules can ask for.

    Rules: AdminSettings/PasswordComplexitySettings (length, letters, numbers,
    special characters). The special characters are ones SFOS accepted.
    """
    pools = (string.ascii_uppercase, string.ascii_lowercase, string.digits, "!#%+-_=")
    chars = [secrets.choice(pool) for pool in pools for _ in range(3)]
    chars += [secrets.choice("".join(pools)) for _ in range(32 - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def new_snmp_password() -> str:
    """20 letters and digits; other characters are not measured for SNMPv3."""
    letters = string.ascii_letters + string.digits
    return "".join(secrets.choice(letters) for _ in range(20))


# ── Reading records ───────────────────────────────────────────────────────────


def _is_on(value: str | None) -> bool:
    return (value or "").strip().lower() in ("true", "enable", "enabled", "on", "1")


def _names(records: Iterable[ET.Element]) -> frozenset[str]:
    """Every name in use, casefolded; users have a Username besides the Name,
    exception rules only a RuleName."""
    return frozenset(
        text.casefold()
        for record in records for tag in ("Name", "Username", "RuleName")
        if (text := (record.findtext(tag) or "").strip())
    )


def profile_tree(records: Iterable[ET.Element]) -> dict[str, tuple[str, ...]]:
    """PROFILE_TREE plus every area and item this firewall's own profiles name.

    WirelessProtection for example is in no documentation. The switches for a
    whole group (SetSystemProfile, SetVPNProfile …) stay out: sent as "None"
    they make the firewall store every item of the group as "None", whatever
    the item itself says.
    """
    values = {NONE, READ, WRITE}
    tree = dict(PROFILE_TREE)
    for record in records:
        for area in record:
            if area.tag == "Name":  # a profile may be called "Read-Only"
                continue
            items = [
                item.tag for item in area
                if (item.text or "").strip() in values
                and not (item.tag.startswith("Set") and item.tag.endswith("Profile"))
            ]
            if items or (area.text or "").strip() in values:
                tree[area.tag] = tuple(dict.fromkeys((*tree.get(area.tag, ()), *items)))
    return tree


def wanted_rights(functions: Collection[WriteFunction]) -> dict[Area, str]:
    """Area → access level for a profile that allows these functions."""
    return dict.fromkeys(READ_AREAS, READ) | {WRITE_AREA[f]: WRITE for f in functions}


def _stored_rights(record: ET.Element) -> dict[tuple[str, ...], str]:
    """Path → level of everything in a profile that is more than "None"."""
    stored = {}
    for area in record:
        if area.tag == "Name":
            continue
        for path, item in (((area.tag,), area), *(((area.tag, i.tag), i) for i in area)):
            if (level := (item.text or "").strip()) in (READ, WRITE):
                stored[path] = level
    return stored


def _rights_by_path(functions: Collection[WriteFunction]) -> dict[tuple[str, ...], str]:
    """``wanted_rights`` as ``_stored_rights`` reads them back."""
    return {area.path: level for area, level in wanted_rights(functions).items()}


def _named(records: Iterable[ET.Element], name: str) -> ET.Element | None:
    return next((r for r in records if (r.findtext("Name") or "").strip() == name), None)


def _account_state(
    users: Iterable[ET.Element], profiles: Iterable[ET.Element], account: str, profile: str
) -> tuple[bool, tuple[str, ...]]:
    """Whether our account can stay, and from where it may log in.

    Not if somebody gave it another profile, or gave ours to another account,
    whose rights would change too. <Profile> and <AdminAccessNodeList> are
    the fields the account is created with (createuser.j2); whether a <Get>
    has them is not measured, so a missing one says nothing.
    """
    users = list(users)
    user = _named(users, account)
    if user is None or _named(profiles, profile) is None:
        return False, ()
    if (user.findtext("Profile") or profile).strip() != profile or any(
        other is not user and (other.findtext("Profile") or "").strip() == profile
        for other in users
    ):
        return False, ()
    return True, tuple(
        text for item in user.findall("AdminAccessNodeList/IPAddress")
        if (text := (item.text or "").strip())
    )


def _policies(groups: Iterable[ET.Element]) -> dict[str, str]:
    """The group for the account, and the policies that belong to it.

    Their names depend on the language the firewall was set up in ("Open
    Group" / "Offene Gruppe"); the English ones answer 501 on a German one.
    An open group is preferred, any complete one works: a group has no effect
    on an administrator's rights.
    """
    found = []
    for record in groups:
        # The fields are one level down, in <GroupDetail> (API documentation
        # 21.0, "Add Groups / Edit Groups"). Looked for at any level, as the
        # measurements of #233 did on 22.0.1 MR-1 and 22.0.3.
        for group in record.iter():
            names = {
                "Group": (group.findtext("Name") or "").strip(),
                "SurfingQuotaPolicy": (group.findtext("SurfingQuotaPolicy") or "").strip(),
                "AccessTimePolicy": (group.findtext("AccessTimePolicy") or "").strip(),
            }
            if all(names.values()):
                found.append(names)
    for names in found:
        if names["Group"] in ("Open Group", "Offene Gruppe"):
            return names
    if found:
        return found[0]
    _LOGGER.warning(
        "The firewall named no user group with its policies; trying the English names"
    )
    return {
        "Group": "Open Group",
        "SurfingQuotaPolicy": "Unlimited Internet Access",
        "AccessTimePolicy": "Allowed all the time",
    }


def _networks(
    interfaces: Iterable[ET.Element],
) -> tuple[tuple[ipaddress.IPv4Network, str], ...]:
    """The network and the zone of each interface.

    Fields: <Interface> has IPAddress, Netmask and NetworkZone, <VLAN> has
    Zone instead (export of a firewall with SFOS 22.0.3).
    """
    found = []
    for item in interfaces:
        zone = (item.findtext("NetworkZone") or item.findtext("Zone") or "").strip()
        try:
            network = ipaddress.IPv4Network(
                f"{(item.findtext('IPAddress') or '').strip()}/"
                f"{(item.findtext('Netmask') or '').strip()}",
                strict=False,
            )
        except ValueError:
            continue
        if zone:
            found.append((network, zone))
    return tuple(found)


def _zone_of(
    address: str, networks: Iterable[tuple[ipaddress.IPv4Network, str]]
) -> str | None:
    """The zone of the smallest network that contains ``address``. None if Home
    Assistant sits behind another router."""
    try:
        own = ipaddress.IPv4Address(address)
    except ValueError:
        return None
    return max(
        ((network.prefixlen, zone) for network, zone in networks if own in network),
        default=(0, None), key=lambda found: found[0],
    )[1]


def _texts(record: ET.Element, path: str) -> list[str]:
    return [text for item in record.findall(path) if (text := (item.text or "").strip())]


def _snmp_exceptions(
    rules: Iterable[ET.Element], hosts: Iterable[ET.Element]
) -> frozenset[tuple[str, str]]:
    """(zone, address) that the exception rules let use SNMP.

    Only hosts with one address count, as ours has. Fields: see ``_rule_body``.
    """
    addresses = {
        (host.findtext("Name") or "").strip(): (host.findtext("IPAddress") or "").strip()
        for host in hosts if (host.findtext("HostType") or "").strip() == "IP"
    }
    return frozenset(
        ((rule.findtext("SourceZone") or "").strip(), address)
        for rule in rules
        if "SNMP" in _texts(rule, "Services/Service")
        and (rule.findtext("Action") or "").strip().lower() == "accept"
        for name in _texts(rule, "Hosts/Host") if (address := addresses.get(name))
    )


def _tag(tag: str, text: str) -> str:
    return f"<{tag}>{_xml_escape(text)}</{tag}>"


# ── The admin login ───────────────────────────────────────────────────────────


class SophosAdminClient(SophosClient):
    """The one-time admin login: what only the setup may do."""

    _netflow_expected: NetflowServers | None = None
    #: Ours from now on. It may well have the name of the one before.
    netflow_added: NetflowServer | None = None
    #: Called with the NetFlow servers a change has cost the user.
    on_netflow_lost: Callable[[list[str]], Awaitable[None]] | None = None

    async def get_many(
        self, *tags: str, slot_held: bool = False
    ) -> tuple[str, dict[str, list[ET.Element]]]:
        """(API version, records of each type), all in one request.

        Several types per <Get> are answered in one response. Unlike the polls
        this never takes an error for "none there": what is planned and
        removed depends on it.
        """
        root = await self._post(
            # write: the longer timeout. Several types take longer than one.
            self._request(f"<Get>{''.join(f'<{tag}/>' for tag in tags)}</Get>"),
            label=f"Get {', '.join(tags)}", slot_held=slot_held, write=True,
        )
        return root.get("APIVersion", ""), {tag: self._strict(root, tag) for tag in tags}

    @staticmethod
    def _strict(root: ET.Element, tag: str) -> list[ET.Element]:
        found = []
        if tag in _MUST_ANSWER and root.find(tag) is None:
            raise SophosAPIError(f"Reading {tag} failed: it is missing in the answer")
        for elem in root.findall(tag):
            if [child.tag for child in elem] != ["Status"]:
                found.append(elem)
                continue
            code = elem[0].get("code", "")
            if code == "599":
                raise SophosPermissionError(tag, code)
            if code not in _OK_READ_CODES and not code.startswith("2"):
                raise SophosAPIError(f"Reading {tag} failed (code {code}): {elem[0].text or ''}")
        return found

    async def exists(self, tag: str, name: str) -> bool:
        """Whether the firewall has an object of this type with this name."""
        if tag == XML_TAG_NETFLOW:
            return name in {server.label for server in await self.netflow_servers()}
        _, records = await self.get_many(tag)
        return name.casefold() in _names(records[tag])

    async def add(self, tag: str, name: str, body: str) -> None:
        """Add one object. An error is only believed after looking.

        SFOS has reported an error for a record it created all the same, so
        the caller must have checked before that the name was free.
        ``SophosWriteError``: it is not there. Any other error: unknown.
        """
        try:
            root = await self._post(
                self._request(f'<Set operation="add">{body}</Set>'),
                label=f"Add {tag}", write=True,
            )
            self._confirm(root, f"Add {tag}", f"{tag}/Status")
        except SophosCertificateError:
            raise  # nothing was sent
        except SophosConnectionError as err:
            # A connection cut off is no better than a timeout: the request
            # may have arrived.
            await self._read_back_after_timeout(f"Add {tag}", lambda: self.exists(tag, name), err)
        except SophosWriteError as err:
            if err.area is not None or err.code == "502" or not await self.exists(tag, name):
                raise
            _LOGGER.debug("%s was created although the firewall answered: %s", tag, err)

    async def add_authority(self, name: str, certificate: str) -> None:
        """Upload a CA certificate (PEM), so that the firewall trusts it.

        Fields: Sophos' Ansible collection, sfos_certificate_authority.py.
        Never read back: the firewall answers a <Get> for certificates with
        an archive instead of XML (measured; community.sophos.com, discussion
        136921). After a timeout it is therefore unknown whether it is there.
        """
        file_name = f"{name}.pem"
        root = await self._post(
            self._request(
                f'<Set operation="add"><{XML_TAG_CA}>{_tag("Name", name)}<Format>PEM</Format>'
                f"{_tag('CACertFile', file_name)}<Type>Uploaded</Type></{XML_TAG_CA}></Set>"
            ),
            label=f"Add {XML_TAG_CA}", write=True,
            attachment=(XML_TAG_CA, file_name, certificate.encode()),
        )
        self._confirm(root, f"Add {XML_TAG_CA}", f"{XML_TAG_CA}/Status")

    async def _remove_authority(self, name: str) -> None:
        """By name; the answer is all there is to go by (see add_authority)."""
        root = await self._post(
            self._request(f"<Remove><{XML_TAG_CA}>{_tag('Name', name)}</{XML_TAG_CA}></Remove>"),
            label=f"Remove {XML_TAG_CA}", write=True,
        )
        self._confirm(root, f"Remove {XML_TAG_CA}", f"{XML_TAG_CA}/Status")

    async def remove(self, tag: str, name: str) -> None:
        """Remove one object; only its absence afterwards counts."""
        if tag == XML_TAG_CA:
            await self._remove_authority(name)
            return
        if tag == XML_TAG_NETFLOW:
            await self._remove_netflow(name)
            return
        answer = ""
        for key in _KEYS.get(tag, ("Name",)):
            if not await self.exists(tag, name):
                return
            try:
                root = await self._post(
                    self._request(f"<Remove><{tag}>{_tag(key, name)}</{tag}></Remove>"),
                    label=f"Remove {tag}", write=True,
                )
            except SophosCertificateError:
                raise  # nothing was sent
            except SophosConnectionError as err:
                await self._read_back_after_timeout(
                    f"Remove {tag}", lambda: self._is_gone(tag, name), err
                )
                return
            status = root.find(f"{tag}/Status")
            answer = "" if status is None else f"{status.get('code')} {status.text or ''}"
        if await self.exists(tag, name):
            raise SophosWriteError(f"Remove {tag} failed: {answer}")

    async def netflow_servers(self, *, slot_held: bool = False) -> NetflowServers:
        """The NetFlow servers; an error unless the answer is beyond doubt."""
        for pause in (NETFLOW_ASK_AGAIN, 0):
            _, records = await self.get_many(XML_TAG_NETFLOW, slot_held=slot_held)
            found = records[XML_TAG_NETFLOW]
            if len(found) > 1:
                raise SophosAPIError("The firewall sent more than one NetFlow configuration")
            if found:
                return parse_netflow(found[0])
            # An empty list is an answer without the record (netflow_servers.py).
            # All others would be lost if that were a mistake: ask again, a
            # little later.
            await asyncio.sleep(pause)
        return ()

    async def change_netflow(
        self, change: Callable[[NetflowServers], NetflowServers],
        before: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        """Write the list that ``change`` makes of today's; nothing if it is the
        same. ``before`` runs right before the change is sent."""
        what = f"Set {XML_TAG_NETFLOW}"

        # One slot for all of it, as for the SNMP agent.
        async with self._semaphore:
            today = await self.netflow_servers(slot_held=True)
            wanted = change(today)
            if wanted == today:
                return

            async def applied() -> bool:
                return is_applied(await self.netflow_servers(slot_held=True), today, wanted)

            if before is not None:
                await before()
            self._netflow_expected = wanted
            failed: SophosError = SophosWriteError(
                "the firewall did not change its NetFlow servers", code="not_applied"
            )
            try:
                root = await self._post(
                    self._request(f'<Set operation="update">{netflow_body(wanted)}</Set>'),
                    label=what, slot_held=True, write=True,
                )
                self._confirm(root, what, f"{XML_TAG_NETFLOW}/Status")
            except SophosCertificateError:
                raise  # nothing was sent
            except SophosConnectionError as err:
                failed = err
            except SophosWriteError as err:  # believed only after looking, see add()
                failed, now = err, None
                with contextlib.suppress(SophosError):
                    now = await self.netflow_servers(slot_held=True)
                if now == today:
                    raise
            else:
                with contextlib.suppress(SophosError):
                    if await applied():
                        return
            # A list read while it is being changed may not be whole, so it is
            # looked at for a while. Never written once more.
            try:
                await self._read_back_after_timeout(what, applied, failed)
            except SophosError:
                try:
                    now = await self.netflow_servers(slot_held=True)
                except SophosError as err:
                    raise SophosAPIError(
                        "the list of NetFlow servers could not be read after the change, please "
                        "check it under Administration > NetFlow"
                    ) from err
                lost = [s.label for s in wanted if s in today and s not in now]
                if not lost:
                    raise
                _LOGGER.error("NetFlow servers missing on the firewall now: %s", ", ".join(lost))
                if self.on_netflow_lost is not None:
                    await self.on_netflow_lost(lost)
                raise NetflowLostError(lost, now) from failed

    def expect_netflow(self, servers: NetflowServers) -> None:
        """The list as the user saw it; nothing is removed from one that lacks
        a server of it."""
        self._netflow_expected = servers

    async def _remove_netflow(self, label: str) -> None:
        """Take our server out of the list, which must be whole for that.

        What a <Get> answers while the list is being changed was never
        measured, and an update takes 13 to 15 s. So where nobody has seen the
        list before, it is read twice, further apart than that.
        """
        expected, seen = self._netflow_expected, None
        if expected is None or label not in {
            server.label for server in await self.netflow_servers()
        }:
            seen = await self.netflow_servers()
            await asyncio.sleep(NETFLOW_STEADY_FOR)

        def change(servers: NetflowServers) -> NetflowServers:
            if seen is not None and set(seen) != set(servers):
                raise SophosAPIError("the list of NetFlow servers is being changed")
            others = without_server(servers, label)
            if gone := [
                server.label for server in expected or ()
                if server.label != label and server not in others
            ]:
                raise SophosAPIError(
                    f"the list on the firewall has changed, it lacks {', '.join(gone)}"
                )
            if others == servers and any(
                resembles(server, label) for server in servers if server != self.netflow_added
            ):
                raise SophosAPIError("our NetFlow server was changed by hand")
            return others

        try:
            await self.change_netflow(change)
        except NetflowLostError as err:  # reported; ours may be gone all the same
            if label in {server.label for server in err.now}:
                raise

    async def shows_up(self, tag: str, name: str) -> bool:
        """Whether an object is there or appears, after a lost answer (#46)."""
        if await self.exists(tag, name):
            return True
        try:
            await self._read_back_after_timeout(
                f"Add {tag}", lambda: self.exists(tag, name), SophosTimeoutError("not seen")
            )
        except SophosTimeoutError:
            return False
        return True

    async def _is_gone(self, tag: str, name: str) -> bool:
        return not await self.exists(tag, name)

    async def set_rights(
        self, name: str, functions: Collection[WriteFunction],
        before: Callable[[ET.Element], Awaitable[None]],
    ) -> bool:
        """Give the profile ``name`` the rights for ``functions``; whether that
        took a change. ``before`` gets the record of today right before it.

        For the account that uses the profile this counts from its next
        request on, for a right given and for one taken away (measured on
        SFOS 22.0.3, 30.12.2026; given also on 22.0.1 MR-1, #233).
        """
        wanted = _rights_by_path(functions)
        # One slot for all of it, as for the SNMP agent.
        async with self._semaphore:
            _, records = await self.get_many(XML_TAG_ADMIN_PROFILE, slot_held=True)
            today = _named(records[XML_TAG_ADMIN_PROFILE], name)
            if today is None:
                raise SophosAPIError(f"The admin profile {name} is no longer on the firewall")
            if _stored_rights(today) == wanted:
                return False
            await before(today)
            body = _profile_body(name, functions, profile_tree(records[XML_TAG_ADMIN_PROFILE]))
            await self._replace_profile(name, body, wanted)
            return True

    async def restore_profile(
        self, name: str, record: ET.Element, ours: Mapping[tuple[str, ...], str] | None
    ) -> Restored:
        """Write ``record`` back as it was read (measured on SFOS 22.0.3,
        30.12.2026: field for field as before).

        ``ours``: the rights that were stored instead, if that is known. With
        others in it by now somebody else changed the profile: it stays.
        """
        wanted = _stored_rights(record)
        async with self._semaphore:
            _, records = await self.get_many(XML_TAG_ADMIN_PROFILE, slot_held=True)
            now = _named(records[XML_TAG_ADMIN_PROFILE], name)
            if now is None or (rights := _stored_rights(now)) == wanted:
                return Restored.NOT_NEEDED
            if ours is not None and rights != ours:
                _LOGGER.warning("The rights in the profile were changed meanwhile; they stay")
                return Restored.CHANGED_BY_OTHERS
            record = copy.deepcopy(record)
            for status in record.findall("Status"):  # part of an answer
                record.remove(status)
            await self._replace_profile(name, ET.tostring(record, encoding="unicode"), wanted)
            return Restored.WRITTEN

    async def _replace_profile(
        self, name: str, body: str, wanted: Mapping[tuple[str, ...], str]
    ) -> None:
        """Send the whole profile and read it back; the caller has the slot."""
        what = f"Set {XML_TAG_ADMIN_PROFILE}"

        async def stored() -> dict[tuple[str, ...], str]:
            _, records = await self.get_many(XML_TAG_ADMIN_PROFILE, slot_held=True)
            record = _named(records[XML_TAG_ADMIN_PROFILE], name)
            return {} if record is None else _stored_rights(record)

        async def applied() -> bool:
            return await stored() == wanted

        try:
            root = await self._post(
                self._request(f'<Set operation="update">{body}</Set>'),
                label=what, slot_held=True, write=True,
            )
        except SophosCertificateError:
            raise  # nothing was sent
        except SophosConnectionError as err:
            await self._read_back_after_timeout(what, applied, err)
            return
        self._confirm(root, what, f"{XML_TAG_ADMIN_PROFILE}/Status")
        if (now := await stored()) != wanted:
            raise ProfileNotStoredError(
                f"The firewall stored other rights than sent: {sorted(now.items())}"
            )

    async def check_rule(self, name: str, zone: str, host: str) -> None:
        """Raise unless the exception rule allows SNMP for this host alone."""
        _, records = await self.get_many(XML_TAG_ACCESS_RULE)
        for rule in records[XML_TAG_ACCESS_RULE]:
            if (rule.findtext("RuleName") or "").strip() == name:
                stored = (
                    _texts(rule, "SourceZone"), _texts(rule, "Hosts/Host"),
                    _texts(rule, "Services/Service"),
                )
                if stored == ([zone], [host], ["SNMP"]):
                    return
                raise RuleNotStoredError(
                    f"The firewall stored another exception rule than sent: {stored}"
                )
        raise RuleNotStoredError("The exception rule is not there after creating it")

    async def snmp_agent_on(self) -> bool:
        """Whether the SNMP agent is switched on."""
        return _is_on(self._agent_switch(await self._agent()).text)

    async def switch_snmp_agent(
        self, on: bool, before: Callable[[tuple[str, ...]], Awaitable[None]] | None = None
    ) -> None:
        """Switch the agent; ``before`` runs right before the change is sent,
        with the fields that get a placeholder.

        The record has one instance and goes back whole. Everything else stays
        as it is, except that mandatory fields that are empty are filled in
        (AGENT_PLACEHOLDERS). They stay when the agent goes off again: the
        firewall refuses empty ones.
        """
        async def switched() -> bool:
            return _is_on(self._agent_switch(await self._agent(slot_held=True)).text) is on

        # One slot for all of it: an edit made between our read and our write
        # would be lost, the record goes back whole.
        async with self._semaphore:
            record = await self._agent(slot_held=True)
            for status in record.findall("Status"):
                record.remove(status)
            switch = self._agent_switch(record)
            words = ("true", "false") if switch.tag == "EnableAgent" else ("Enable", "Disable")
            switch.text = words[0 if on else 1]
            empty = _empty_agent_fields(record)
            for name in empty:
                child = record.find(name)
                if child is None:
                    child = ET.SubElement(record, name)
                child.text = AGENT_PLACEHOLDERS[name]
            body = ET.tostring(record, encoding="unicode")
            if before is not None:
                await before(empty)
            try:
                root = await self._post(
                    self._request(f'<Set operation="update">{body}</Set>'),
                    label=f"Set {XML_TAG_SNMP_AGENT}", slot_held=True, write=True,
                )
            except SophosCertificateError:
                raise  # nothing was sent
            except SophosConnectionError as err:
                await self._read_back_after_timeout(f"Set {XML_TAG_SNMP_AGENT}", switched, err)
                return
            self._confirm(root, f"Set {XML_TAG_SNMP_AGENT}", f"{XML_TAG_SNMP_AGENT}/Status")
            if not await switched():
                raise SophosWriteError("The SNMP agent did not switch", code="not_applied")

    @staticmethod
    def _agent_switch(record: ET.Element) -> ET.Element:
        """EnableAgent on SFOS 22, Configuration before (changelog of Sophos'
        Ansible collection, the older one is not measured)."""
        for name in ("EnableAgent", "Configuration"):
            if (switch := record.find(name)) is not None:
                return switch
        raise SophosAPIError("The SNMP agent's record has no switch")

    async def _agent(self, *, slot_held: bool = False) -> ET.Element:
        _, records = await self.get_many(XML_TAG_SNMP_AGENT, slot_held=slot_held)
        if not records[XML_TAG_SNMP_AGENT]:
            raise SophosAPIError("The firewall sent no SNMP agent configuration")
        return copy.deepcopy(records[XML_TAG_SNMP_AGENT][0])


def _empty_agent_fields(record: ET.Element) -> tuple[str, ...]:
    return tuple(
        name for name in AGENT_PLACEHOLDERS if not (record.findtext(name) or "").strip()
    )


async def survey(
    client: SophosAdminClient, address: str | None, ours: tuple[str, str] | None = None
) -> Survey:
    """Look at what is there, with the admin login. Reads only.

    ``address``: Home Assistant's own IPv4 address, to find its zone.
    ``ours``: account and profile of an earlier setup.
    """
    tags = (
        XML_TAG_USER, XML_TAG_ADMIN_PROFILE, XML_TAG_SNMP_USER, XML_TAG_SNMP_AGENT,
        XML_TAG_ZONE, XML_TAG_INTERFACE, XML_TAG_VLAN, XML_TAG_WIRELESS_NETWORKS,
    )
    try:
        # Alone first: a restricted account is refused here with 599, and the
        # rest would only cost time.
        _, users = await client.get_many(XML_TAG_USER)
        _, records = await client.get_many(*tags[1:])
    except SophosPermissionError:
        return Survey(restricted=True, hostname=await _hostname(client))
    zones = records[XML_TAG_ZONE]
    agent = next(iter(records[XML_TAG_SNMP_AGENT]), None)
    usable, addresses = (False, ()) if ours is None else _account_state(
        users[XML_TAG_USER], records[XML_TAG_ADMIN_PROFILE], *ours
    )
    agent_on = agent is not None and _is_on(
        agent.findtext("EnableAgent") or agent.findtext("Configuration")
    )
    networks = _networks((*records[XML_TAG_INTERFACE], *records[XML_TAG_VLAN]))
    closed = tuple(
        name for zone in zones
        if (name := (zone.findtext("Name") or "").strip())
        and not _is_on(zone.findtext("ApplianceAccess/OtherServices/SNMP"))
        # Never offered: SNMP towards the internet. <Type> as in Sophos'
        # API documentation, "Zone".
        and (zone.findtext("Type") or "").strip().upper() != "WAN"
        and name.casefold() not in ZONES_WITHOUT_HOSTS
    )
    return Survey(
        account_usable=usable,
        account_addresses=addresses,
        restricted=False,
        accounts=_names(users[XML_TAG_USER]),
        profiles=_names(records[XML_TAG_ADMIN_PROFILE]),
        snmp_users=_names(records[XML_TAG_SNMP_USER]),
        agent_on=agent_on,
        # Only together with the switch: a running agent is left alone.
        agent_fills=() if agent is None or agent_on else _empty_agent_fields(agent),
        networks=networks,
        zones_without_snmp=closed,
        # One more request, only where a rule can matter.
        snmp_exceptions=(
            await _find_exceptions(client)
            if closed and _zone_of(address or "", networks) in (None, *closed) else frozenset()
        ),
        has_wireless=bool(records[XML_TAG_WIRELESS_NETWORKS]),
        has_vpn=await _has_vpn(client),
        hostname=await _hostname(client),
    )


async def syslog_servers(client: SophosAdminClient) -> tuple[SyslogServer, ...]:
    """The syslog servers on the firewall."""
    _, records = await client.get_many(XML_TAG_SYSLOG_SERVER)
    return tuple(
        SyslogServer(
            (record.findtext("Name") or "").strip(),
            (record.findtext("ServerAddress") or "").strip(),
            (record.findtext("Port") or "").strip(),
            _is_on(record.findtext("EnableSecureConnection")),
        )
        for record in records[XML_TAG_SYSLOG_SERVER]
    )


def syslog_server_name(servers: Collection[SyslogServer]) -> str:
    """A name none of them has."""
    return free_name(SYSLOG_SERVER_NAME, {s.name.casefold() for s in servers}, "_")


async def zone_without_snmp(
    client: SophosAdminClient, address: str | None, *, had_rule: bool = False
) -> str | None:
    """The zone Home Assistant is in, if it does not allow SNMP; else None.

    ``had_rule``: the setup made an exception rule. Only an answer without it
    says that it is gone; if the rules can't be read, this raises.
    """
    _, records = await client.get_many(XML_TAG_ZONE, XML_TAG_INTERFACE, XML_TAG_VLAN)
    name = _zone_of(
        address or "", _networks((*records[XML_TAG_INTERFACE], *records[XML_TAG_VLAN]))
    )
    for zone in records[XML_TAG_ZONE]:
        if (zone.findtext("Name") or "").strip() == name:
            if _is_on(zone.findtext("ApplianceAccess/OtherServices/SNMP")):
                return None
            found = await (_read_exceptions if had_rule else _find_exceptions)(client)
            return None if (name, address) in found else name
    return None


async def _find_exceptions(client: SophosAdminClient) -> frozenset[tuple[str, str]]:
    """Who may use SNMP in a closed zone.

    On its own and forgiving: without an answer the user is asked about a rule
    that may not be needed, and writing it says what is wrong.
    """
    try:
        return await _read_exceptions(client)
    except SophosAPIError as err:
        _LOGGER.debug("Could not look at the exception rules: %s", err)
        return frozenset()


async def _read_exceptions(client: SophosAdminClient) -> frozenset[tuple[str, str]]:
    _, records = await client.get_many(XML_TAG_ACCESS_RULE, XML_TAG_IP_HOST)
    return _snmp_exceptions(records[XML_TAG_ACCESS_RULE], records[XML_TAG_IP_HOST])


async def _has_vpn(client: SophosAdminClient) -> bool:
    """Whether there are IPsec connections; only preselects a tick.

    On its own and forgiving: reading this type is documented by Sophos but
    not measured.
    """
    try:
        _, records = await client.get_many(XML_TAG_IPSEC_ACTION)
    except SophosAPIError as err:
        _LOGGER.debug("Could not look for IPsec connections: %s", err)
        return False
    return bool(records[XML_TAG_IPSEC_ACTION])


async def _hostname(client: SophosAdminClient) -> str | None:
    """The firewall's name, which the new account may not read later (#151).

    It takes up to 50 s on SFOS 22.0.3 and is not worth failing for.
    """
    try:
        _, records = await client.get_many(XML_TAG_ADMIN)
    except SophosError as err:
        _LOGGER.debug("Could not read the firewall's name: %s", err)
        return None
    for record in records[XML_TAG_ADMIN]:
        if name := (record.findtext("HostnameSettings/HostName") or "").strip():
            return name
    return None


# ── The work ──────────────────────────────────────────────────────────────────


def _profile_body(
    name: str, functions: Collection[WriteFunction], tree: Mapping[str, tuple[str, ...]]
) -> str:
    """The whole profile; every area not needed is sent as "None"."""
    levels = {area.path: level for area, level in wanted_rights(functions).items()}
    parts = []
    whole = dict(tree)
    for path in levels:  # an item this firewall's own profiles don't name
        whole[path[0]] = tuple(dict.fromkeys((*whole.get(path[0], ()), *path[1:])))
    for area, items in whole.items():
        if items:
            inner = "".join(_tag(item, levels.get((area, item), NONE)) for item in items)
            parts.append(f"<{area}>{inner}</{area}>")
        else:
            parts.append(_tag(area, levels.get((area,), NONE)))
    return (
        f"<{XML_TAG_ADMIN_PROFILE}>{_tag('Name', name)}{''.join(parts)}"
        f"</{XML_TAG_ADMIN_PROFILE}>"
    )


def _user_body(plan: Plan, password: str, policies: Mapping[str, str]) -> str:
    """The account, with every field Sophos' SDK sends (createuser.j2).

    The web admin demands an e-mail address; .invalid (RFC 2606) never
    reaches anybody. AdminAccessNodeList restricts the login to one address.
    """
    return (
        f'<{XML_TAG_USER} transactionid="">'
        f"{_tag('Username', plan.account)}{_tag('Name', plan.account)}"
        "<Description>Created by Home Assistant</Description>"
        f"{_tag('Password', password)}<UserType>Administrator</UserType>"
        f"{_tag('Profile', plan.profile)}{_tag('Group', policies['Group'])}"
        "<EmailList><EmailID>homeassistant@example.invalid</EmailID></EmailList>"
        f"{_tag('AccessTimePolicy', policies['AccessTimePolicy'])}"
        "<DataTransferPolicy/><QoSPolicy/>"
        "<SSLVPNPolicy>No Policy Applied</SSLVPNPolicy><SSLVPNIPv4Address/><SSLVPNIPv6Address/>"
        "<ClientlessPolicy>No Policy Applied</ClientlessPolicy>"
        "<L2TP>Disable</L2TP><PPTP>Disable</PPTP><CISCO>Disable</CISCO>"
        "<MACBinding>Disable</MACBinding><LoginRestriction>UserGroupNode</LoginRestriction>"
        "<IsEncryptCert>Disable</IsEncryptCert>"
        "<SimultaneousLoginsGlobal>Disable</SimultaneousLoginsGlobal>"
        f"{_tag('SurfingQuotaPolicy', policies['SurfingQuotaPolicy'])}"
        "<QuarantineDigest>Disable</QuarantineDigest>"
        "<ScheduleForApplianceAccess>All The Time</ScheduleForApplianceAccess>"
        "<LoginRestrictionForAppliance>SelectedNodes</LoginRestrictionForAppliance>"
        f"<AdminAccessNodeList>{_tag('IPAddress', plan.address)}</AdminAccessNodeList>"
        f"</{XML_TAG_USER}>"
    )


def _snmp_body(name: str, address: str, outcome: Outcome, major: int) -> str:
    """The SNMPv3 user: SHA256 and AES.

    ``address`` goes into the authorized hosts, a mandatory field. It does
    not protect: SFOS answers an SNMPv3 user from other hosts too (#108).

    Up to SFOS 21 the fields are named differently (Ansible collection, not
    measured).
    """
    secrets_ = (  # 1 = AES, 2 = SHA256
        f"<EncryptionAlgorithm>1</EncryptionAlgorithm>"
        f"{_tag('EncryptionPassword', outcome.priv_password)}"
        f"<AuthenticationAlgorithm>2</AuthenticationAlgorithm>"
        f"{_tag('AuthenticationPassword', outcome.auth_password)}"
    )
    if major < 22:
        fields = (
            f"{_tag('Username', name)}<AcceptQueries>Enable</AcceptQueries>"
            f"<SendTraps>Disable</SendTraps>{_tag('AuthorizedHosts', address)}"
        )
    else:
        fields = (
            f"{_tag('Username', name)}{_tag('Name', name)}"
            "<AcceptQueries>true</AcceptQueries><SendTraps>false</SendTraps>"
            f"{_tag('AuthorizedHostsIpv4', address)}<AuthorizedHostsIpv6></AuthorizedHostsIpv6>"
        )
    return f"<{XML_TAG_SNMP_USER}>{fields}{secrets_}</{XML_TAG_SNMP_USER}>"


def _host_body(name: str, address: str) -> str:
    """An IP host (API documentation 22.0, "IP Host")."""
    return (
        f"<{XML_TAG_IP_HOST}>{_tag('Name', name)}<IPFamily>IPv4</IPFamily>"
        f"<HostType>IP</HostType>{_tag('IPAddress', address)}</{XML_TAG_IP_HOST}>"
    )


def _rule_body(name: str, zone: str, host: str) -> str:
    """A local service ACL exception rule: SNMP for one host in one zone.

    Fields: API documentation 22.0, "Admin Service Access"; Position: Sophos'
    Ansible collection, sfos_service_acl_exception.py. Measured on SFOS 22.0.3
    (#325): it works while the zone is closed, but only with the zone (without:
    500) and with an IP host by name (a plain address: 501).
    """
    return (
        f"<{XML_TAG_ACCESS_RULE}>{_tag('RuleName', name)}"
        "<Description>Created by Home Assistant</Description><Position>bottom</Position>"
        f"<IPFamily>IPv4</IPFamily>{_tag('SourceZone', zone)}<Hosts>{_tag('Host', host)}</Hosts>"
        "<Services><Service>SNMP</Service></Services><Action>accept</Action>"
        f"</{XML_TAG_ACCESS_RULE}>"
    )


def _syslog_body(name: str, address: str, plan: SyslogPlan) -> str:
    """A syslog server that gets the admin events and nothing else.

    Fields: API documentation, SFOS 22.0, "SyslogServers". Format 3 is the
    standard syslog protocol (Sophos' Ansible collection, sfos_syslog.py). Log
    types left out of the request are switched off: the firewall stores them
    as "Disable" (measured with four types in the request, SFOS 22.0.3).
    """
    secure = "Enable" if plan.transport == SYSLOG_TLS else "Disable"
    return (
        f"<{XML_TAG_SYSLOG_SERVER}>{_tag('Name', name)}{_tag('ServerAddress', address)}"
        f"<Port>{plan.port}</Port><EnableSecureConnection>{secure}</EnableSecureConnection>"
        "<Facility>DAEMON</Facility><SeverityLevel>Information</SeverityLevel><Format>3</Format>"
        "<LogSettings><Events><AdminEvents>Enable</AdminEvents></Events></LogSettings>"
        f"</{XML_TAG_SYSLOG_SERVER}>"
    )


class Provisioner:
    """Creates what ``plan`` says, in steps a dialog can show one by one.

    Call ``create_account`` and ``check_account``, or ``set_rights`` if the
    account stays, and, with SNMP, ``set_up_snmp`` in this order. If one raises,
    or the user gives up, call ``undo``.
    A failure of ``set_up_snmp`` is no exception: the account is good without
    it, the reason is in ``outcome.snmp_error`` and the step can be repeated.
    """

    def __init__(
        self,
        admin: SophosAdminClient,
        plan: Plan,
        *,
        login: Callable[[str, str], SophosClient],
        ask_snmp: Callable[[str, str, str], Awaitable[object]],
        open_syslog: Callable[
            [SyslogPlan], Awaitable[tuple[SyslogPort, dict[str, Any] | None]]
        ] | None = None,
        test_netflow: Callable[[int], Awaitable[str | None]] | None = None,
        note: Callable[[Objects], Awaitable[None]] | None = None,
        note_rights: Callable[[bool], Awaitable[None]] | None = None,
    ) -> None:
        """``login``: a client for the new account. ``ask_snmp``: one query
        with (user, authentication password, privacy password); it raises
        when the agent doesn't answer. ``open_syslog``: listens on the port and
        returns it with the certificate it shows over TLS; it raises
        SyslogPortError. ``test_netflow`` returns the form's error for a port
        that can't be opened. ``note`` gets everything that may be on the firewall
        because of us, before each change and after undoing. ``note_rights``
        gets True before the rights of an account that stays are changed, and
        False once they are as before."""
        self._admin = admin
        self.plan = plan
        self._login = login
        self._ask_snmp = ask_snmp
        self._open_syslog = open_syslog
        self._test_netflow = test_netflow
        #: Open from the syslog step on, until the entry listens itself: over
        #: TLS the firewall would come back only after 45 minutes.
        self.syslog_port: SyslogPort | None = None
        self.outcome = Outcome(
            plan.password or new_password(), new_snmp_password(), new_snmp_password()
        )
        self._note = note
        self._note_rights = note_rights
        #: The profile as it was, once its rights may be others; and whether
        #: the firewall confirmed the new ones.
        self._old_profile: ET.Element | None = None
        self._rights_stored = False
        #: They were sent, and nobody has seen them there yet.
        self._rights_unseen = False
        #: (type, name) that may exist on the firewall because of us.
        self.created: Objects = []
        #: Why the firewall did not take the user's own CA.
        self._refused_authority: str | None = None
        #: Those of them nobody has seen there yet: the answer got lost.
        self._unseen: set[tuple[str, str]] = set()
        self._agent_switched = False
        #: The zone the exception rule was made for.
        self._rule_for: str | None = None

    def allow_in(self, zone: str) -> None:
        """An exception rule there for the next ``set_up_snmp``, as the user says."""
        self.plan = replace(self.plan, snmp_zone=zone)

    def change_syslog(self, syslog: SyslogPlan | None) -> None:
        """Other settings for the next ``set_up_syslog``, or none at all."""
        self.plan = replace(self.plan, syslog=syslog)

    def change_netflow(self, netflow: NetflowPlan | None) -> None:
        """The same for the next ``set_up_netflow``."""
        self.plan = replace(self.plan, netflow=netflow)

    async def create_account(self) -> None:
        """Add the profile, read it back, add the account."""
        plan = self.plan
        _, records = await self._admin.get_many(
            XML_TAG_ADMIN_PROFILE, XML_TAG_USER, XML_TAG_USER_GROUP
        )
        for tag, name in ((XML_TAG_ADMIN_PROFILE, plan.profile), (XML_TAG_USER, plan.account)):
            if name.casefold() in _names(records[tag]):
                raise NameTakenError(name)
        tree = profile_tree(records[XML_TAG_ADMIN_PROFILE])
        await self._add(
            XML_TAG_ADMIN_PROFILE, plan.profile, _profile_body(plan.profile, plan.functions, tree)
        )
        await _check_profile(self._admin, plan.profile, plan.functions)
        await self._add(
            XML_TAG_USER, plan.account,
            _user_body(plan, self.outcome.password, _policies(records[XML_TAG_USER_GROUP])),
        )
        await _check_address(self._admin, plan.account)

    @property
    def rights_changed(self) -> bool:
        """The profile of the account that stays may have other rights."""
        return self._old_profile is not None

    async def set_rights(self) -> None:
        """Change what the account that stays may do, then try it."""
        async def before(today: ET.Element) -> None:
            if self._note_rights is not None:
                await self._note_rights(True)  # not written down: not sent either
            self._old_profile, self._rights_unseen = today, True

        try:
            await self._admin.set_rights(self.plan.profile, self.plan.functions, before)
        except SophosError as err:
            # An answer, or nothing was sent. Without one, or cut off, the
            # firewall may still carry it out.
            if not isinstance(err, SophosConnectionError) or isinstance(err, SophosCertificateError):
                self._rights_unseen = False
            raise
        self._rights_stored, self._rights_unseen = True, False
        if self.rights_changed:  # else it is as it was, and in use
            await self.check_account()

    async def _restore_rights(self) -> None:
        if self._old_profile is None:
            return
        try:
            restored = await self._admin.restore_profile(
                self.plan.profile, self._old_profile,
                _rights_by_path(self.plan.functions) if self._rights_stored else None,
            )
        except Exception as err:  # noqa: BLE001  (a notice names it)
            _LOGGER.warning("Could not give the account its old rights back: %s", err)
            return
        if restored is Restored.CHANGED_BY_OTHERS:
            return  # the notice stays: they are not the ones chosen here
        if restored is Restored.NOT_NEEDED and self._rights_unseen:
            # The old rights are there, but the firewall may still carry out
            # the write it never answered (#46): the notice stays too.
            _LOGGER.warning("The firewall never confirmed the new rights; they may come later")
            return
        self._old_profile = None
        if self._note_rights is not None:
            await self._note_rights(False)

    async def check_account(self) -> None:
        """Log in with the account and read every type the polls need."""
        client = self._login(self.plan.account, self.outcome.password)
        for attempt in range(1, LOGIN_ATTEMPTS + 1):
            try:
                await client.test_connection()
                break
            except SophosAuthError as err:
                if attempt == LOGIN_ATTEMPTS:
                    raise AccountLoginError(str(err)) from err
                await asyncio.sleep(LOGIN_RETRY_AFTER)
        self.outcome.found, self.outcome.missing = await client.check_rights()

    async def set_up_snmp(self) -> None:
        """Add the SNMPv3 user, switch the agent on, let this address through,
        then ask the agent.

        May be repeated, also with another zone: the rule for the one before
        is removed first.
        """
        if self.plan.snmp_user is None:
            return
        self.outcome.snmp_error = None
        self.outcome.snmp_works = self.outcome.snmp_ready = False
        try:
            name = await self._snmp_user()
            # Noted before it is sent, and only when it was off: undo must
            # neither forget a write whose answer got lost nor switch off what
            # was on before.
            if not await self._admin.snmp_agent_on():
                await self._switch_agent_on()
            if self.plan.snmp_zone is not None:
                await self._allow_address(self.plan.snmp_zone, self.plan.address)
            self.outcome.snmp_ready = True
        except SophosError as err:
            _LOGGER.warning("SNMP could not be set up on the firewall: %s", err)
            self.outcome.snmp_error = str(err)
            return
        await self._wait_for_snmp(name)

    async def _snmp_user(self) -> str:
        """The name of our SNMP user, created if it isn't there yet.

        A name somebody else took since the preview is left alone; ours gets
        the next free one.
        """
        assert self.plan.snmp_user is not None
        ours = (XML_TAG_SNMP_USER, self.plan.snmp_user)
        version, records = await self._admin.get_many(XML_TAG_SNMP_USER)
        taken = _names(records[XML_TAG_SNMP_USER])
        if ours in self.created and ours[1].casefold() in taken:
            self._unseen.discard(ours)
            return ours[1]
        major = re.match(r"\d{2}", version)
        name = await self._add_free(
            XML_TAG_SNMP_USER, self.plan.snmp_user, "-", taken,
            lambda name: _snmp_body(
                name, self.plan.address, self.outcome, int(major.group()) if major else 22
            ),
        )
        self.plan = replace(self.plan, snmp_user=name)
        return name

    async def _add_free(
        self, tag: str, wanted: str, separator: str, taken: frozenset[str],
        body: Callable[[str], str],
    ) -> str:
        """Add an object under the first free name; returns the name."""
        # One that may still show up keeps its name.
        taken |= {name.casefold() for other, name in self.created if other == tag}
        for attempt in range(1, NAME_ATTEMPTS + 1):
            name = free_name(wanted, taken, separator)
            try:
                await self._add(tag, name, body(name))
            except NameTakenError:
                if attempt == NAME_ATTEMPTS:
                    raise  # the firewall says so whatever the name is
                taken |= {name.casefold()}
                continue
            break
        return name

    async def _allow_address(self, zone: str, address: str) -> None:
        """Let this address use SNMP in a closed zone, and nobody else.

        Not by opening the zone: that counts for every device in it (#325).
        """
        if self._rule_for not in (None, zone):
            await self._remove_access()
        _, records = await self._admin.get_many(
            XML_TAG_ZONE, XML_TAG_ACCESS_RULE, XML_TAG_IP_HOST, XML_TAG_MAC_HOST
        )
        rules, hosts = records[XML_TAG_ACCESS_RULE], records[XML_TAG_IP_HOST]
        if any(
            (record.findtext("Name") or "").strip() == zone
            and _is_on(record.findtext("ApplianceAccess/OtherServices/SNMP"))
            for record in records[XML_TAG_ZONE]
        ) or (zone, address) in _snmp_exceptions(rules, hosts):
            if self._rule_for is not None:  # an answer got lost, the rule did not
                self.outcome.snmp_rule = self._made(XML_TAG_ACCESS_RULE)
                self.outcome.snmp_host = self._made(XML_TAG_IP_HOST)
            return
        host = None if self._rule_for is None else self._made(XML_TAG_IP_HOST)
        self._rule_for = zone
        if host is None or host.casefold() not in _names(hosts):
            # IP and MAC hosts share their names (#52).
            host = await self._add_free(
                XML_TAG_IP_HOST, SNMP_HOST_NAME, " ",
                _names(hosts) | _names(records[XML_TAG_MAC_HOST]),
                lambda name: _host_body(name, address),
            )
        self.outcome.snmp_host = host
        rule = self.outcome.snmp_rule = await self._add_free(
            XML_TAG_ACCESS_RULE, SNMP_RULE_NAME, " ", _names(rules),
            lambda name: _rule_body(name, zone, host),
        )
        try:
            await self._admin.check_rule(rule, zone, host)
        except RuleNotStoredError:
            await self._remove_access()  # it may let others in
            raise

    def _made(self, tag: str) -> str | None:
        """The object of this type that was created last."""
        return next((name for other, name in reversed(self.created) if other == tag), None)

    async def _remove_access(self) -> None:
        """Remove the exception rule and its host; what can't be stays noted."""
        await self._remove_created(_SNMP_ACCESS)
        self._rule_for = self.outcome.snmp_rule = self.outcome.snmp_host = None

    async def _switch_agent_on(self) -> None:
        async def note(filled: tuple[str, ...]) -> None:
            def forget() -> None:
                self._agent_switched = False
                self.outcome.agent_filled = ()

            self._agent_switched = True
            self.outcome.agent_filled = filled
            await self._save_new(forget)

        try:
            await self._admin.switch_snmp_agent(True, note)
        except SophosWriteError:
            # Refused, so it isn't ours if someone switches it on by hand.
            self._agent_switched = await self._admin.snmp_agent_on()
            if not self._agent_switched:
                self.outcome.agent_filled = ()
            raise

    async def take_back_snmp(self) -> None:
        """Go on without SNMP: nothing of it stays. The account does."""
        await self._remove_access()
        await self._remove_created((XML_TAG_SNMP_USER,))
        await self._switch_back()
        await self._save()
        self.plan = replace(self.plan, snmp_user=None, snmp_zone=None)

    async def _wait_for_snmp(self, name: str) -> None:
        deadline = asyncio.get_running_loop().time() + SNMP_ANSWER_WITHIN
        while True:
            try:
                await self._ask_snmp(name, self.outcome.auth_password, self.outcome.priv_password)
            except Exception as err:  # noqa: BLE001  (whatever the SNMP client raises)
                if asyncio.get_running_loop().time() >= deadline:
                    _LOGGER.warning("The new SNMPv3 user gets no answer: %s", err)
                    self.outcome.snmp_error = str(err) or type(err).__name__
                    return
                await asyncio.sleep(SNMP_RETRY_EVERY)
            else:
                self.outcome.snmp_works = True
                return

    async def set_up_syslog(self) -> None:
        """Listen, add the syslog server and wait for its first line.

        No exception for a failure: the account is good without it. Whatever
        this step made is taken back at once then, because a server that sends
        to nobody is of no use; the reason is in ``outcome``.
        """
        plan, outcome = self.plan.syslog, self.outcome
        if plan is None or self._open_syslog is None:
            return
        outcome.syslog_works = False
        outcome.syslog_error = outcome.syslog_port_error = None
        await self.close_syslog_port()
        # What an earlier try could not take back, or was unsure about.
        await self._remove_created((XML_TAG_SYSLOG_SERVER, XML_TAG_CA))
        try:
            self.syslog_port, certificate = await self._open_syslog(plan)
        except SyslogPortError as err:
            outcome.syslog_port_error = err.key
            return
        try:
            await self._add_syslog_server(plan, certificate)
            outcome.syslog_works = await self._wait_for_line(self.syslog_port)
            if not outcome.syslog_works:
                outcome.syslog_error = "no line arrived" + (
                    f"; certificate authority refused: {self._refused_authority}"
                    if self._refused_authority else ""
                )
        except SophosError as err:
            _LOGGER.warning("Syslog could not be set up on the firewall: %s", err)
            outcome.syslog_error = str(err)
        if not outcome.syslog_works:
            await self._remove_created((XML_TAG_SYSLOG_SERVER, XML_TAG_CA))
            await self.close_syslog_port()
            outcome.syslog_server = outcome.syslog_ca = outcome.syslog_certificate = None

    async def _add_syslog_server(
        self, plan: SyslogPlan, certificate: dict[str, Any] | None
    ) -> None:
        outcome = self.outcome
        servers = await syslog_servers(self._admin)
        if (kept := kept_server(plan, self.plan.address, servers)) is not None:
            # The line that has to come is this one's.
            outcome.syslog_server = kept.name
            return
        if plan.keeps:
            raise SophosAPIError(
                f"the syslog server {plan.replaces!r} on the firewall is not as it was"
            )
        for server in servers:
            if server.name != plan.replaces and (server.address, server.port) == (
                self.plan.address, str(plan.port)
            ):
                # Two would send every line twice, and its first line would
                # be taken for one of ours.
                raise SophosAPIError(
                    f"the syslog server {server.name!r} on the firewall already sends to "
                    f"{self.plan.address}, port {plan.port}"
                )
        if plan.name.casefold() in {server.name.casefold() for server in servers}:
            # Only what the user saw is written; another try shows another name.
            raise SophosAPIError(f"the firewall has a syslog server {plan.name!r} by now")
        if certificate is not None:
            # First, or the firewall would refuse Home Assistant's certificate
            # and try again only 45 minutes later.
            outcome.syslog_certificate, self._refused_authority = certificate, None
            outcome.syslog_ca = plan.authority
            if plan.authority is None or plan.adds_authority:
                # Refused: then it is the one of before that the server uses,
                # and it must not be cleaned up as an old one.
                added = await self._add_authority(plan, certificate)
                outcome.syslog_ca = added or plan.authority
        outcome.syslog_server = plan.name
        await self._add(
            XML_TAG_SYSLOG_SERVER, outcome.syslog_server,
            _syslog_body(outcome.syslog_server, self.plan.address, plan),
        )

    async def _add_authority(
        self, plan: SyslogPlan, certificate: Mapping[str, Any]
    ) -> str | None:
        """Its name on the firewall, or None if that has the user's CA already."""
        name = authority_name(certificate)
        authority = (XML_TAG_CA, name)
        await self._note_new(authority)
        try:
            await self._admin.add_authority(name, certificate[AUTHORITY])
        except SophosWriteError as err:
            await self._forget_refused_authority(authority, err)
            if plan.certificate is None or err.area is not None or authority in self.created:
                raise
            # The user may have imported it before. Whether SFOS refuses it
            # then is not measured, and what is there can't be read; the first
            # line tells whether the firewall trusts it.
            _LOGGER.info("The firewall did not take the certificate authority: %s", err)
            self._refused_authority = str(err)
            return None
        return name

    async def _forget_refused_authority(
        self, authority: tuple[str, str], refused: SophosWriteError
    ) -> None:
        """Make sure of a refusal: SFOS has answered with an error for objects
        it created all the same (see ``add``), and this one can't be read."""
        if refused.area is None:
            try:
                await self._admin.remove(*authority)
            except SophosWriteError:
                pass  # refused as well: it isn't there
            except SophosError as err:
                _LOGGER.debug("Unknown whether the certificate is there: %s", err)
                return
        self.created.remove(authority)

    async def _wait_for_line(self, port: SyslogPort) -> bool:
        deadline = asyncio.get_running_loop().time() + SYSLOG_LINE_WITHIN
        while not await port.async_wait(SYSLOG_ASK_EVERY):
            if asyncio.get_running_loop().time() >= deadline:
                return False
            try:
                await self._admin.test_connection()
            except SophosError as err:
                _LOGGER.debug("No answer while waiting for a syslog line: %s", err)
        return True

    async def set_up_netflow(self) -> None:
        """Add the NetFlow server, next to those there are.

        Like ``set_up_syslog``, but nothing is waited for: only rules that log
        their traffic send NetFlow (netflow_receiver.py), so silence may be
        right.
        """
        plan, outcome = self.plan.netflow, self.outcome
        if plan is None or self._test_netflow is None:
            return
        outcome.netflow_works = False
        outcome.netflow_server = outcome.netflow_error = outcome.netflow_port_error = None
        self._admin.expect_netflow(plan.seen)
        await self._remove_created((XML_TAG_NETFLOW,))
        if (key := await self._test_netflow(int(plan.server.port))) is not None:
            outcome.netflow_port_error = key
            return
        try:
            await self._add_netflow_server(plan)
            outcome.netflow_server, outcome.netflow_works = plan.server, True
        except SophosError as err:
            _LOGGER.warning("NetFlow could not be set up on the firewall: %s", err)
            outcome.netflow_error = str(err)
            await self._remove_created((XML_TAG_NETFLOW,))

    async def _add_netflow_server(self, plan: NetflowPlan) -> None:
        item = (XML_TAG_NETFLOW, plan.server.label)

        def change(servers: NetflowServers) -> NetflowServers:
            # Only what the user saw is written; another try shows the new list.
            needed = (plan.server,) if plan.keeps else plan.seen
            if gone := [server.label for server in needed if server not in servers]:
                raise SophosAPIError(
                    f"the list on the firewall has changed, it lacks {', '.join(gone)}"
                )
            return servers if plan.keeps else with_server(servers, plan.server)

        async def before() -> None:
            await self._note_new(item)

        try:
            await self._admin.change_netflow(change, before)
            self._admin.netflow_added = plan.server
        except SophosWriteError:  # answered, so it won't appear later
            self._unseen.discard(item)
            raise
        self._unseen.discard(item)

    async def close_syslog_port(self) -> None:
        """Stop listening."""
        port, self.syslog_port = self.syslog_port, None
        if port is not None:
            await port.async_close()

    async def _note_new(self, item: tuple[str, str]) -> None:
        """Before it is sent: if the answer gets lost it may exist."""
        self.created.append(item)
        if item[0] != XML_TAG_CA:  # can't be read back
            self._unseen.add(item)

        def forget() -> None:
            self.created.remove(item)
            self._unseen.discard(item)

        await self._save_new(forget)

    async def _add(self, tag: str, name: str, body: str) -> None:
        item = (tag, name)
        await self._note_new(item)
        try:
            await self._admin.add(tag, name, body)
        except SophosWriteError as err:  # refused, and not there
            self.created.remove(item)
            self._unseen.discard(item)
            if err.code == "502":  # somebody was faster, so it isn't ours
                raise NameTakenError(name) from err
            raise
        self._unseen.discard(item)

    @property
    def touched(self) -> Objects:
        """What may be on the firewall because of us, in the order to undo it."""
        return [
            *reversed(self.created),
            *([(XML_TAG_SNMP_AGENT, "")] if self._agent_switched else []),
        ]

    @property
    def leftovers(self) -> Objects:
        """What of it the account of ``plan`` does not need."""
        plan = self.plan
        needed = {(XML_TAG_ADMIN_PROFILE, plan.profile), (XML_TAG_USER, plan.account)}
        if (outcome := self.outcome).syslog_works:
            needed |= {
                (XML_TAG_SYSLOG_SERVER, outcome.syslog_server or ""),
                (XML_TAG_CA, outcome.syslog_ca or ""),
            }
        if outcome.netflow_works:
            needed.add((
                XML_TAG_NETFLOW,
                "" if outcome.netflow_server is None else outcome.netflow_server.label,
            ))
        if plan.snmp_user is not None:
            needed |= {
                (XML_TAG_SNMP_USER, plan.snmp_user), (XML_TAG_SNMP_AGENT, ""),
                (XML_TAG_ACCESS_RULE, outcome.snmp_rule or ""),
                (XML_TAG_IP_HOST, outcome.snmp_host or ""),
            }
        return [item for item in self.touched if item not in needed]

    async def _save_new(self, forget: Callable[[], None]) -> None:
        """Save something new. Not written down, it won't be sent, so there is
        nothing to undo either."""
        try:
            await self._save()
        except Exception:
            forget()
            raise

    async def _save(self) -> None:
        if self._note is not None:
            await self._note(self.touched)

    async def undo(self) -> Objects:
        """Take everything back; returns what is still there or unknown.

        The account goes before the profile it uses.
        """
        await self._remove_created()
        await self.close_syslog_port()
        await self._switch_back()
        await self._restore_rights()
        return self.touched

    async def _remove_created(self, only: Collection[str] = ()) -> None:
        """Remove what was created, or only these types, the last one first."""
        for item in reversed(self.created[:]):
            tag, name = item
            if only and tag not in only:
                continue
            try:
                if item in self._unseen and not await self._admin.shows_up(tag, name):
                    _LOGGER.warning("The firewall never confirmed %s; it may appear later", tag)
                    continue
                await self._admin.remove(tag, name)
            except Exception as err:  # noqa: BLE001  (the others must go all the same)
                _LOGGER.warning("Could not remove %s from the firewall: %s", tag, err)
                continue
            self.created.remove(item)
            self._unseen.discard(item)
            await self._save()

    async def _switch_back(self) -> None:
        """The agent off again, if that was us."""
        if self._agent_switched:
            try:
                await self._admin.switch_snmp_agent(False)
                self._agent_switched = False
            except Exception as err:  # noqa: BLE001  (as above)
                _LOGGER.warning("Could not switch the SNMP agent off again: %s", err)


async def _check_address(admin: SophosAdminClient, name: str) -> None:
    """Raise if the firewall says that the account may log in from everywhere.

    "AnyNode" is the value Sophos' SDK sends for that (createuser.j2). How a
    restricted account reads back is not measured, so nothing else counts.
    """
    _, records = await admin.get_many(XML_TAG_USER)
    for record in records[XML_TAG_USER]:
        if (record.findtext("Name") or "").strip() == name and (
            (record.findtext("LoginRestrictionForAppliance") or "").strip() == "AnyNode"
        ):
            raise AddressNotStoredError(
                "The firewall did not limit the account to Home Assistant's address"
            )


async def _check_profile(
    admin: SophosAdminClient, name: str, functions: Collection[WriteFunction]
) -> None:
    """Raise unless the firewall stored exactly the rights that were sent."""
    _, records = await admin.get_many(XML_TAG_ADMIN_PROFILE)
    record = _named(records[XML_TAG_ADMIN_PROFILE], name)
    if record is None:
        raise ProfileNotStoredError("The profile is not there after creating it")
    if (stored := _stored_rights(record)) != _rights_by_path(functions):
        raise ProfileNotStoredError(
            f"The firewall stored other rights than sent: {sorted(stored.items())}"
        )
