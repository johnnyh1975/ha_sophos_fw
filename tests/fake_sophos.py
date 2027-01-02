"""A fake Sophos XML API for tests.

Plugs into Home Assistant's aiohttp test mocker (``aioclient_mock``): every
POST to the API endpoint is answered by ``FakeSophosApi.handle``, which
parses the real request XML the client sent and answers like SFOS does.
The integration's real SophosClient, session handling and XML parsing run
unmodified.
"""
from __future__ import annotations

import asyncio
import copy
from collections.abc import Callable
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

from aiohttp import ClientSession, FormData, ServerDisconnectedError, ServerFingerprintMismatch
from yarl import URL

from pytest_homeassistant_custom_component.test_util.aiohttp import (
    AiohttpClientMocker,
    AiohttpClientMockResponse,
)

HOST = "127.0.0.1"
PORT = 4444
URL_API = f"https://{HOST}:{PORT}/webconsole/APIController"
USERNAME = "admin"
PASSWORD = "secret"
#: SHA-256 of the fake firewall's certificate (invented). The handshake
#: helpers of certificate.py are replaced by the xml_api fixture and answer
#: with FakeSophosApi.certificate_sha256.
CERTIFICATE_SHA256 = "5f" * 32

FIXTURES = Path(__file__).parent / "fixtures"


def _records_from_capture(name: str, tag: str) -> list[dict[str, Any]]:
    """The records of a real, sanitised API response in tests/fixtures."""
    root = ET.parse(FIXTURES / name).getroot()
    return [_from_xml(elem) for elem in root.findall(tag)]


DEFAULT_RECORDS: dict[str, list[dict[str, Any]]] = {
    "Interface": [
        {"Name": "PortA", "Hardware": "PortA", "InterfaceStatus": "ON", "NetworkZone": "LAN",
         "IPAddress": "192.0.2.1", "Netmask": "255.255.255.0",
         "IPv4Assignment": "Static", "InterfaceSpeed": "Auto Negotiate", "MTU": "1500"},
        {"Name": "PortB", "Hardware": "PortB", "InterfaceStatus": "OFF", "NetworkZone": "WAN",
         "IPv4Assignment": "DHCP", "InterfaceSpeed": "Auto Negotiate", "MTU": "1500"},
    ],
    # SFOS 18+ shape: the action sits in the NetworkPolicy block (Sophos
    # SDK updatefwrule.j2 and functional tests, Sophos Migration Utility
    # tmpl/FirewallRule.tmpl). Position, PolicyType and the policy block are
    # part of every rule; an update has to send them back.
    "FirewallRule": [
        {"Name": "Allow LAN to IoT", "Description": "", "IPFamily": "IPv4",
         "Status": "Enable", "Position": "Top", "PolicyType": "Network",
         "NetworkPolicy": {
             "Action": "Accept", "LogTraffic": "Enable", "SkipLocalDestined": "Disable",
             "SourceZones": {"Zone": ["LAN", "VPN"]}, "DestinationZones": {"Zone": "IoT"},
             "Schedule": "All The Time",
         }},
        {"Name": "Block Guest", "Description": "guests stay out", "IPFamily": "IPv4",
         "Status": "Disable", "Position": "After", "PolicyType": "Network",
         "After": {"Name": "Allow LAN to IoT"},
         "NetworkPolicy": {
             "Action": "Drop", "LogTraffic": "Disable", "SkipLocalDestined": "Disable",
             "SourceZones": {"Zone": "Guest"}, "Schedule": "Work hours",
             # source networks as in a rule (Sophos API docs; ha-sophos field data)
             "SourceNetworks": {"Network": ["Guest Devices", "Kids Tablet"]},
         }},
    ],
    # Fields as in a recorded SFOS response (demisto/content SophosXGFirewall
    # test_data/web_filter_get.xml) plus a RuleList (Sophos SDK template).
    "WebFilterPolicy": [
        {"Name": "Kids", "Description": "", "DefaultAction": "Deny",
         "EnableReporting": "Enable", "DownloadFileSizeRestriction": "50",
         "DownloadFileSizeRestrictionEnabled": "1", "EnforceSafeSearch": "1",
         "RuleList": {"Rule": {
             "CategoryList": {"Category": {"ID": "Games", "type": "WebCategory"}},
             "HTTPAction": "Deny", "HTTPSAction": "Deny", "Schedule": "All The Time",
             "PolicyRuleEnabled": "1",
         }}},
        {"Name": "Default Policy", "Description": "", "DefaultAction": "Allow",
         "EnableReporting": "Enable", "DownloadFileSizeRestriction": "0",
         "DownloadFileSizeRestrictionEnabled": "0", "EnforceSafeSearch": "0"},
    ],
    "DHCPServer": [
        # Shape as SFOS sends it (#29): every static mapping is its own <Lease>
        # inside <StaticLease>; lease times are DefaultLeaseTime/MaxLeaseTime.
        {"Name": "Main_DHCP", "Status": "1", "Interface": "PortA",
         "DefaultLeaseTime": "1440", "MaxLeaseTime": "2880",
         "StaticLease": {"Lease": [
             {"HostName": "nas", "MACAddress": "AA:BB:CC:00:11:22", "IPAddress": "192.0.2.50"},
             {"HostName": "tv", "MACAddress": "AA:BB:CC:00:11:33", "IPAddress": "192.0.2.51"},
         ]}},
        {"Name": "Guest_DHCP", "Status": "0", "Interface": "PortC",
         "DefaultLeaseTime": "60", "MaxLeaseTime": "120", "StaticLease": ""},
    ],
    # Shapes per the Sophos SDK functional test / Ansible integration tests
    # (URL group, IP host group) and recorded responses (IP host, XSOAR).
    # Shapes: Sophos API docs "Add/Edit Mac Host" (SFOS 21.0); a real firewall
    # answers Type "MACLIST" for lists (SFOS 22.0.1 MR-1, #47). Addresses are
    # locally administered (02:…) so they belong to no real device.
    "MACHost": [
        {"Name": "Kids Tablet", "Description": "", "Type": "MACAddress",
         "MACAddress": "02:00:5E:10:00:01"},
        {"Name": "Shelly Plug", "Description": "kitchen", "Type": "MACAddress",
         "MACAddress": "02:00:5e:10:00:02"},
        {"Name": "Kids Devices", "Description": "", "Type": "MACLIST",
         "MACList": {"MACAddress": ["02:00:5E:10:00:01", "02:00:5E:10:00:03"]}},
    ],
    # Shape: Sophos API documentation "Zone" (Name, Type); the default zones
    # of SFOS plus the two custom ones the rules above use.
    "Zone": [
        {"Name": "LAN", "Type": "LAN"}, {"Name": "WAN", "Type": "WAN"},
        {"Name": "DMZ", "Type": "DMZ"}, {"Name": "VPN", "Type": "VPN"},
        {"Name": "Guest", "Type": "LAN"}, {"Name": "IoT", "Type": "LAN"},
    ],
    "WebFilterURLGroup": [
        {"Name": "HA Blocked Sites", "Description": "", "IsDefault": "No",
         "URLlist": {"URL": ["games.example", "video.example"]}},
        {"Name": "Empty Group", "Description": "", "IsDefault": "No"},
        {"Name": "Built-in Group", "Description": "", "IsDefault": "Yes",
         "URLlist": {"URL": "builtin.example"}},
    ],
    "IPHost": [
        {"Name": "##ALL_RW", "IPFamily": "IPv4", "HostType": "System Host"},
        {"Name": "nas", "IPFamily": "IPv4", "HostType": "IP", "IPAddress": "192.0.2.50",
         "HostGroupList": {"HostGroup": "HA Blocked Devices"}},
        {"Name": "lab-net", "IPFamily": "IPv4", "HostType": "Network",
         "IPAddress": "198.51.100.0", "Subnet": "255.255.255.0"},
    ],
    "IPHostGroup": [
        {"Name": "HA Blocked Devices", "Description": "used by rule Block HA",
         "HostList": {"Host": "nas"}, "IPFamily": "IPv4"},
        {"Name": "Empty Devices", "Description": "", "IPFamily": "IPv4"},
        {"Name": "V6 Devices", "Description": "", "IPFamily": "IPv6"},
    ],
    "BackupRestore": [
        {"ScheduleBackup": {"BackupMode": "Mail", "BackupFrequency": "Monthly"}},
    ],
    "AdminSettings": [
        {"HostnameSettings": {"HostName": "MyFirewall"}},
    ],
    # All 17 NAT rules of a real firewall (SFVH, SFOS 22.0.1 MR-1, #67):
    # forwards, loopback and reflexive rules of the DNAT wizard, the linked
    # MTA rule and the default SNAT rule.
    "NATRule": [],  # filled below: _from_xml is defined further down
}


# Fields the API documentation marks mandatory for an update (21.0 API
# help: Add/Edit firewall rule; Add/Update web filter policy). An update
# replaces the stored object, so whatever a request leaves out is lost.
MANDATORY: dict[str, tuple[str, ...]] = {
    "FirewallRule": ("Name", "PolicyType", "Position"),
    "WebFilterPolicy": ("Name", "DefaultAction", "DownloadFileSizeRestriction"),
    "IPHost": ("Name", "HostType", "IPAddress"),
    "SNMPv3User": ("Username",),
    # Fields as sent and accepted, SFOS 22.0.3 (26.12.2026).
    "SyslogServers": ("Name", "ServerAddress", "Port", "Facility", "SeverityLevel", "Format"),
    "SNMPAgentConfiguration": ("Name", "Location", "ContactPerson"),
    "LocalServiceACL": ("RuleName", "Services"),
}
NETFLOW_FIELDS = ("ServerName", "NetflowServer", "NetflowServerPort")
# Tags whose names must be unique across each other (field data, #52).
_SHARED_NAMES: dict[str, tuple[str, ...]] = {
    "IPHost": ("IPHost", "MACHost"),
    "MACHost": ("IPHost", "MACHost"),
}
# Built-in entities refuse updates (API docs: 528 "Trying to update default
# entities which are not editable").
def _is_default(record: dict[str, Any]) -> bool:
    return str(record.get("IsDefault", "No")).lower() not in ("", "no")


def _name(record: dict[str, Any]) -> str | None:
    """Up to SFOS 21 an SNMPv3 user has a Username only (Ansible collection);
    an exception rule has a RuleName (#325)."""
    return record.get("Name") or record.get("Username") or record.get("RuleName")


def _from_xml(elem: ET.Element) -> Any:
    """Inverse of _to_xml: repeated tags become lists, leaves become str."""
    if not len(elem):
        return (elem.text or "").strip()  # pretty-printing whitespace is no value
    result: dict[str, Any] = {}
    for child in elem:
        value = _from_xml(child)
        if child.tag in result:
            if not isinstance(result[child.tag], list):
                result[child.tag] = [result[child.tag]]
            result[child.tag].append(value)
        else:
            result[child.tag] = value
    return result


def _to_xml(tag: str, value: Any) -> str:
    if isinstance(value, list):
        return "".join(_to_xml(tag, item) for item in value)
    if isinstance(value, dict):
        inner = "".join(_to_xml(k, v) for k, v in value.items())
        return f"<{tag}>{inner}</{tag}>"
    return f"<{tag}>{escape(str(value))}</{tag}>"


DEFAULT_RECORDS["NATRule"] = _records_from_capture("nat_rules_sfos_22_0_1.xml", "NATRule")


# What the setup with the one-time admin login reads and writes. Shapes: Sophos
# SDK (createuser.j2, createadminprofile.j2), Sophos' Ansible collection
# (sfos_snmp_user.py), exports and measurements of #151 and #233 (SFOS 22.0.3
# and 22.0.1 MR-1). The names of group and policies are those of a firewall
# set up in German.
ADMIN_RECORDS: dict[str, list[dict[str, Any]]] = {
    "User": [
        {"Username": "admin", "Name": "admin", "UserType": "Administrator",
         "Profile": "Administrator", "Group": "Offene Gruppe"},
    ],
    "UserGroup": [
        # one level down: API documentation 21.0, "Add Groups / Edit Groups"
        {"GroupDetail": {
            "Name": "Offene Gruppe", "SurfingQuotaPolicy": "Unbegrenzter Internetzugriff",
            "AccessTimePolicy": "Immer erlaubt",
        }},
    ],
    "AdministrationProfile": [
        {"Name": "Audit Admin", "Objects": "None", "Network": "None",
         "VPN": {"ConnectTunnel": "None", "OtherVPNConfigurations": "None"},
         "WirelessProtection": {
             "WirelessProtectionOverview": "None", "WirelessProtectionNetworkNetwork": "None",
         }},
    ],
    "SNMPAgentConfiguration": [
        {"Name": "fw", "Location": "rack", "ContactPerson": "it", "Description": "",
         "EnableAgent": "false", "ManagerPort": "162", "AgentPort": "161"},
    ],
    "SNMPv3User": [{"Username": "nagios", "Name": "nagios", "AcceptQueries": "true"}],
    "VLAN": [
        {"Name": "PortA.30", "Zone": "IoT", "IPAddress": "198.51.100.1",
         "Netmask": "255.255.255.128", "VLANID": "30"},
    ],
}
_LEVELS = ("None", "Read-Only", "Read-Write")
#: Type → (area, item): what a restricted account needs (measured, #151, #233).
#: Types not named here are always readable in the fake.
_RIGHTS: dict[str, tuple[str, ...]] = {
    "FirewallRule": ("Firewall",), "NATRule": ("Firewall",),
    "IPHost": ("Objects",), "IPHostGroup": ("Objects",), "MACHost": ("Objects",),
    "Interface": ("Network",), "VLAN": ("Network",), "DHCPServer": ("Network",),
    "Zone": ("Network",),
    "WebFilterPolicy": ("WebFilter",), "WebFilterURLGroup": ("WebFilter",),
    "WirelessNetworkStatus": ("WirelessProtection", "WirelessProtectionNetworkNetwork"),
    "VPNIPSecConnection": ("VPN", "ConnectTunnel"),
    "User": ("Identity", "AdministratorUsers"),
    "BackupRestore_Now": ("System", "Backup"),
}


class FakeSophosApi:
    """Stateful fake of the SFOS XML API."""

    def __init__(self) -> None:
        self.records = copy.deepcopy({**DEFAULT_RECORDS, **ADMIN_RECORDS})
        # Where Home Assistant's requests come from, for accounts that may
        # only log in from one address.
        self.client_address = "192.0.2.10"
        self.api_version = "2200.1"
        self.reject_removes: set[str] = set()   # tags whose <Remove> is refused
        # tags whose <Set> creates the record but answers with an error
        self.lying_sets: set[str] = set()
        self.password = PASSWORD
        self.access_code: str | None = None     # "532" / "534" → access denied
        self.http_status = 200
        self.exc: BaseException | None = None   # raised by the transport
        self.fail_tags: dict[str, str] = {}     # tag → record-level error code
        self.broken_tags: set[str] = set()      # tags answered with a response-level error
        self.broken_gets: set[str] = set()      # like broken_tags, but only for <Get>
        self.break_gets_after_set: set[str] = set()  # → broken_gets once a <Set> succeeded
        self.reject_sets: set[str] = set()      # tags whose <Set> is rejected
        self.ignore_sets: set[str] = set()      # tags whose <Set> answers 200 but changes nothing
        self.set_operations: list[str] = []     # operation attribute of each <Set>
        self.backups = 0                        # backups made by BackupRestore_Now
        self.ipsec_actions: list[tuple[str, str]] = []  # (Active|DeActive, name)
        self.set_codes: dict[str, str] = {}     # tag → status code answered to a <Set>
        self.auth_failures_left = 0             # transient auth failures
        # Records refused one by one in a <Set> of several, by name: the
        # others are applied (how SFOS answers that is not measured; the
        # client reads every record back anyway, #286 review).
        self.reject_records: set[str] = set()
        self.rejected_logins = 0                # SFOS counts them for its lockout (#125)
        self.requests: list[tuple[str, str]] = []  # (operation, tag)
        self.delay = 0.0                        # seconds per request
        # The text of an empty <Get>. SFOS 22.0.1 MR-1 sends "No. of records
        # Zero." (capture on SFVH, APIVersion 2200.1, #176); the Sophos SDK
        # test fixtures have "Number of records Zero.". Both are handled,
        # because the client looks at the shape, not the text.
        self.empty_marker = "No. of records Zero."
        # tags whose <Set> is processed (applied, unless in ignore_sets) but
        # whose reply never arrives in time: the client sees a timeout (#46)
        self.timeout_sets: set[str] = set()
        self.in_flight = 0
        self.peak_in_flight = 0
        # The integration's current session and, per session, an event set
        # when it starts closing (see track)
        self.session: ClientSession | None = None
        self._closing: dict[int, asyncio.Event] = {}
        self.on_closed_session = 0  # requests made on a closed session
        # Sends the line of a login to every syslog server with admin events
        # ticked, the certificates of the CAs it trusts with it (#125).
        # NetFlow servers: (name, address, port). Answers to send instead, once each.
        self.netflow: list[tuple[str, ...]] = []
        self.netflow_answers: list[str] = []
        self.send_syslog: Callable[[dict[str, Any], str], None] | None = None
        # The certificate the firewall presents, whether Home Assistant's
        # trust store verifies it, whether a TLS handshake works at all,
        # and how often it was read (certificate pinning, #151).
        self.certificate_sha256 = CERTIFICATE_SHA256
        self.certificate_verifies = False
        self.handshake_fails = False
        self.certificate_reads = 0
        self._pins: dict[int, str | None] = {}  # session → pinned SHA-256
        self.dropped = 0            # requests in flight when their session closed

    def register(self, aioclient_mock: AiohttpClientMocker) -> FakeSophosApi:
        aioclient_mock.post(URL_API, side_effect=self.handle)
        return self

    def track(self, session: ClientSession, *, fingerprint: str | None = None) -> ClientSession:
        """Make a closed session fail like aiohttp's (#133).

        A session pinned to a certificate other than ``certificate_sha256``
        fails every request with ServerFingerprintMismatch, as aiohttp's
        TCPConnector does right after the handshake (#151).

        A request on a closed session raises "Session is closed"
        (aiohttp ClientSession._request), and a request in flight when the
        session closes loses its connection: closing the connector closes
        the transports, and the read fails with ServerDisconnectedError.
        """
        closing = asyncio.Event()
        self._closing[id(session)] = closing
        close = session.close

        async def close_and_abort() -> None:
            closing.set()
            await close()

        request = session._request  # noqa: SLF001

        async def request_from_here(*args: Any, **kwargs: Any) -> Any:
            self.session = session  # several are open while a dialog works
            return await request(*args, **kwargs)

        object.__setattr__(session, "close", close_and_abort)
        object.__setattr__(session, "_request", request_from_here)
        self._pins[id(session)] = fingerprint
        self.session = session
        return session

    def count(self, operation: str, tag: str) -> int:
        return self.requests.count((operation, tag))

    async def handle(self, method: str, url: URL, data: Any) -> AiohttpClientMockResponse:
        session = self.session
        if session is not None and session.closed:
            self.on_closed_session += 1
            raise RuntimeError("Session is closed")
        pin = self._pins.get(id(session)) if session is not None else None
        if pin is not None and pin != self.certificate_sha256:
            # aiohttp.connector.TCPConnector._create_direct_connection:
            # Fingerprint.check raises this after closing the transport.
            raise ServerFingerprintMismatch(
                bytes.fromhex(pin), bytes.fromhex(self.certificate_sha256), HOST, PORT
            )
        self.in_flight += 1
        self.peak_in_flight = max(self.peak_in_flight, self.in_flight)
        try:
            if self.delay:
                await self._wait(self.delay, session)
            else:
                await asyncio.sleep(0)  # never at once: others queue meanwhile
            response = self._answer(url, data)
            if self.requests and self.requests[-1][0] in ("set", "remove") and self.requests[-1][1] in self.timeout_sets:
                raise TimeoutError
            return response
        finally:
            self.in_flight -= 1

    async def _wait(self, seconds: float, session: ClientSession | None) -> None:
        """The firewall's answer time; the connection drops if the session closes."""
        closing = self._closing.get(id(session)) if session is not None else None
        if closing is None:
            await asyncio.sleep(seconds)
            return
        try:
            async with asyncio.timeout(seconds):
                await closing.wait()
        except TimeoutError:
            return
        self.dropped += 1
        raise ServerDisconnectedError

    def _answer(self, url: URL, data: Any) -> AiohttpClientMockResponse:
        if self.exc is not None:
            raise self.exc
        uploads: dict[str, tuple[str, str]] = {}  # part → (file name, content)
        if isinstance(data, FormData):
            data, uploads = _parts(data)
        request = ET.fromstring(data["reqxml"])
        user = request.findtext("Login/Username")
        password = request.findtext("Login/Password")

        operation, tag, tags = "login", "", [""]
        for op in ("Get", "Set", "Remove"):
            if (elem := request.find(op)) is not None and len(elem):
                operation, tags = op.lower(), [child.tag for child in elem]
                tag = tags[0]
                break
        self.requests.extend((operation, each) for each in tags)

        def reply(body: str, status: int | None = None) -> AiohttpClientMockResponse:
            return AiohttpClientMockResponse(
                "post", url, status=status or self.http_status,
                text=f'<?xml version="1.0" encoding="UTF-8"?><Response APIVersion="{self.api_version}">{body}</Response>',
            )

        if self.http_status != 200:
            return reply("")
        if self.access_code:
            return reply(f'<Status code="{self.access_code}">API access denied</Status>')
        if self.auth_failures_left > 0 or not self._login_ok(user, password):
            self.auth_failures_left = max(0, self.auth_failures_left - 1)
            self.rejected_logins += 1
            return reply("<Login><status>Authentication Failure</status></Login>")
        login = "<Login><status>Authentication Successful</status></Login>"
        self._log_login()

        broken = self.broken_tags | (self.broken_gets if operation == "get" else set())
        if broken & set(tags):
            return reply(f'{login}<Status code="500">Internal error</Status>')

        if operation == "get" and tag == "CertificateAuthority":
            # An archive, not XML (SFOS 22.0.3; community.sophos.com, 136921).
            return AiohttpClientMockResponse("post", url, text="CertificateAuthority.tar\0\0")
        if operation == "get":
            return reply(login + "".join(self._get(each, user) for each in tags) + "\n")

        if operation == "remove":
            return reply(login + self._remove(request, tag))

        if operation == "set":
            elem = request.find(f"Set/{tag}")
            assert elem is not None
            # One answer per record, also when every record gets the same.
            set_elem = request.find("Set")
            assert set_elem is not None
            records_sent = len(set_elem)
            if not self._may(user, tag, "Read-Write"):
                return reply(login + f'<{tag} transactionid=""><Status code="599">Not having privilege to add/modify configuration.</Status></{tag}>' * records_sent)
            if (code := self.set_codes.get(tag)) == "599":  # no right to write, SFOS 22.0.3 (#151)
                return reply(login + f'<{tag} transactionid=""><Status code="599">Not having privilege to add/modify configuration.</Status></{tag}>' * records_sent)
            if code:
                return reply(login + f'<{tag} transactionid=""><Status code="{code}">Maximum limit reached for entity.</Status></{tag}>' * records_sent)
            if tag in self.reject_sets:
                return reply(login + f'<{tag} transactionid=""><Status code="500">Operation failed</Status></{tag}>' * records_sent)
            set_op = request.find("Set").get("operation", "")  # type: ignore[union-attr]
            self.set_operations.append(set_op)
            if tag in self.ignore_sets:
                return reply(login + f'<{tag} transactionid=""><Status code="200">Configuration applied successfully.</Status></{tag}>' * records_sent)
            if tag == "WirelessNetworkStatus":
                hw = elem.findtext("Name")
                for rec in self.records.get("WirelessNetworks", []):
                    if rec.get("HardwareName") == hw:
                        rec["Status"] = elem.findtext("Status") or ""
                        return reply(f'{login}<{tag}><Status code="200">Configuration applied successfully.</Status></{tag}>')
                return reply(f'{login}<{tag}><Status code="526">Record does not exist.</Status></{tag}>')
            if tag == "VPNIPSecConnection":
                action = elem[0]
                self.ipsec_actions.append((action.tag, action.findtext("Name") or ""))
                return reply(f'{login}<{tag}><{action.tag}><Status code="200">Configuration applied successfully.</Status></{action.tag}></{tag}>')
            if tag == "NetFlowConfiguration":
                answer = self._set_netflow(elem)
                if tag in self.lying_sets:
                    answer = '<Status code="500">Operation could not be performed on Entity.</Status>'
                return reply(f'{login}<{tag} transactionid="">{answer}</{tag}>')
            if tag == "BackupRestore_Now":
                # With an empty <ScheduleBackup/> the file arrived (FTP, SFOS
                # 22.0.1 MR-1). Without it the answer is 200 too, but nothing
                # came (mail, SFOS 22.0.3).
                self.backups += elem.find("ScheduleBackup") is not None
                return reply(login + f'<{tag} transactionid=""><Status code="200">Configuration applied successfully.</Status></{tag}>' * records_sent)
            def one(elem: ET.Element) -> str:
                """Apply one record; its <Tag><Status/></Tag> answer."""
                new = _from_xml(elem)
                if _name(new) in self.reject_records:
                    return f'<{tag} transactionid=""><Status code="500">Operation failed</Status></{tag}>'
                if tag == "User" and (wrong := self._unknown_policies(new)):
                    params = "".join(f"<Params>/User/{field}</Params>" for field in wrong)
                    return f'<{tag} transactionid=""><Status code="501">Configuration parameters validation failed.</Status>{params}</{tag}>'
                if tag == "CertificateAuthority":
                    # The file travels as a part of its own (Sophos' Ansible
                    # collection; accepted by SFOS 22.0.3).
                    name, content = uploads.get(tag, ("", ""))
                    if name != new.get("CACertFile") or "BEGIN CERTIFICATE" not in content:
                        return f'<{tag} transactionid=""><Status code="500">Operation failed</Status></{tag}>'
                    new["content"] = content
                if tag == "AdministrationProfile":
                    _apply_group_switches(new)
                records = self.records.setdefault(tag, [])
                index = next(
                    (i for i, rec in enumerate(records) if _name(rec) == _name(new)), None
                )
                # IP and MAC hosts share one name namespace: adding a MACHost with
                # the name of an IP host or a MAC host answers the same 502
                # (field data, SFOS 22.0.1 MR-1, #52).
                namespace = _SHARED_NAMES.get(tag, (tag,))
                taken = any(
                    _name(rec) == _name(new)
                    for other in namespace for rec in self.records.get(other, [])
                )
                if set_op == "add" and taken:
                    return f'<{tag} transactionid=""><Status code="502">Operation failed. Entity having same name already exists.</Status></{tag}>'
                if missing := [f for f in MANDATORY.get(tag, ("Name",)) if f not in new]:
                    params = "".join(f"<Params>/{tag}/{f}</Params>" for f in missing)
                    return f'<{tag} transactionid=""><Status code="501">Configuration parameters validation failed.</Status>{params}</{tag}>'
                if tag == "SNMPAgentConfiguration" and (
                    # Empty ones are refused too, and named one level deeper
                    # (factory XGS, SFOS 21.5, #300).
                    empty := [f for f in MANDATORY[tag] if not str(new[f] or "").strip()]
                ):
                    params = "".join(f"<Params>/{tag}/{f}</Params>" for f in empty)
                    return f'<{tag} transactionid=""><Status code="501">Configuration parameters validation failed.</Status><InvalidParams>{params}</InvalidParams></{tag}>'
                if tag == "SNMPAgentConfiguration" and " " in str(new["Name"]):
                    # "Sophos Firewall" got this (XGS, SFOS 22.0.3, #303). That it
                    # was the space is a guess, and so is the element around it.
                    return f'<{tag} transactionid=""><Status code="400">Configuration parameters validation failed.</Status><InvalidParams><Params>/{tag}/Name</Params></InvalidParams></{tag}>'
                if tag == "LocalServiceACL" and (refused := self._refused_rule(new)):
                    return f'<{tag} transactionid="">{refused}</{tag}>'
                if tag == "SNMPAgentConfiguration":  # one instance, whatever its name
                    index = 0
                if index is not None and set_op == "update" and _is_default(records[index]):
                    return f'<{tag} transactionid=""><Status code="528">Trying to update default entities which are not editable.</Status></{tag}>'
                if index is None and set_op == "update":
                    return f'<{tag} transactionid=""><Status code="500">Operation could not be performed on Entity.</Status></{tag}>'
                if index is None and tag == "FirewallRule" and new.get("Position") == "Top":
                    # A rule added at the top: the old first rule now follows it,
                    # as SFOS writes the order (Position/After, field data #175).
                    # The add itself is untested on a firewall.
                    if records:
                        records[0] |= {"Position": "After", "After": {"Name": new["Name"]}}
                    records.insert(0, new)
                elif index is None:
                    records.append(new)
                else:  # an update replaces the whole object
                    records[index] = new
                if tag in self.lying_sets:
                    return f'<{tag} transactionid=""><Status code="500">Operation could not be performed on Entity.</Status></{tag}>'
                if tag in self.break_gets_after_set:
                    self.broken_gets.add(tag)
                return f'<{tag} transactionid=""><Status code="200">Configuration applied successfully.</Status></{tag}>'

            # Several records in one <Set>: one answer per record, in order,
            # without the record's name (two NAT rules, SFOS 22.0.1 MR-1, #67).
            return reply(login + "".join(one(each) for each in set_elem))

        return reply(login)

    def _refused_rule(self, rule: dict[str, Any]) -> str | None:
        """What an exception rule is refused for. Measured on an XGS, SFOS 22.0.3
        (github.com/johnnyh1975/ha_sophos_fw/issues/325#issuecomment-8293107368):
        a plain address instead of an IP host's name, and no source zone."""
        hosts = {host["Name"] for host in self.records["IPHost"]}
        if rule["Hosts"]["Host"] not in hosts:
            return (
                '<Status code="501">Configuration parameters validation failed.</Status>'
                "<InvalidParams><Params>/LocalServiceACL/Hosts/Host</Params></InvalidParams>"
            )
        if not rule.get("SourceZone"):
            return '<Status code="500">Operation could not be performed on Entity.</Status>'
        return None

    def snmp_open(self, address: str, zone: str = "LAN") -> bool:
        """Whether SNMP gets through from there: the zone allows it, or a rule
        does for an IP host with this address (same measurement)."""
        hosts = {h["Name"]: h.get("IPAddress") for h in self.records["IPHost"]}
        allowed = next(z for z in self.records["Zone"] if z["Name"] == zone)
        return (
            allowed.get("ApplianceAccess", {}).get("OtherServices", {}).get("SNMP") == "Enable"
            or any(
                rule["SourceZone"] == zone and rule["Services"]["Service"] == "SNMP"
                and hosts.get(rule["Hosts"]["Host"]) == address
                for rule in self.records.get("LocalServiceACL", [])
            )
        )

    def _log_login(self) -> None:
        if self.send_syslog is None:
            return
        trusted = "".join(ca["content"] for ca in self.records.get("CertificateAuthority", []))
        for server in self.records.get("SyslogServers", []):
            if server["LogSettings"]["Events"].get("AdminEvents") == "Enable":
                self.send_syslog(server, trusted)

    def _login_ok(self, user: str | None, password: str | None) -> bool:
        if user == USERNAME:
            return password == self.password
        for record in self.records["User"]:
            if record["Username"] == user and record.get("Password") == password:
                # How SFOS refuses another address is not measured; a refused
                # login is the only answer the client can tell apart anyway.
                nodes = record.get("AdminAccessNodeList") or {}
                return nodes.get("IPAddress", self.client_address) == self.client_address
        return False

    def _may(self, user: str | None, tag: str, level: str) -> bool:
        """Whether the profile of an account allows ``level`` for a type."""
        if user == USERNAME:
            return True
        if (path := _RIGHTS.get(tag)) is None:
            return level == "Read-Only"
        profile = next(u["Profile"] for u in self.records["User"] if u["Username"] == user)
        value: Any = next(p for p in self.records["AdministrationProfile"] if p["Name"] == profile)
        for part in path:
            value = value.get(part, {}) if isinstance(value, dict) else {}
        return isinstance(value, str) and _LEVELS.index(value) >= _LEVELS.index(level)

    def _get(self, tag: str, user: str | None) -> str:
        """The answer to one type of a <Get>."""
        code = self.fail_tags.get(tag)
        if not self._may(user, tag, "Read-Only"):
            code = "599"
        if code:
            # 599: the answer to an account without the right, SFOS 22.0.3 (#151)
            text = "You do not have permission for the requested entity" if code == "599" else "failed"
            return f'<{tag} transactionid=""><Status code="{code}">{text}</Status></{tag}>'
        if tag == "NetFlowConfiguration":
            return self._netflow()
        records = self.records.get(tag, [])
        if not records:  # as SFOS answers: no code, only this text
            return f'<{tag} transactionid=""><Status>{self.empty_marker}</Status></{tag}>'
        # Passwords are never sent back; SFOS 22 sends those of an SNMPv3 user
        # as fields without the value that was set (measured, #233).
        hidden = {"Password", "AuthenticationPassword", "EncryptionPassword"}
        # as SFOS sends records: transactionid attribute, pretty-printed
        return "".join(
            _to_xml(tag, {k: v for k, v in rec.items() if k not in hidden})
            .replace(f"<{tag}>", f'\n  <{tag} transactionid="">', 1)
            .replace("><", ">\n    <")
            for rec in records
        )

    def _netflow(self) -> str:
        """One <Server> with the fields of all servers, each repeated; an empty
        list is no record at all (measured, SFOS 22.0.3, 27.12.2026)."""
        if self.netflow_answers:
            return self.netflow_answers.pop(0)
        if not self.netflow:
            return ""
        columns = zip(*self.netflow, strict=True)
        inner = "".join(
            f"<{field}>{escape(value)}</{field}>"
            for field, column in zip(NETFLOW_FIELDS, columns, strict=True) for value in column
        )
        return f'<NetFlowConfiguration transactionid=""><Server>{inner}</Server></NetFlowConfiguration>'

    def _set_netflow(self, elem: ET.Element) -> str:
        """An update replaces the whole list (same measurement)."""
        self.netflow = [
            tuple(server.findtext(field) or "" for field in NETFLOW_FIELDS)
            for server in elem.findall("Server")
        ]
        return '<Status code="200">Configuration applied successfully.</Status>'

    def _remove(self, request: ET.Element, tag: str) -> str:
        """<Remove><Tag><Name/></Tag></Remove>, as measured in #233."""
        elem = request.find(f"Remove/{tag}")
        assert elem is not None
        # An exception rule goes by RuleName and nothing else (#325).
        name = elem.findtext("RuleName") if tag == "LocalServiceACL" else (
            elem.findtext("Name") or elem.findtext("Username")
        )
        used = tag == "AdministrationProfile" and any(
            user.get("Profile") == name for user in self.records["User"]
        ) or tag == "IPHost" and any(  # not measured
            rule["Hosts"]["Host"] == name for rule in self.records.get("LocalServiceACL", [])
        )
        records = self.records.get(tag, [])
        kept = [rec for rec in records if _name(rec) != name]
        if tag in self.reject_removes or used or len(kept) == len(records):
            code, text = "500", "Operation could not be performed on Entity."
        else:
            self.records[tag] = kept
            code, text = "200", "Configuration applied successfully."
        return f'<{tag} transactionid=""><Status code="{code}">{text}</Status></{tag}>'

    def _unknown_policies(self, user: dict[str, Any]) -> list[str]:
        """Group and policies are matched by their localised names (#151)."""
        groups = [group["GroupDetail"] for group in self.records["UserGroup"]]
        wanted = {
            "Group": {group["Name"] for group in groups},
            "SurfingQuotaPolicy": {group["SurfingQuotaPolicy"] for group in groups},
            "AccessTimePolicy": {group["AccessTimePolicy"] for group in groups},
            "Profile": {profile["Name"] for profile in self.records["AdministrationProfile"]},
        }
        return [field for field, names in wanted.items() if user.get(field) not in names]


def _parts(form: FormData) -> tuple[dict[str, str], dict[str, tuple[str, str]]]:
    """The fields and the files of a multipart request."""
    fields, files = {}, {}
    for options, _headers, value in form._fields:  # noqa: SLF001
        text = value.decode() if isinstance(value, bytes) else value
        if "filename" in options:
            files[options["name"]] = (options["filename"], text)
        else:
            fields[options["name"]] = text
    return fields, files


def _apply_group_switches(profile: dict[str, Any]) -> None:
    """A group switch (SetVPNProfile …) overrides every item of its group
    (measured, SFOS 22.0.3, #233)."""
    for area in profile.values():
        if isinstance(area, dict):
            for switch in [item for item in area if item.startswith("Set")]:
                level = area.pop(switch)
                area.update(dict.fromkeys(area, level))
