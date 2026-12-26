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
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

from aiohttp import ClientSession, ServerDisconnectedError, ServerFingerprintMismatch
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
}
# Tags whose names must be unique across each other (field data, #52).
_SHARED_NAMES: dict[str, tuple[str, ...]] = {
    "IPHost": ("IPHost", "MACHost"),
    "MACHost": ("IPHost", "MACHost"),
}
# Built-in entities refuse updates (API docs: 528 "Trying to update default
# entities which are not editable").
def _is_default(record: dict[str, Any]) -> bool:
    return str(record.get("IsDefault", "No")).lower() not in ("", "no")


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


class FakeSophosApi:
    """Stateful fake of the SFOS XML API."""

    def __init__(self) -> None:
        self.records = copy.deepcopy(DEFAULT_RECORDS)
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
        self.ipsec_actions: list[tuple[str, str]] = []  # (Active|DeActive, name)
        self.set_codes: dict[str, str] = {}     # tag → status code answered to a <Set>
        self.auth_failures_left = 0             # transient auth failures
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

        object.__setattr__(session, "close", close_and_abort)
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
            response = self._answer(url, data)
            if self.requests and self.requests[-1][0] == "set" and self.requests[-1][1] in self.timeout_sets:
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
        request = ET.fromstring(data["reqxml"])
        user = request.findtext("Login/Username")
        password = request.findtext("Login/Password")

        operation, tag = "login", ""
        for op in ("Get", "Set"):
            if (elem := request.find(op)) is not None and len(elem):
                operation, tag = op.lower(), elem[0].tag
                break
        self.requests.append((operation, tag))

        def reply(body: str, status: int | None = None) -> AiohttpClientMockResponse:
            return AiohttpClientMockResponse(
                "post", url, status=status or self.http_status,
                text=f'<?xml version="1.0" encoding="UTF-8"?><Response APIVersion="2200.1">{body}</Response>',
            )

        if self.http_status != 200:
            return reply("")
        if self.access_code:
            return reply(f'<Status code="{self.access_code}">API access denied</Status>')
        if self.auth_failures_left > 0 or user != "admin" or password != self.password:
            self.auth_failures_left = max(0, self.auth_failures_left - 1)
            return reply("<Login><status>Authentication Failure</status></Login>")
        login = "<Login><status>Authentication Successful</status></Login>"

        if tag in self.broken_tags or (operation == "get" and tag in self.broken_gets):
            return reply(f'{login}<Status code="500">Internal error</Status>')

        if operation == "get":
            if code := self.fail_tags.get(tag):
                # 599: the answer to an account without the right, SFOS 22.0.3 (#151)
                text = "You do not have permission for the requested entity" if code == "599" else "failed"
                return reply(f'{login}<{tag} transactionid=""><Status code="{code}">{text}</Status></{tag}>')
            records = self.records.get(tag, [])
            if not records:  # as SFOS answers: no code, only this text
                return reply(f'{login}<{tag} transactionid=""><Status>{self.empty_marker}</Status></{tag}>')
            # as SFOS sends records: transactionid attribute, pretty-printed
            body = "".join(
                _to_xml(tag, rec).replace(f"<{tag}>", f'\n  <{tag} transactionid="">', 1)
                .replace("><", ">\n    <")
                for rec in records
            )
            return reply(login + body + "\n")

        if operation == "set":
            elem = request.find(f"Set/{tag}")
            assert elem is not None
            if (code := self.set_codes.get(tag)) == "599":  # no right to write, SFOS 22.0.3 (#151)
                return reply(f'{login}<{tag} transactionid=""><Status code="599">Not having privilege to add/modify configuration.</Status></{tag}>')
            if code:
                return reply(f'{login}<{tag} transactionid=""><Status code="{code}">Maximum limit reached for entity.</Status></{tag}>')
            if tag in self.reject_sets:
                return reply(f'{login}<{tag} transactionid=""><Status code="500">Operation failed</Status></{tag}>')
            set_op = request.find("Set").get("operation", "")  # type: ignore[union-attr]
            self.set_operations.append(set_op)
            if tag in self.ignore_sets:
                return reply(f'{login}<{tag} transactionid=""><Status code="200">Configuration applied successfully.</Status></{tag}>')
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
            new = _from_xml(elem)
            records = self.records.setdefault(tag, [])
            index = next(
                (i for i, rec in enumerate(records) if rec.get("Name") == new.get("Name")), None
            )
            # IP and MAC hosts share one name namespace: adding a MACHost with
            # the name of an IP host or a MAC host answers the same 502
            # (field data, SFOS 22.0.1 MR-1, #52).
            namespace = _SHARED_NAMES.get(tag, (tag,))
            taken = any(
                rec.get("Name") == new.get("Name")
                for other in namespace for rec in self.records.get(other, [])
            )
            if set_op == "add" and taken:
                return reply(f'{login}<{tag} transactionid=""><Status code="502">Operation failed. Entity having same name already exists.</Status></{tag}>')
            if missing := [f for f in MANDATORY.get(tag, ("Name",)) if f not in new]:
                params = "".join(f"<Params>/{tag}/{f}</Params>" for f in missing)
                return reply(f'{login}<{tag} transactionid=""><Status code="501">Configuration parameters validation failed.</Status>{params}</{tag}>')
            if index is not None and set_op == "update" and _is_default(records[index]):
                return reply(f'{login}<{tag} transactionid=""><Status code="528">Trying to update default entities which are not editable.</Status></{tag}>')
            if index is None and set_op == "update":
                return reply(f'{login}<{tag} transactionid=""><Status code="500">Operation could not be performed on Entity.</Status></{tag}>')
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
            if tag in self.break_gets_after_set:
                self.broken_gets.add(tag)
            return reply(f'{login}<{tag} transactionid=""><Status code="200">Configuration applied successfully.</Status></{tag}>')

        return reply(login)
