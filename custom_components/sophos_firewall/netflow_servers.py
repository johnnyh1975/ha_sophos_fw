"""The firewall's list of NetFlow servers (#125).

<NetFlowConfiguration> is one record for all servers. Measured with SFOS
22.0.3 (26. and 27.12.2026):

- A <Get> returns one <Server> with the fields of all servers, each repeated
  once per server: ServerName, ServerName, NetflowServer, NetflowServer, ...
- A <Set operation="update"> with one <Server> per server replaces the whole
  list, in 13 to 15 s. An empty record empties it, and an update also adds
  the first server.
- For an empty list the answer to a <Get> has no <NetFlowConfiguration>.

So adding or removing one server means writing all others back. Whatever
can't be read without doubt is therefore an error, never "none there". What a
<Get> answers while somebody else changes the list is not measured.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Iterable
from dataclasses import astuple, dataclass

from .const import XML_TAG_NETFLOW
from .sophos_client import SophosAPIError, SophosWriteError

#: Sophos documentation, "NetFlow configuration": at most five servers.
MAX_SERVERS = 5
_FIELDS = ("ServerName", "NetflowServer", "NetflowServerPort")


@dataclass(frozen=True, slots=True)
class NetflowServer:
    """One line of the list."""

    name: str
    address: str
    port: str

    @property
    def label(self) -> str:
        """All of it, for the account and the notices: a server of this name
        that sends elsewhere is not ours."""
        return f"{self.name} ({self.address}:{self.port})"


NetflowServers = tuple[NetflowServer, ...]


def parse(record: ET.Element) -> NetflowServers:
    """The servers in a record, whichever way they are laid out."""
    columns = [[e.text or "" for e in record.iter(field)] for field in _FIELDS]
    known = {XML_TAG_NETFLOW, "Server", *_FIELDS}
    rows = list(zip(*columns, strict=False))
    # An empty list has no record at all, so one without servers is unclear too.
    if (
        not rows or len({len(column) for column in columns}) != 1
        or any(elem.tag not in known for elem in record.iter())
        # Spaces around a value might not survive being written back.
        or not all(value and value == value.strip() for row in rows for value in row)
    ):
        raise SophosAPIError("The NetFlow servers on the firewall can't be read without doubt")
    return tuple(NetflowServer(*row) for row in rows)


class NoPlaceError(SophosAPIError):
    """The list can't take the server. ``reason``: the key of the form error."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def body(servers: Iterable[NetflowServer]) -> str:
    """The record with exactly these servers."""
    record = ET.Element(XML_TAG_NETFLOW)
    for server in servers:
        elem = ET.SubElement(record, "Server")
        for field, value in zip(_FIELDS, astuple(server), strict=True):
            ET.SubElement(elem, field).text = value
    return ET.tostring(record, encoding="unicode", short_empty_elements=False)


def with_server(servers: NetflowServers, new: NetflowServer) -> NetflowServers:
    """The list with one more server, or an error if that can't be."""
    for server in servers:
        if server.name.casefold() == new.name.casefold():
            raise SophosAPIError(f"the firewall has a NetFlow server {new.name!r} by now")
        if (server.address, server.port) == (new.address, new.port):
            raise NoPlaceError(
                "netflow_server_exists",
                f"the NetFlow server {server.name!r} on the firewall already sends to "
                f"{new.address}, port {new.port}",
            )
    if len(servers) >= MAX_SERVERS:
        raise NoPlaceError(
            "netflow_servers_full",
            f"the firewall already has {MAX_SERVERS} NetFlow servers, its limit",
        )
    return (*servers, new)


def without_server(servers: NetflowServers, label: str) -> NetflowServers:
    """The list without this very server (see ``NetflowServer.label``)."""
    return tuple(server for server in servers if server.label != label)


def resembles(server: NetflowServer, label: str) -> bool:
    """Whether this may be ours, changed by hand: it still sends to the same
    place, or has our name and still sends to Home Assistant."""
    return label.startswith(f"{server.name} ({server.address}:") or label.endswith(
        f" ({server.address}:{server.port})"
    )


class NetflowLostError(SophosWriteError):
    """Servers that were to stay are missing after a change."""

    def __init__(self, lost: list[str], now: NetflowServers) -> None:
        super().__init__(
            "these NetFlow servers are missing on the firewall now, please check them under "
            f"Administration > NetFlow configuration: {', '.join(lost)}",
            code="not_applied",
        )
        self.lost, self.now = lost, now


def is_applied(now: NetflowServers, before: NetflowServers, wanted: NetflowServers) -> bool:
    """Whether a change arrived. Servers that somebody else added meanwhile
    don't matter."""
    return set(wanted) <= set(now) and not (set(before) - set(wanted)) & set(now)
