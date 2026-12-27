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
can't be read without doubt is therefore an error, never "none there".
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Collection, Iterable
from dataclasses import astuple, dataclass

from .const import XML_TAG_NETFLOW
from .sophos_client import SophosAPIError

#: Sophos documentation, "NetFlow configuration": at most five servers.
MAX_SERVERS = 5
_FIELDS = ("ServerName", "NetflowServer", "NetflowServerPort")


@dataclass(frozen=True, slots=True)
class NetflowServer:
    """One line of the list."""

    name: str
    address: str
    port: str


NetflowServers = tuple[NetflowServer, ...]


def parse(record: ET.Element) -> NetflowServers:
    """The servers in a record, whichever way they are laid out."""
    columns = [[(e.text or "").strip() for e in record.iter(field)] for field in _FIELDS]
    known = {XML_TAG_NETFLOW, "Server", "Status", *_FIELDS}
    rows = list(zip(*columns, strict=False))
    if (
        len({len(column) for column in columns}) != 1
        or any(elem.tag not in known for elem in record.iter())
        or not all(all(row) for row in rows)
    ):
        raise SophosAPIError("The NetFlow servers on the firewall can't be read without doubt")
    return tuple(NetflowServer(*row) for row in rows)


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
            raise SophosAPIError(
                f"the NetFlow server {server.name!r} on the firewall already sends to "
                f"{new.address}, port {new.port}"
            )
    if len(servers) >= MAX_SERVERS:
        raise SophosAPIError(f"the firewall already has {MAX_SERVERS} NetFlow servers, its limit")
    return (*servers, new)


def without_server(servers: NetflowServers, name: str) -> NetflowServers:
    """The list without this server."""
    return tuple(server for server in servers if server.name.casefold() != name.casefold())


def same(one: Collection[NetflowServer], other: Collection[NetflowServer]) -> bool:
    """Whether two lists have the same servers; the order means nothing."""
    return sorted(map(astuple, one)) == sorted(map(astuple, other))
