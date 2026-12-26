"""What the account on the firewall needs: areas of its admin profile (#233).

One table for everything that depends on rights: the messages naming the
area a refused request needs, and the profile the setup creates.

Every entry is measured with a restricted account, object type by object
type, on SFOS 22.0.3 and 22.0.1 MR-1 (#151, #233): a type is refused with 599
without its right and works with this right alone. The exceptions are the
wireless and IPsec writes: they were only measured with names that don't
exist, where the right changes the answer from 599 to "does not exist".
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from .const import (
    XML_TAG_DHCP_SERVER,
    XML_TAG_FIREWALL_RULE,
    XML_TAG_INTERFACE,
    XML_TAG_IP_HOST,
    XML_TAG_IP_HOST_GROUP,
    XML_TAG_IPSEC_ACTION,
    XML_TAG_MAC_HOST,
    XML_TAG_NAT_RULE,
    XML_TAG_URL_GROUP,
    XML_TAG_WEB_FILTER,
    XML_TAG_WIRELESS_STATUS,
    XML_TAG_ZONE,
)


@dataclass(frozen=True, slots=True)
class Area:
    """An area of the admin profile, or one item of an area.

    ``path`` is its place in <AdministrationProfile>. ``label`` is what the
    English web admin calls it under Profiles > Device access.
    """

    path: tuple[str, ...]
    label: str


RULES = Area(("Firewall",), "Rules and policies")
OBJECTS = Area(("Objects",), "Objects")
NETWORK = Area(("Network",), "Network")
WEB_FILTER = Area(("WebFilter",), "Web & content filter")
# The labels of these two are derived from the API names and a German web
# admin ("WLAN-Netzwerke", "Tunnel verbinden"), not read in an English one.
WIRELESS = Area(
    ("WirelessProtection", "WirelessProtectionNetworkNetwork"),
    "Wireless protection > Wireless networks",
)
VPN = Area(("VPN", "ConnectTunnel"), "VPN > Connect tunnel")

#: Areas that have to be at least "Read-only" for everything the integration
#: reads. WirelessNetworks and BackupRestore need no right of their own.
READ_AREAS = (RULES, OBJECTS, NETWORK, WEB_FILTER)

#: Object type → area that opens it with "Read-only".
READ_AREA_OF_TAG = {
    XML_TAG_FIREWALL_RULE: RULES,
    XML_TAG_NAT_RULE:      RULES,
    XML_TAG_IP_HOST:       OBJECTS,
    XML_TAG_IP_HOST_GROUP: OBJECTS,
    XML_TAG_MAC_HOST:      OBJECTS,
    XML_TAG_INTERFACE:     NETWORK,
    XML_TAG_DHCP_SERVER:   NETWORK,
    XML_TAG_ZONE:          NETWORK,
    XML_TAG_WEB_FILTER:    WEB_FILTER,
    XML_TAG_URL_GROUP:     WEB_FILTER,
}


class WriteFunction(StrEnum):
    """What the user can allow Home Assistant to change, one by one."""

    RULES = "rules"            # rule switches, rule sources, parental control
    OBJECTS = "objects"        # IP host groups, MAC hosts, children's lists
    WEB_FILTER = "web_filter"  # web filter switches, URL groups
    WIRELESS = "wireless"      # wireless network switches
    VPN = "vpn"                # IPsec connection switches


#: Area that has to be "Read-write" for each function.
WRITE_AREA = {
    WriteFunction.RULES:      RULES,
    WriteFunction.OBJECTS:    OBJECTS,
    WriteFunction.WEB_FILTER: WEB_FILTER,
    WriteFunction.WIRELESS:   WIRELESS,
    WriteFunction.VPN:        VPN,
}

#: Type sent in a <Set> → function it belongs to.
FUNCTION_OF_TAG = {
    XML_TAG_FIREWALL_RULE:   WriteFunction.RULES,
    XML_TAG_IP_HOST:         WriteFunction.OBJECTS,
    XML_TAG_IP_HOST_GROUP:   WriteFunction.OBJECTS,
    XML_TAG_MAC_HOST:        WriteFunction.OBJECTS,
    XML_TAG_WEB_FILTER:      WriteFunction.WEB_FILTER,
    XML_TAG_URL_GROUP:       WriteFunction.WEB_FILTER,
    XML_TAG_WIRELESS_STATUS: WriteFunction.WIRELESS,
    XML_TAG_IPSEC_ACTION:    WriteFunction.VPN,
}


def read_label(tag: str) -> str:
    """The area to open for reading ``tag``, or the type's name if unknown."""
    area = READ_AREA_OF_TAG.get(tag)
    return tag if area is None else area.label


def write_label(tag: str) -> str:
    """The area to open for changing ``tag``, or the type's name if unknown."""
    function = FUNCTION_OF_TAG.get(tag)
    return tag if function is None else WRITE_AREA[function].label
