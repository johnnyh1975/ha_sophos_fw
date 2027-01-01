"""What the account on the firewall needs: areas of its admin profile (#233).

One table for everything that depends on rights: the messages naming the
area a refused request needs, and the profile the setup creates.

Every entry is measured with a restricted account, object type by object
type, on SFOS 22.0.3 and 22.0.1 MR-1 (#151, #233): a type is refused with 599
without its right and works with this right alone. The exceptions are the
wireless and IPsec writes: they were only measured with names that don't
exist, where the right changes the answer from 599 to "does not exist".
The backup was measured on SFOS 22.0.3 only.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from homeassistant.const import CONF_USERNAME
from homeassistant.helpers.translation import async_get_translations

from .const import (
    CONF_ACCOUNT,
    CONF_ACCOUNT_FUNCTIONS,
    CONF_ACCOUNT_NAME,
    CONF_WRITE_ACCESS,
    DOMAIN,
    XML_TAG_BACKUP_NOW,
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

if TYPE_CHECKING:
    from homeassistant.config_entries import ConfigEntry
    from homeassistant.core import HomeAssistant


@dataclass(frozen=True, slots=True)
class Area:
    """An area of the admin profile, or one item of an area.

    ``path`` is its place in <AdministrationProfile>. ``label`` is what the
    English web admin calls it under Profiles > Device access.
    """

    path: tuple[str, ...]
    label: str

    @property
    def key(self) -> str:
        """Its name in options and translations."""
        return "_".join(self.path).lower()


RULES = Area(("Firewall",), "Rules and policies")
OBJECTS = Area(("Objects",), "Objects")
NETWORK = Area(("Network",), "Network")
WEB_FILTER = Area(("WebFilter",), "Web & content filter")
# "Wireless networks" and "Connect tunnel" as in an English web admin of
# SFOS 22.0.1 (#246). "Backup" is derived from the API name and a German web
# admin ("Sicherung"), not read in an English one.
WIRELESS = Area(
    ("WirelessProtection", "WirelessProtectionNetworkNetwork"),
    "Wireless protection > Wireless networks",
)
VPN = Area(("VPN", "ConnectTunnel"), "VPN > Connect tunnel")
BACKUP = Area(("System", "Backup"), "System > Backup")

#: Areas that have to be at least "Read-only" for everything the integration
#: reads.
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
    BACKUP = "backup"          # the "Backup now" button


#: Area that has to be "Read-write" for each function.
WRITE_AREA = {
    WriteFunction.RULES:      RULES,
    WriteFunction.OBJECTS:    OBJECTS,
    WriteFunction.WEB_FILTER: WEB_FILTER,
    WriteFunction.WIRELESS:   WIRELESS,
    WriteFunction.VPN:        VPN,
    WriteFunction.BACKUP:     BACKUP,
}

#: Type sent in a <Set> → function it belongs to.
FUNCTION_OF_TAG = {
    XML_TAG_FIREWALL_RULE:   WriteFunction.RULES,
    # Measured with a profile that had only Firewall on Read-write and
    # everything else on None: NAT rules were read and written (SFVH,
    # SFOS 22.0.1 MR-1, #67).
    XML_TAG_NAT_RULE:        WriteFunction.RULES,
    XML_TAG_IP_HOST:         WriteFunction.OBJECTS,
    XML_TAG_IP_HOST_GROUP:   WriteFunction.OBJECTS,
    XML_TAG_MAC_HOST:        WriteFunction.OBJECTS,
    XML_TAG_WEB_FILTER:      WriteFunction.WEB_FILTER,
    XML_TAG_URL_GROUP:       WriteFunction.WEB_FILTER,
    XML_TAG_WIRELESS_STATUS: WriteFunction.WIRELESS,
    XML_TAG_IPSEC_ACTION:    WriteFunction.VPN,
    XML_TAG_BACKUP_NOW:      WriteFunction.BACKUP,
}


def may_change(entry: ConfigEntry, function: WriteFunction) -> bool:
    """Whether Home Assistant may change this kind of thing on the firewall.

    *Allow changes*, and for an account the setup created also the right the
    user gave it. Of an account made by hand the rights are not known; it is
    asked, and a refused change names the area.
    """
    return entry.options.get(CONF_WRITE_ACCESS, False) and not lacks_right(entry, function)


def own_account(entry: ConfigEntry) -> Mapping[str, Any] | None:
    """The account the setup created, if the entry logs in with it.

    After a change to another login the entry may still hold the names of
    other objects of the setup, the SNMP user for example. Version 1.5 kept
    the account as it was, so the login decides.
    """
    account: Mapping[str, Any] | None = entry.data.get(CONF_ACCOUNT)
    if not account or account[CONF_ACCOUNT_NAME] != entry.data.get(CONF_USERNAME):
        return None
    return account


def lacks_right(entry: ConfigEntry, function: WriteFunction) -> bool:
    """Whether the account the setup created was made without this right."""
    account = own_account(entry)
    return account is not None and function not in account[CONF_ACCOUNT_FUNCTIONS]


def rights_text(entry: ConfigEntry, key: str) -> str:
    """The text that says how to give the account a right.

    The rights of an account made by hand are changed on the firewall. Those
    of an account Home Assistant made are changed under *Reconfigure*, which
    also writes the whole profile again: a right given on the firewall would
    be gone after the next change there. Such a text has the key of the other
    one and ``_ha_account``.
    """
    return key if own_account(entry) is None else f"{key}_ha_account"


async def async_function_names(
    hass: HomeAssistant, functions: Iterable[WriteFunction]
) -> list[str]:
    """What *Reconfigure* calls these functions.

    Home Assistant translates only whole texts for the reader, not what is
    filled in, so the names come in the language of the installation.
    """
    texts = await async_get_translations(hass, hass.config.language, "config", {DOMAIN})
    path = f"component.{DOMAIN}.config.step.scope_rights.sections.details.data."
    return [texts.get(path + function, WRITE_AREA[function].label) for function in functions]


async def async_not_allowed(
    hass: HomeAssistant, entry: ConfigEntry, key: str, area: str
) -> tuple[str, str]:
    """Text and ``{area}`` for a change the firewall refused for want of a right.

    With an account Home Assistant made the page names functions, so the text
    does too, not the area of the profile.
    """
    if own_account(entry) is not None:
        for function, its_area in WRITE_AREA.items():
            if its_area.label == area:
                area, = await async_function_names(hass, [function])
                break
    return rights_text(entry, key), area


def read_label(tag: str) -> str:
    """The area to open for reading ``tag``, or the type's name if unknown."""
    area = READ_AREA_OF_TAG.get(tag)
    return tag if area is None else area.label


def write_label(tag: str) -> str:
    """The area to open for changing ``tag``, or the type's name if unknown."""
    function = FUNCTION_OF_TAG.get(tag)
    return tag if function is None else WRITE_AREA[function].label
