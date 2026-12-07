"""Actions: block or unblock a site (URL group) or a device (IP host group),
and add or remove a host object in a firewall rule's source networks.

The integration does not create rules. The user prepares the firewall once:
a web filter URL group used by a web policy (for sites), or an IP host group
used as the source of a drop/reject rule (for devices). The actions then only
change the membership of that group, with the same read-modify-write as the
switches (sophos_client._modify_record).

They change the firewall's configuration, so they need the "Allow changes"
option and, when a user calls them, an administrator, like the switches.
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Coroutine
from typing import Any, NoReturn

import voluptuous as vol
from homeassistant.config_entries import ConfigEntry, ConfigEntryState
from homeassistant.core import HomeAssistant, ServiceCall, ServiceResponse, SupportsResponse
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.util.json import JsonValueType

from .const import CONF_WRITE_ACCESS, DOMAIN
from .entity import async_require_admin, build_unique_id
from .mac_hosts import mac_host_name
from .sophos_client import SophosClient, SophosError, SophosNotFoundError, SophosWriteError

ATTR_CONFIG_ENTRY_ID = "config_entry_id"
ATTR_URL_GROUP = "url_group"
ATTR_URL = "url"
ATTR_HOST_GROUP = "host_group"
ATTR_IP_ADDRESS = "ip_address"
ATTR_HOST_NAME = "host_name"
ATTR_RULE = "rule"
ATTR_NETWORK = "network"
ATTR_RULE_ENTITY = "rule_entity"
ATTR_NETWORK_DEVICE = "network_device"

SERVICE_BLOCK_URL = "block_url"
SERVICE_UNBLOCK_URL = "unblock_url"
SERVICE_BLOCK_DEVICE = "block_device"
SERVICE_UNBLOCK_DEVICE = "unblock_device"
SERVICE_ADD_TO_RULE = "add_to_rule"
SERVICE_REMOVE_FROM_RULE = "remove_from_rule"

# SFOS accepts domain names only in URL groups: "You must enter a valid domain
# name. Regular expressions aren't allowed." (SFOS 22 help); Sophos' migration
# utility keeps "simple domain tokens (A-Za-z0-9.-)"; max 250 characters.
# Labels must not start or end with a hyphen (RFC 1123). Names with other
# characters (underscore, umlauts) are refused rather than guessed at.
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_DOMAIN_RE = re.compile(rf"^(?=.{{1,250}}$){_LABEL}(\.{_LABEL})+$")
# IP host names: max 50 characters, no comma, not starting with "#" (API docs
# allow 60; Sophos' migration utility truncates to 50).
_HOST_NAME_RE = re.compile(r"^[^#,\x00-\x1f][^,\x00-\x1f]{0,49}$")


def _domain(value: Any) -> str:
    text = str(value).strip().lower()
    if text.startswith(("http://", "https://")):
        text = text.split("://", 1)[1]
    text = re.split(r"[/?#]", text, maxsplit=1)[0].rstrip(".")
    if not _DOMAIN_RE.match(text):
        raise vol.Invalid("expected a domain name such as example.com")
    return text


def _ipv4(value: Any) -> str:
    try:
        return str(ipaddress.IPv4Address(str(value).strip()))
    except ValueError as err:
        raise vol.Invalid("expected an IPv4 address") from err


def _host_name(value: Any) -> str:
    text = str(value).strip()
    if not _HOST_NAME_RE.match(text):
        raise vol.Invalid("host name: max. 50 characters, no comma, not starting with #")
    return text


_ENTRY: dict[vol.Marker, Any] = {vol.Required(ATTR_CONFIG_ENTRY_ID): cv.string}
URL_SCHEMA = vol.Schema(
    {**_ENTRY, vol.Required(ATTR_URL_GROUP): cv.string, vol.Required(ATTR_URL): _domain}
)
BLOCK_DEVICE_SCHEMA = vol.Schema(
    {
        **_ENTRY,
        vol.Required(ATTR_HOST_GROUP): cv.string,
        vol.Required(ATTR_IP_ADDRESS): _ipv4,
        vol.Optional(ATTR_HOST_NAME): _host_name,
    }
)
UNBLOCK_DEVICE_SCHEMA = vol.Schema(
    {**_ENTRY, vol.Required(ATTR_HOST_GROUP): cv.string, vol.Required(ATTR_IP_ADDRESS): _ipv4}
)
# The rule and the host object can be typed (rule, network) or picked (a rule
# switch, a MAC host device); each call names exactly one of each pair. The
# text fields stay for existing automations (#52).
RULE_SCHEMA = vol.All(
    vol.Schema(
        {
            **_ENTRY,
            vol.Exclusive(ATTR_RULE, "rule"): cv.string,
            vol.Exclusive(ATTR_RULE_ENTITY, "rule"): cv.entity_id,
            vol.Exclusive(ATTR_NETWORK, "network"): cv.string,
            vol.Exclusive(ATTR_NETWORK_DEVICE, "network"): cv.string,
        }
    ),
    cv.has_at_least_one_key(ATTR_RULE, ATTR_RULE_ENTITY),
    cv.has_at_least_one_key(ATTR_NETWORK, ATTR_NETWORK_DEVICE),
)


def _entry(hass: HomeAssistant, call: ServiceCall) -> ConfigEntry:
    """The targeted entry, if it is loaded and may write."""
    entry_id = call.data[ATTR_CONFIG_ENTRY_ID]
    entry = hass.config_entries.async_get_entry(entry_id)
    if entry is None or entry.domain != DOMAIN:
        raise ServiceValidationError(
            translation_domain=DOMAIN, translation_key="entry_not_found",
            translation_placeholders={"entry_id": entry_id},
        )
    if entry.state is not ConfigEntryState.LOADED:
        raise ServiceValidationError(
            translation_domain=DOMAIN, translation_key="entry_not_loaded",
            translation_placeholders={"title": entry.title},
        )
    if not entry.options.get(CONF_WRITE_ACCESS, False):
        raise ServiceValidationError(
            translation_domain=DOMAIN, translation_key="write_access_disabled",
            translation_placeholders={"title": entry.title},
        )
    return entry


def _client(hass: HomeAssistant, call: ServiceCall) -> SophosClient:
    """The XML client of the targeted entry, if it is loaded and may write."""
    client: SophosClient = _entry(hass, call).runtime_data.xml.client
    return client


def _picked_rule(hass: HomeAssistant, entry: ConfigEntry, entity_id: str) -> str:
    """The exact rule name behind a firewall rule switch of this entry.

    Taken from the unique_id ("<entry_id>_switch_fwrule_<rule name>"), not
    the entity_id, which is slugified and loses spaces and umlauts.
    """
    prefix = build_unique_id(entry, "switch_fwrule_")
    reg_entry = er.async_get(hass).async_get(entity_id)
    if (
        reg_entry is None
        or reg_entry.platform != DOMAIN
        or reg_entry.config_entry_id != entry.entry_id
        or not reg_entry.unique_id.startswith(prefix)
    ):
        raise ServiceValidationError(
            translation_domain=DOMAIN, translation_key="not_a_rule_switch",
            translation_placeholders={"entity_id": entity_id, "title": entry.title},
        )
    return reg_entry.unique_id[len(prefix):]


def _picked_network(hass: HomeAssistant, entry: ConfigEntry, device_id: str) -> str:
    """The exact MAC host name behind a MAC host device of this entry.

    The identifier ("<entry_id>_machost_<name>") names the entry, so it also
    proves the device belongs to it (DeviceEntry.config_entries is deprecated
    since HA 2026.10; its replacement config_entry_id is missing in 2025.8,
    the oldest supported version).
    """
    device = dr.async_get(hass).async_get(device_id)
    name = mac_host_name(entry, device) if device is not None else None
    if name is None:
        raise ServiceValidationError(
            translation_domain=DOMAIN, translation_key="not_a_mac_host_device",
            translation_placeholders={"title": entry.title},
        )
    return name


def _raise(
    err: SophosError, name: str, host_name: str | None = None, network: str = ""
) -> NoReturn:
    """Translate a failed write; the firewall's code picks the message."""
    code = err.code if isinstance(err, SophosWriteError) else None
    key = {
        "528": "group_not_editable",
        "522": "group_full", "523": "group_full", "524": "group_full", "525": "group_full",
        "not_applied": "write_not_applied",
        "source_any": "source_any",
        "last_source": "last_source",
    }.get(code or "", "write_failed")
    if isinstance(err, SophosNotFoundError):
        key = "group_not_found"
    if code == "502" and host_name is not None:
        key, name = "host_name_taken", host_name
    raise HomeAssistantError(
        translation_domain=DOMAIN, translation_key=key,
        translation_placeholders={"name": name, "network": network, "error": str(err)},
    ) from err


async def _set_url(hass: HomeAssistant, call: ServiceCall, present: bool) -> ServiceResponse:
    client = _client(hass, call)
    group = call.data[ATTR_URL_GROUP]
    try:
        changed = await client.set_url_in_group(group, call.data[ATTR_URL], present)
    except SophosError as err:
        _raise(err, group)
    return {"changed": changed}


async def _block_device(hass: HomeAssistant, call: ServiceCall) -> ServiceResponse:
    client = _client(hass, call)
    group = call.data[ATTR_HOST_GROUP]
    ip = call.data[ATTR_IP_ADDRESS]
    name = call.data.get(ATTR_HOST_NAME) or f"HA {ip}"
    try:
        changed, host = await client.block_ip_in_group(group, ip, name)
    except SophosError as err:
        _raise(err, group, host_name=name)
    return {"changed": changed, "host": host}


async def _unblock_device(hass: HomeAssistant, call: ServiceCall) -> ServiceResponse:
    client = _client(hass, call)
    group = call.data[ATTR_HOST_GROUP]
    try:
        changed, hosts = await client.unblock_ip_in_group(group, call.data[ATTR_IP_ADDRESS])
    except SophosError as err:
        _raise(err, group)
    removed: list[JsonValueType] = list(hosts)
    return {"changed": changed, "hosts": removed}


async def _set_rule_source(hass: HomeAssistant, call: ServiceCall, present: bool) -> ServiceResponse:
    entry = _entry(hass, call)
    client: SophosClient = entry.runtime_data.xml.client
    if ATTR_RULE_ENTITY in call.data:
        rule = _picked_rule(hass, entry, call.data[ATTR_RULE_ENTITY])
    else:
        rule = call.data[ATTR_RULE].strip()
    if ATTR_NETWORK_DEVICE in call.data:
        network = _picked_network(hass, entry, call.data[ATTR_NETWORK_DEVICE])
    else:
        network = call.data[ATTR_NETWORK].strip()
    try:
        changed = await client.set_rule_source(rule, network, present)
    except SophosError as err:
        _raise(err, rule, network=network)
    return {"changed": changed}


def async_setup_services(hass: HomeAssistant) -> None:
    """Register the actions (once, in async_setup)."""

    async def block_url(call: ServiceCall) -> ServiceResponse:
        return await _set_url(hass, call, True)

    async def unblock_url(call: ServiceCall) -> ServiceResponse:
        return await _set_url(hass, call, False)

    async def block_device(call: ServiceCall) -> ServiceResponse:
        return await _block_device(hass, call)

    async def unblock_device(call: ServiceCall) -> ServiceResponse:
        return await _unblock_device(hass, call)

    async def add_to_rule(call: ServiceCall) -> ServiceResponse:
        return await _set_rule_source(hass, call, True)

    async def remove_from_rule(call: ServiceCall) -> ServiceResponse:
        return await _set_rule_source(hass, call, False)

    for service, handler, schema in (
        (SERVICE_BLOCK_URL, block_url, URL_SCHEMA),
        (SERVICE_UNBLOCK_URL, unblock_url, URL_SCHEMA),
        (SERVICE_BLOCK_DEVICE, block_device, BLOCK_DEVICE_SCHEMA),
        (SERVICE_UNBLOCK_DEVICE, unblock_device, UNBLOCK_DEVICE_SCHEMA),
        (SERVICE_ADD_TO_RULE, add_to_rule, RULE_SCHEMA),
        (SERVICE_REMOVE_FROM_RULE, remove_from_rule, RULE_SCHEMA),
    ):
        hass.services.async_register(
            DOMAIN, service, _admin_only(hass, handler), schema=schema,
            supports_response=SupportsResponse.OPTIONAL,
        )


def _admin_only(
    hass: HomeAssistant, handler: Callable[[ServiceCall], Coroutine[Any, Any, ServiceResponse]]
) -> Callable[[ServiceCall], Coroutine[Any, Any, ServiceResponse]]:
    """Check the caller before anything else, even the entry."""

    async def checked(call: ServiceCall) -> ServiceResponse:
        await async_require_admin(hass, call.context)
        return await handler(call)

    return checked
