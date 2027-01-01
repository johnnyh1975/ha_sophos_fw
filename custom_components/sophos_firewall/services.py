"""Actions: block or unblock a site (URL group) or a device (IP host group),
add or remove a host object in a firewall rule's source networks, and create
a MAC host for a device.

The integration does not create rules. The user prepares the firewall once:
a web filter URL group used by a web policy (for sites), or an IP host group
used as the source of a drop/reject rule (for devices). The actions then only
change the membership of that group, with the same read-modify-write as the
switches (sophos_client._modify_record).

They change the firewall's configuration, so they need the "Allow changes"
option and, when a user calls them, an administrator, like the switches.
"""
from __future__ import annotations

import asyncio
import contextlib
import inspect
import ipaddress
import logging
import re
from collections.abc import Callable, Coroutine, Mapping
from datetime import timedelta
from typing import Any, NoReturn

import voluptuous as vol
from homeassistant.config_entries import ConfigEntry, ConfigEntryState
from homeassistant.const import ATTR_ENTITY_ID
from homeassistant.core import HomeAssistant, ServiceCall, ServiceResponse, SupportsResponse
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.service import async_extract_entity_ids
from homeassistant.util.json import JsonValueType

from .changes import (
    KIND_HOST_GROUP,
    KIND_MAC_HOST,
    KIND_PORT_FORWARD,
    KIND_RULE_SOURCE,
    KIND_URL_GROUP,
    async_fire_change,
)
from .const import CONF_PROTECTED_FORWARDS, CONF_WRITE_ACCESS, DOMAIN, EP_MAC_HOSTS, EP_NAT_RULES
from .entity import async_require_admin, build_unique_id
from .issues import ISSUE_TYPED_NAMES_REMOVED, async_raise_issue, typed_names_removed
from .mac_hosts import mac_host_name
from .models import NatRule
from .nat import forwarded_servers, write_order
from .rights import WRITE_AREA, WriteFunction, async_not_allowed, may_change
from .sophos_client import (
    SophosAuthError,
    SophosClient,
    SophosError,
    SophosNotFoundError,
    SophosWriteError,
)

_LOGGER = logging.getLogger(__name__)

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
ATTR_MAC = "mac"
ATTR_DEVICE = "device"
ATTR_NAME = "name"

SERVICE_BLOCK_URL = "block_url"
SERVICE_UNBLOCK_URL = "unblock_url"
SERVICE_BLOCK_DEVICE = "block_device"
SERVICE_UNBLOCK_DEVICE = "unblock_device"
SERVICE_ADD_TO_RULE = "add_to_rule"
SERVICE_REMOVE_FROM_RULE = "remove_from_rule"
SERVICE_CREATE_MAC_HOST = "create_mac_host"
SERVICE_CREATE_MAC_HOST_FROM_DEVICE = "create_mac_host_from_device"
SERVICE_SET_INTERNET_ACCESS = "set_internet_access"
SERVICE_SET_PORT_FORWARD = "set_port_forward"
ATTR_PORT_FORWARD = "port_forward"
ATTR_OPEN = "open"
ATTR_PROTECTED = "protected"
ATTR_ALLOWED = "allowed"
ATTR_DURATION = "duration"
#: Longest timed change: a week covers "until Monday" (R19).
MAX_DURATION = timedelta(days=7)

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
# MAC host names: max. 60 characters (Sophos API docs "Add/Edit Mac Host",
# SFOS 21.0), no comma (field data, SFOS 22.0.1 MR-1, #52). Control
# characters are refused as for IP hosts.
_MAC_HOST_NAME_RE = re.compile(r"^[^,\x00-\x1f]{1,60}$")
# Six hex octets with ":" or "-" (one kind throughout).
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}([:-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}$")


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


def _mac(value: Any) -> str:
    """Uppercase with colons: the format SFOS stores MAC hosts in (#49)."""
    text = str(value).strip()
    if not _MAC_RE.match(text):
        raise vol.Invalid("expected a MAC address such as 02:00:5E:10:00:01")
    return text.replace("-", ":").upper()


def _valid_mac_host_name(text: str) -> bool:
    return bool(_MAC_HOST_NAME_RE.match(text))


def _mac_host_name(value: Any) -> str:
    text = str(value).strip()
    if not _valid_mac_host_name(text):
        raise vol.Invalid("name: max. 60 characters, no comma")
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
# The rule and the host objects are picked: a rule switch and MAC host
# devices, all in one write (#165). 1.5.0 still took a typed rule or host
# name; a call with one gets past the schema only to be refused with a
# message that says what to change (_refuse_typed_names).
_PICKED_RULE_SCHEMA = vol.Schema(
    {
        **_ENTRY,
        vol.Required(ATTR_RULE_ENTITY): cv.entity_id,
        vol.Required(ATTR_NETWORK_DEVICE): vol.All(
            cv.ensure_list, [cv.string], vol.Length(min=1)
        ),
    }
)
_TYPED_NAMES = (ATTR_RULE, ATTR_NETWORK)
_TYPED_RULE_SCHEMA = vol.Schema(_ENTRY, extra=vol.ALLOW_EXTRA)


def _rule_schema(data: dict[str, Any]) -> dict[str, Any]:
    typed = any(field in data for field in _TYPED_NAMES)
    checked: dict[str, Any] = (_TYPED_RULE_SCHEMA if typed else _PICKED_RULE_SCHEMA)(data)
    return checked


RULE_SCHEMA = vol.All(dict, _rule_schema)


# The MAC is typed, or taken from a picked device of any integration (#52).
# Two actions rather than two exclusive fields: the action form cannot show
# that only one of them may be filled in.
CREATE_MAC_HOST_SCHEMA = vol.Schema(
    {**_ENTRY, vol.Required(ATTR_MAC): _mac, vol.Optional(ATTR_NAME): _mac_host_name}
)
CREATE_MAC_HOST_FROM_DEVICE_SCHEMA = vol.Schema(
    {**_ENTRY, vol.Required(ATTR_DEVICE): cv.string, vol.Optional(ATTR_NAME): _mac_host_name}
)



def _duration(value: Any) -> timedelta:
    period: timedelta = cv.time_period(value)
    if not timedelta(minutes=1) <= period <= MAX_DURATION:
        raise vol.Invalid("duration must be between 1 minute and 7 days")
    return period


# Parental control (R19): the targets are "Internet access" switches.
SET_INTERNET_ACCESS_SCHEMA = vol.Schema(
    cv.make_entity_service_schema(
        {vol.Required(ATTR_ALLOWED): cv.boolean, vol.Optional(ATTR_DURATION): _duration}
    )
)

# Port forwards (#67): the server is picked, by its switch or, for a protected
# server, one of its sensors, not typed (#287 review, as for the rule actions,
# #284). "protected" must be given for a server on the protected list.
SET_PORT_FORWARD_SCHEMA = vol.Schema(
    {
        **_ENTRY,
        vol.Required(ATTR_PORT_FORWARD): cv.entity_id,
        vol.Required(ATTR_OPEN): cv.boolean,
        vol.Optional(ATTR_DURATION): _duration,
        vol.Optional(ATTR_PROTECTED, default=False): cv.boolean,
    }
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


async def _raise(
    hass: HomeAssistant, entry: ConfigEntry,
    err: SophosError, name: str, host_name: str | None = None, network: str = ""
) -> NoReturn:
    """Translate a failed write; the firewall's code picks the message."""
    code = err.code if isinstance(err, SophosWriteError) else None
    area = (err.area if isinstance(err, SophosWriteError) else None) or ""
    key = {
        "528": "group_not_editable",
        "522": "group_full", "523": "group_full", "524": "group_full", "525": "group_full",
        "not_applied": "write_not_applied",
        "599": "write_not_allowed",
        "source_any": "source_any",
        "last_source": "last_source",
    }.get(code or "", "write_failed")
    if isinstance(err, SophosNotFoundError):
        key = "group_not_found"
    if isinstance(err, SophosAuthError):
        key = "login_rejected"
    if code == "502" and host_name is not None:
        key, name = "host_name_taken", host_name
    if key == "write_not_allowed":
        key, area = await async_not_allowed(hass, entry, key, area)
    raise HomeAssistantError(
        translation_domain=DOMAIN, translation_key=key,
        translation_placeholders={
            "name": name, "network": network, "error": str(err), "area": area,
        },
    ) from err


async def _set_url(hass: HomeAssistant, call: ServiceCall, present: bool) -> ServiceResponse:
    entry = _entry(hass, call)
    client: SophosClient = entry.runtime_data.xml.client
    group = call.data[ATTR_URL_GROUP]
    try:
        changed = await client.set_url_in_group(group, call.data[ATTR_URL], present)
    except SophosError as err:
        await _raise(hass, entry, err, group)
    if changed:
        async_fire_change(
            hass, entry, KIND_URL_GROUP, group, context=call.context,
            details={"url": call.data[ATTR_URL], "added": present},
        )
    return {"changed": changed}


async def _block_device(hass: HomeAssistant, call: ServiceCall) -> ServiceResponse:
    entry = _entry(hass, call)
    client: SophosClient = entry.runtime_data.xml.client
    group = call.data[ATTR_HOST_GROUP]
    ip = call.data[ATTR_IP_ADDRESS]
    name = call.data.get(ATTR_HOST_NAME) or f"HA {ip}"
    try:
        changed, host = await client.block_ip_in_group(group, ip, name)
    except SophosError as err:
        await _raise(hass, entry, err, group, host_name=name)
    if changed:
        async_fire_change(
            hass, entry, KIND_HOST_GROUP, group, context=call.context,
            details={"ip_address": ip, "added": True},
        )
    return {"changed": changed, "host": host}


async def _unblock_device(hass: HomeAssistant, call: ServiceCall) -> ServiceResponse:
    entry = _entry(hass, call)
    client: SophosClient = entry.runtime_data.xml.client
    group = call.data[ATTR_HOST_GROUP]
    try:
        changed, hosts = await client.unblock_ip_in_group(group, call.data[ATTR_IP_ADDRESS])
    except SophosError as err:
        await _raise(hass, entry, err, group)
    if changed:
        async_fire_change(
            hass, entry, KIND_HOST_GROUP, group, context=call.context,
            details={"ip_address": call.data[ATTR_IP_ADDRESS], "added": False},
        )
    removed: list[JsonValueType] = list(hosts)
    return {"changed": changed, "hosts": removed}


async def _set_rule_source(hass: HomeAssistant, call: ServiceCall, present: bool) -> ServiceResponse:
    entry = _entry(hass, call)
    client: SophosClient = entry.runtime_data.xml.client
    _refuse_typed_names(hass, entry, call)
    rule = _picked_rule(hass, entry, call.data[ATTR_RULE_ENTITY])
    # Every device is checked before anything is written: one that is
    # not a MAC host of this entry refuses the whole call (#165).
    networks = [_picked_network(hass, entry, d) for d in call.data[ATTR_NETWORK_DEVICE]]
    try:
        per_network = await client.set_rule_source(rule, networks, present)
    except SophosError as err:
        await _raise(hass, entry, err, rule, network=", ".join(dict.fromkeys(networks)))
    result: dict[str, JsonValueType] = dict(per_network)
    if changed_networks := [name for name, changed in per_network.items() if changed]:
        async_fire_change(
            hass, entry, KIND_RULE_SOURCE, rule, context=call.context,
            details={"networks": changed_networks, "added": present},
        )
    return {"changed": any(per_network.values()), "networks": result}


def _refuse_typed_names(hass: HomeAssistant, entry: ConfigEntry, call: ServiceCall) -> None:
    """Typed rule and host names went with 1.6.0 (#165).

    An automation from before stops here, with nothing written. The repair
    issue tells about it where someone looks who doesn't read the log.
    """
    if not any(field in call.data for field in _TYPED_NAMES):
        return
    async_raise_issue(
        hass, entry, typed_names_removed(call.service),
        text=ISSUE_TYPED_NAMES_REMOVED, action=call.service,
    )
    raise ServiceValidationError(
        translation_domain=DOMAIN, translation_key="typed_names_removed",
        translation_placeholders={"action": f"{DOMAIN}.{call.service}"},
    )


def _picked_device_mac(hass: HomeAssistant, device_id: str) -> tuple[str, str | None]:
    """The single MAC of a picked device and its name (user-set name first)."""
    device = dr.async_get(hass).async_get(device_id)
    if device is None:
        raise ServiceValidationError(
            translation_domain=DOMAIN, translation_key="device_not_found",
        )
    macs = {mac for kind, mac in device.connections if kind == dr.CONNECTION_NETWORK_MAC}
    label = device.name_by_user or device.name
    if len(macs) != 1:
        raise ServiceValidationError(
            translation_domain=DOMAIN,
            translation_key="device_no_mac" if not macs else "device_several_macs",
            translation_placeholders={"device": label or device_id},
        )
    try:
        mac = _mac(next(iter(macs)))
    except vol.Invalid as err:  # a connection that is no Ethernet MAC
        raise ServiceValidationError(
            translation_domain=DOMAIN, translation_key="device_no_mac",
            translation_placeholders={"device": label or device_id},
        ) from err
    return mac, label.strip() if label else None


async def _create_mac_host(hass: HomeAssistant, call: ServiceCall) -> ServiceResponse:
    entry = _entry(hass, call)
    coordinator = entry.runtime_data.xml
    client: SophosClient = coordinator.client
    name: str | None = call.data.get(ATTR_NAME)
    if ATTR_DEVICE in call.data:
        mac, device_name = _picked_device_mac(hass, call.data[ATTR_DEVICE])
        if name is None and device_name is not None:
            if not _valid_mac_host_name(device_name):
                raise ServiceValidationError(
                    translation_domain=DOMAIN, translation_key="device_name_invalid",
                    translation_placeholders={"device": device_name},
                )
            name = device_name
    else:
        mac = call.data[ATTR_MAC]
    name = name or f"HA {mac}"
    try:
        changed, host = await client.create_mac_host(mac, name)
    except SophosWriteError as err:
        if err.code == "502":  # any IP or MAC host already has this name (#52)
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key="mac_host_name_taken",
                translation_placeholders={"name": name},
            ) from err
        await _raise(hass, entry, err, name)
    except SophosError as err:
        await _raise(hass, entry, err, name)
    if changed:
        async_fire_change(
            hass, entry, KIND_MAC_HOST, host, context=call.context,
            details={"mac_address": mac},
        )
    # MAC hosts are in the static tier (30 min): show the new one right away
    if changed and coordinator.endpoint_configured(EP_MAC_HOSTS):
        coordinator.async_schedule_refresh_endpoints(EP_MAC_HOSTS)
    return {"changed": changed, "host": host}


async def _targets(hass: HomeAssistant, call: ServiceCall) -> set[str]:
    """The entities a call targets, areas and devices expanded.

    The helper lost its ``hass`` argument after HA 2025.8 (the call carries
    it now); both forms are supported.
    """
    extract: Any = async_extract_entity_ids
    if "hass" in inspect.signature(extract).parameters:
        return set(await extract(hass, call))
    return set(await extract(call))


async def _set_internet_access(hass: HomeAssistant, call: ServiceCall) -> None:
    """Allow or block parental-control children, optionally for a while (R19).

    Every entity named directly must be an "Internet access" switch of a
    loaded entry. From devices and areas only those switches are taken, as
    Home Assistant's own entity actions do: a child's device also holds its
    pause button and MAC address sensor (#192 review, finding 4). The
    children of one block rule are written in one write (#268), and each
    undoes its change when the time is up.
    """
    registry = er.async_get(hass)
    named = set(call.data.get(ATTR_ENTITY_ID) or ())
    switches = []
    for entity_id in sorted(await _targets(hass, call)):
        switch = None
        entity = registry.async_get(entity_id)
        if entity is not None and entity.platform == DOMAIN and entity.domain == "switch":
            entry = hass.config_entries.async_get_entry(entity.config_entry_id or "")
            if entry is not None and entry.state is ConfigEntryState.LOADED:
                prefix = build_unique_id(entry, "internet_access_")
                if entity.unique_id.startswith(prefix):
                    name = entity.unique_id.removeprefix(prefix)
                    switch = entry.runtime_data.internet_access.get(name)
        if switch is None:
            if entity_id not in named:
                continue
            raise ServiceValidationError(
                translation_domain=DOMAIN,
                translation_key="not_internet_access",
                translation_placeholders={"entity": entity_id},
            )
        switches.append(switch)
    if not switches:
        raise ServiceValidationError(
            translation_domain=DOMAIN, translation_key="no_internet_access_target",
        )
    # Every target's rights first: a user allowed on one firewall but not
    # on another must get nothing written, not half (#185 review).
    for switch in switches:
        await async_require_admin(hass, call.context, switch.coordinator.config_entry)
    allowed: bool = call.data[ATTR_ALLOWED]
    duration: timedelta | None = call.data.get(ATTR_DURATION)
    # All changes are queued before a writer runs, so the children of one
    # rule meet in one write (#268 review, point 1).
    with contextlib.ExitStack() as stack:
        for writer in {switch.access_writer for switch in switches}:
            stack.enter_context(writer.held())
        changes = [switch.async_begin_access(allowed, duration, call.context) for switch in switches]
    results = await asyncio.gather(*changes, return_exceptions=True)
    failed = [result for result in results if isinstance(result, BaseException)]
    if not failed:
        return
    done = [
        switch.entity_id for switch, result in zip(switches, results, strict=True)
        if not isinstance(result, BaseException)
    ]
    if not done:
        raise _one_error_for_all(failed)
    # Some went through: say which, so nobody assumes nothing changed
    # (#192 review, finding 7). Those keep their change and their timer.
    raise HomeAssistantError(
        translation_domain=DOMAIN,
        translation_key="internet_access_partly",
        translation_placeholders={"done": ", ".join(done), "error": str(failed[0])},
    ) from failed[0]


def _one_error_for_all(failed: list[BaseException]) -> BaseException:
    """Every switch failed. For the same reason: the switches' own message
    with all their names, not the first of three (#268 review, point 4); it
    claims nothing about the state and keeps the texts for a missing right
    and a rejected login (#306 review, point 2). Else the first error."""

    first = failed[0]
    errors = [
        err for err in failed
        if isinstance(err, HomeAssistantError) and "name" in (err.translation_placeholders or {})
    ]
    if len(failed) == 1 or len(errors) < len(failed):
        return first

    def reason(err: HomeAssistantError) -> tuple[str | None, tuple[tuple[str, str], ...]]:
        others = (err.translation_placeholders or {}).items()
        return err.translation_key, tuple(sorted((k, v) for k, v in others if k != "name"))

    if len({reason(err) for err in errors}) > 1:
        return first
    head = errors[0]
    names = ", ".join((err.translation_placeholders or {})["name"] for err in errors)
    combined = HomeAssistantError(
        translation_domain=head.translation_domain,
        translation_key=head.translation_key,
        translation_placeholders={**(head.translation_placeholders or {}), "name": names},
    )
    combined.__cause__ = head.__cause__
    return combined


async def _set_port_forward(hass: HomeAssistant, call: ServiceCall) -> ServiceResponse:
    """Open or close a server's port forwards, when opening optionally for a
    while (#67).

    A server with a switch goes through it, so its timer, its remembered
    rules and its state stay one. A protected server has no switch: only a
    call that says ``protected: true`` changes it (agreed in #67), always
    all its forward and loopback rules, and never timed, because protected
    means it stays as it is until somebody decides otherwise.
    """
    entry = _entry(hass, call)
    server = _picked_server(hass, entry, call.data[ATTR_PORT_FORWARD])
    is_open: bool = call.data[ATTR_OPEN]
    duration: timedelta | None = call.data.get(ATTR_DURATION)
    if not may_change(entry, WriteFunction.RULES):
        # Allow changes is on, or _entry() had refused: the account Home
        # Assistant made was set up without this function.
        key, area = await async_not_allowed(
            hass, entry, "write_not_allowed", WRITE_AREA[WriteFunction.RULES].label
        )
        raise ServiceValidationError(
            translation_domain=DOMAIN, translation_key=key,
            translation_placeholders={"name": server, "area": area},
        )
    if duration is not None and not is_open:
        raise ServiceValidationError(
            translation_domain=DOMAIN, translation_key="port_forward_duration_open_only",
        )
    protected = server in entry.options.get(CONF_PROTECTED_FORWARDS, ())
    if protected and not call.data[ATTR_PROTECTED]:
        raise ServiceValidationError(
            translation_domain=DOMAIN, translation_key="port_forward_protected",
            translation_placeholders={"name": server},
        )
    if not protected:
        switch = entry.runtime_data.port_forwards.get(server)
        if switch is None:
            # Its switch is disabled: changing the rules past it would lose
            # what it remembers, and a timer would have nobody to end it
            # (#287 review).
            raise ServiceValidationError(
                translation_domain=DOMAIN, translation_key="port_forward_switch_missing",
                translation_placeholders={"name": server},
            )
        await switch.async_set_open(is_open, duration, call.context)
        return None
    if duration is not None:
        raise ServiceValidationError(
            translation_domain=DOMAIN, translation_key="port_forward_protected_timed",
            translation_placeholders={"name": server},
        )
    xml = entry.runtime_data.xml

    def pick(rules: Mapping[str, NatRule]) -> list[str]:
        """The server's rules as read inside the write (#286 review)."""
        item = next(
            (s for s in forwarded_servers(rules.values()).values() if s.server == server), None
        )
        return write_order(item.rules, opening=is_open) if item is not None else []

    try:
        written = await xml.client.set_nat_rules_status(pick, is_open)
    except SophosError as err:
        await _raise(hass, entry, err, server)
    if written:
        async_fire_change(
            hass, entry, KIND_PORT_FORWARD, server, context=call.context,
            state="on" if is_open else "off",
        )
    xml.async_schedule_refresh_endpoints(EP_NAT_RULES)
    return None


def _picked_server(hass: HomeAssistant, entry: ConfigEntry, entity_id: str) -> str:
    """The server behind a port-forward switch or sensor of this entry.

    Taken from the unique_id: "<entry>_natsrv_<server>" for the switch,
    "<entry>_natfwd_<length>:<server>_<service>" for a sensor (nat.py), so
    the server's exact name is used, whatever the entity is called.
    """
    entity = er.async_get(hass).async_get(entity_id)
    unique_id = entity.unique_id if entity is not None and entity.platform == DOMAIN else ""
    switch, sensor = build_unique_id(entry, "natsrv_"), build_unique_id(entry, "natfwd_")
    if unique_id.startswith(switch):
        return unique_id.removeprefix(switch)
    if unique_id.startswith(sensor):
        length, _, rest = unique_id.removeprefix(sensor).partition(":")
        if length.isdigit():
            return rest[:int(length)]
    raise ServiceValidationError(
        translation_domain=DOMAIN, translation_key="not_a_port_forward",
        translation_placeholders={"entity_id": entity_id, "title": entry.title},
    )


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

    async def create_mac_host(call: ServiceCall) -> ServiceResponse:
        return await _create_mac_host(hass, call)

    async def set_internet_access(call: ServiceCall) -> None:
        await _set_internet_access(hass, call)

    async def set_port_forward(call: ServiceCall) -> ServiceResponse:
        return await _set_port_forward(hass, call)

    # Not through _admin_only: each switch checks the caller against its own
    # entry's allowed users when it writes.
    hass.services.async_register(
        DOMAIN, SERVICE_SET_INTERNET_ACCESS, set_internet_access, schema=SET_INTERNET_ACCESS_SCHEMA,
    )
    # The caller first, as for the other actions (#104); a switch checks
    # again when it writes.
    hass.services.async_register(
        DOMAIN, SERVICE_SET_PORT_FORWARD, _admin_only(hass, set_port_forward),
        schema=SET_PORT_FORWARD_SCHEMA,
    )
    for service, handler, schema in (
        (SERVICE_BLOCK_URL, block_url, URL_SCHEMA),
        (SERVICE_UNBLOCK_URL, unblock_url, URL_SCHEMA),
        (SERVICE_BLOCK_DEVICE, block_device, BLOCK_DEVICE_SCHEMA),
        (SERVICE_UNBLOCK_DEVICE, unblock_device, UNBLOCK_DEVICE_SCHEMA),
        (SERVICE_ADD_TO_RULE, add_to_rule, RULE_SCHEMA),
        (SERVICE_REMOVE_FROM_RULE, remove_from_rule, RULE_SCHEMA),
        (SERVICE_CREATE_MAC_HOST, create_mac_host, CREATE_MAC_HOST_SCHEMA),
        (SERVICE_CREATE_MAC_HOST_FROM_DEVICE, create_mac_host, CREATE_MAC_HOST_FROM_DEVICE_SCHEMA),
    ):
        hass.services.async_register(
            DOMAIN, service, _admin_only(hass, handler), schema=schema,
            supports_response=SupportsResponse.OPTIONAL,
        )


def _admin_only(
    hass: HomeAssistant, handler: Callable[[ServiceCall], Coroutine[Any, Any, ServiceResponse]]
) -> Callable[[ServiceCall], Coroutine[Any, Any, ServiceResponse]]:
    """Check the caller before anything else, even whether the entry is loaded.

    The entry is only looked up for its list of allowed users (#104): an
    unknown entry gives a user without admin rights the same refusal as a
    known one, so the check reveals nothing about which entries exist.
    """

    async def checked(call: ServiceCall) -> ServiceResponse:
        entry = hass.config_entries.async_get_entry(call.data.get(ATTR_CONFIG_ENTRY_ID, ""))
        if entry is not None and entry.domain != DOMAIN:
            entry = None
        await async_require_admin(hass, call.context, entry)
        return await handler(call)

    return checked
