"""Devices for the firewall's MAC host objects.

Every MAC host (option "MAC hosts") becomes a device of its own, named after
the object and hung under the firewall device. A host with exactly one MAC
carries it as a device connection:

* Home Assistant 2026.8 and later keep devices per config entry. A device of
  another integration with the same MAC (UniFi, Shelly, ESPHome …) stays a
  separate device, and the frontend lists the two under "Linked devices"
  (developer blog 2026-07-21 "Devices are restricted to a single config
  entry"; the linked-devices panel observed on HA 2026.11, #47).
* Before 2026.8 the device registry merges both into one device.

A MAC list (several addresses) gets no connection: it stands for several
devices, not one.

The device needs a name: on HA 2026.11 a device created without one takes the
config entry's title (field observation, #47).
"""
from __future__ import annotations

import logging
from typing import Any
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.device_registry import DeviceInfo

from .const import DOMAIN, EP_MAC_HOSTS, MANUFACTURER
from .coordinator import SophosXmlCoordinator
from .devices import all_devices, build_device_info, remove_entry_device, via_firewall
from .models import MacHost

_LOGGER = logging.getLogger(__name__)

def device_identifier(entry: ConfigEntry, host_name: str) -> str:
    """Return the device identifier of a MAC host of this config entry."""
    return f"{entry.entry_id}_machost_{host_name}"


def _identifier_prefix(entry: ConfigEntry) -> str:
    return f"{entry.entry_id}_machost_"


def mac_host_device_info(hass: HomeAssistant, entry: ConfigEntry, host: MacHost) -> DeviceInfo:
    """Device info for a MAC host: always named, under the firewall device."""
    # Keyword arguments only: HA 2026.12 makes DeviceInfo a dataclass and
    # reports setting it like a dict (breaks in 2027.12, #134).
    extra: dict[str, Any] = via_firewall(hass, entry)
    if not host.is_list and host.macs:
        extra["connections"] = {(dr.CONNECTION_NETWORK_MAC, dr.format_mac(host.macs[0]))}
    return build_device_info(
        identifiers={(DOMAIN, device_identifier(entry, host.name))},
        name=host.name,
        manufacturer=MANUFACTURER,
        model="MAC host list" if host.is_list else "MAC host",
        **extra,
    )


def _own_identifiers(device: dr.DeviceEntry) -> list[str]:
    """The device's identifiers that belong to this integration.

    Never unpack ``device.identifiers`` as pairs: the registry is typed
    ``set[tuple[str, str]]`` but does not enforce it, and some integrations
    register identifiers with three parts (field report in #150, HA 2026.10.4).
    """
    return [
        identifier[1] for identifier in device.identifiers
        if len(identifier) == 2 and identifier[0] == DOMAIN
    ]


def mac_host_name(entry: ConfigEntry, device: dr.DeviceEntry) -> str | None:
    """Return the host name if the device is one of this entry's MAC hosts."""
    prefix = _identifier_prefix(entry)
    for identifier in _own_identifiers(device):
        if identifier.startswith(prefix):
            return identifier[len(prefix):]
    return None


def current_hosts(coordinator: SophosXmlCoordinator) -> dict[str, MacHost] | None:
    """MAC hosts that get a device: those with at least one address.

    None when the endpoint was not fetched successfully last time — nothing
    may be added or removed on the strength of a failed fetch.
    """
    data = coordinator.data
    if (
        data is None
        or data.mac_hosts is None
        or not coordinator.endpoint_available(EP_MAC_HOSTS)
    ):
        return None
    return {name: host for name, host in data.mac_hosts.items() if host.macs}


@callback
def async_remove_stale_mac_host_devices(
    hass: HomeAssistant, entry: ConfigEntry, coordinator: SophosXmlCoordinator
) -> None:
    """Remove the devices of MAC hosts that are gone (quality scale: stale-devices).

    With the option switched off every MAC host device goes. Otherwise the
    same guard as for entities applies: an empty answer removes nothing, it
    can mean that the API profile lacks permission for MAC hosts.
    Before HA 2026.8 only our config entry is taken from the device, so a
    device another integration still uses stays (devices.remove_entry_device).
    """
    if coordinator.endpoint_configured(EP_MAC_HOSTS):
        hosts = current_hosts(coordinator)
        if not hosts:  # None: fetch failed; {}: empty answer — keep everything
            return
        keep: set[str] = set(hosts)
    else:
        keep = set()
    registry = dr.async_get(hass)
    for device in dr.async_entries_for_config_entry(registry, entry.entry_id):
        name = mac_host_name(entry, device)
        if name is not None and name not in keep:
            _LOGGER.debug("Removing the device of MAC host %r", name)
            remove_entry_device(hass, entry, device)


def device_removable(
    entry: ConfigEntry, coordinator: SophosXmlCoordinator, device: dr.DeviceEntry
) -> bool:
    """Whether the user may delete this device by hand.

    Only MAC host devices whose host is no longer on the firewall; the
    firewall device and present hosts would come back with the next poll.
    """
    name = mac_host_name(entry, device)
    if name is None:
        return False
    hosts = current_hosts(coordinator)
    return hosts is not None and name not in hosts


def _device_names(hass: HomeAssistant, macs: set[str]) -> dict[str, str]:
    """The Home Assistant name of the device behind each MAC address.

    A device of another integration (UniFi, FRITZ!Box, ESPHome …) wins over
    this integration's own MAC host device: its name is the one the user
    knows the device by. Since HA 2026.8 both exist side by side with the same
    connection (see the module docstring); before, they are one device.
    """
    best: dict[str, tuple[bool, str]] = {}  # MAC -> (is own device, name)
    for device in all_devices(hass):
        name = device.name_by_user or device.name
        if not name:
            continue
        is_own = bool(_own_identifiers(device))
        for kind, value in device.connections:
            if kind == dr.CONNECTION_NETWORK_MAC and value in macs:
                if value not in best or (best[value][0] and not is_own):
                    best[value] = (is_own, name)
    names = {mac: name for mac, (_, name) in best.items()}
    return names


@callback
def rule_members(
    hass: HomeAssistant, coordinator: SophosXmlCoordinator, sources: tuple[str, ...]
) -> list[str] | None:
    """The devices behind a rule's MAC hosts and MAC lists (R67, #49).

    Each MAC address of a MAC host or MAC list among ``sources`` is shown by
    the name of its Home Assistant device, or as the address itself when no
    device has it. Other sources (IP hosts, networks …) are not expanded: the
    integration does not read them. None while the MAC hosts are not known
    (option off, or the last fetch failed).
    """
    hosts = current_hosts(coordinator)
    if hosts is None:
        return None
    macs = [mac for source in sources if source in hosts for mac in hosts[source].macs]
    if not macs:
        # Most rules have no MAC source: skip the walk over the whole device
        # registry, which runs for every rule on every state write (#189 review).
        return []
    names = _device_names(hass, {dr.format_mac(mac) for mac in macs})
    members: list[str] = []
    for mac in macs:
        member = names.get(dr.format_mac(mac), mac)
        if member not in members:
            members.append(member)
    return members
