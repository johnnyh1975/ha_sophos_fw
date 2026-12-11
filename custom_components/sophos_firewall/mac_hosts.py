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
from collections.abc import Callable
from typing import Any
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.device_registry import DeviceInfo

from .const import DOMAIN, EP_MAC_HOSTS, MANUFACTURER
from .coordinator import SophosXmlCoordinator
from .models import MacHost

_LOGGER = logging.getLogger(__name__)

# HA 2026.8 deprecates DeviceInfo["via_device"] in favour of "via_device_id"
# (removal in 2027.8); HA 2025.8, the oldest supported version, only knows
# the former.
_HAS_VIA_DEVICE_ID = "via_device_id" in DeviceInfo.__annotations__

# HA 2026.8 gives every device a single config entry (DeviceEntry.config_entry_id
# instead of config_entries), and HA 2026.12 reports removing it with
# async_update_device(remove_config_entry_id=...): "remove it with
# async_remove_device" (breaks in 2027.8; homeassistant/helpers/
# device_registry.py, 2026.12.2). Before 2026.8 a device can be shared with
# another integration (a MAC host's device merged through its MAC address),
# and only our config entry may be taken from it (#134).
_SINGLE_ENTRY_DEVICES = hasattr(dr.DeviceEntry, "config_entry_id")


# DeviceInfo called with keyword arguments chosen at run time: the key for
# the parent device differs between the HA versions above, which no single
# TypedDict call type-checks for both.
_device_info: Callable[..., DeviceInfo] = DeviceInfo


def via_firewall(hass: HomeAssistant, entry: ConfigEntry) -> dict[str, Any]:
    """The DeviceInfo keyword argument that puts a device under the firewall."""
    if not _HAS_VIA_DEVICE_ID:
        return {"via_device": (DOMAIN, entry.entry_id)}
    if firewall := entry_device(hass, entry, entry.entry_id):
        return {"via_device_id": firewall.id}
    return {}


@callback
def remove_entry_device(hass: HomeAssistant, entry: ConfigEntry, device: dr.DeviceEntry) -> None:
    """Remove one of this config entry's devices (see _SINGLE_ENTRY_DEVICES)."""
    registry = dr.async_get(hass)
    if _SINGLE_ENTRY_DEVICES:
        registry.async_remove_device(device.id)
    else:
        registry.async_update_device(device.id, remove_config_entry_id=entry.entry_id)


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
    return _device_info(
        identifiers={(DOMAIN, device_identifier(entry, host.name))},
        name=host.name,
        manufacturer=MANUFACTURER,
        model="MAC host list" if host.is_list else "MAC host",
        **extra,
    )


def entry_device(hass: HomeAssistant, entry: ConfigEntry, identifier: str) -> dr.DeviceEntry | None:
    """This config entry's device with the identifier (DOMAIN, identifier).

    Searched among the entry's own devices: HA 2026.10 deprecates the global
    async_get_device (identifiers are only unique per config entry since
    2026.8), and its replacements do not exist in HA 2025.8, the oldest
    supported version.
    """
    for device in dr.async_entries_for_config_entry(dr.async_get(hass), entry.entry_id):
        if (DOMAIN, identifier) in device.identifiers:
            return device
    return None


def mac_host_name(entry: ConfigEntry, device: dr.DeviceEntry) -> str | None:
    """Return the host name if the device is one of this entry's MAC hosts."""
    prefix = _identifier_prefix(entry)
    for domain, identifier in device.identifiers:
        if domain == DOMAIN and identifier.startswith(prefix):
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
    device another integration still uses stays (remove_entry_device).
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
