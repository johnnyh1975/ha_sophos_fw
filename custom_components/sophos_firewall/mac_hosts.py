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


def device_identifier(entry: ConfigEntry, host_name: str) -> str:
    """Return the device identifier of a MAC host of this config entry."""
    return f"{entry.entry_id}_machost_{host_name}"


def _identifier_prefix(entry: ConfigEntry) -> str:
    return f"{entry.entry_id}_machost_"


def mac_host_device_info(hass: HomeAssistant, entry: ConfigEntry, host: MacHost) -> DeviceInfo:
    """Device info for a MAC host: always named, under the firewall device."""
    info = DeviceInfo(
        identifiers={(DOMAIN, device_identifier(entry, host.name))},
        name=host.name,
        manufacturer=MANUFACTURER,
        model="MAC host list" if host.is_list else "MAC host",
    )
    if not host.is_list and host.macs:
        info["connections"] = {(dr.CONNECTION_NETWORK_MAC, dr.format_mac(host.macs[0]))}
    if not _HAS_VIA_DEVICE_ID:
        info["via_device"] = (DOMAIN, entry.entry_id)
    elif firewall := entry_device(hass, entry, entry.entry_id):
        info["via_device_id"] = firewall.id  # type: ignore[typeddict-unknown-key]
    return info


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
    Removing our config entry from the device deletes it unless another
    integration still uses it (a device merged before HA 2026.8).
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
            registry.async_update_device(device.id, remove_config_entry_id=entry.entry_id)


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
