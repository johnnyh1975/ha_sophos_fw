"""Device registry helpers shared by the integration's own sub-devices.

The MAC host devices (mac_hosts.py) and the "Port forwards" device
(port_forwards.py) hang under the firewall device and are removed by the
integration itself. Both need the same handling of what changed between
Home Assistant 2025.8, the oldest supported version, and 2026.12.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.device_registry import DeviceInfo

from .const import DOMAIN

# HA 2026.8 deprecates DeviceInfo["via_device"] in favour of "via_device_id"
# (removal in 2027.8); HA 2025.8, the oldest supported version, only knows
# the former.
HAS_VIA_DEVICE_ID = "via_device_id" in DeviceInfo.__annotations__

# HA 2026.8 gives every device a single config entry (DeviceEntry.config_entry_id
# instead of config_entries), and HA 2026.12 reports removing it with
# async_update_device(remove_config_entry_id=...): "remove it with
# async_remove_device" (breaks in 2027.8; homeassistant/helpers/
# device_registry.py, 2026.12.2). Before 2026.8 a device can be shared with
# another integration (a MAC host's device merged through its MAC address,
# mac_hosts.py), and only our config entry may be taken from it (#134).
SINGLE_ENTRY_DEVICES = hasattr(dr.DeviceEntry, "config_entry_id")


# DeviceInfo called with keyword arguments chosen at run time: the key for
# the parent device differs between the HA versions above, which no single
# TypedDict call type-checks for both.
build_device_info: Callable[..., DeviceInfo] = DeviceInfo


def via_firewall(hass: HomeAssistant, entry: ConfigEntry) -> dict[str, Any]:
    """The DeviceInfo keyword argument that puts a device under the firewall."""
    if not HAS_VIA_DEVICE_ID:
        return {"via_device": (DOMAIN, entry.entry_id)}
    if firewall := entry_device(hass, entry, entry.entry_id):
        return {"via_device_id": firewall.id}
    return {}


@callback
def remove_entry_device(hass: HomeAssistant, entry: ConfigEntry, device: dr.DeviceEntry) -> None:
    """Remove one of this config entry's devices (see SINGLE_ENTRY_DEVICES)."""
    registry = dr.async_get(hass)
    if SINGLE_ENTRY_DEVICES:
        registry.async_remove_device(device.id)
    else:
        registry.async_update_device(device.id, remove_config_entry_id=entry.entry_id)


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


def all_devices(hass: HomeAssistant) -> Iterable[dr.DeviceEntry]:
    """Every device in Home Assistant's device registry.

    HA 2026.10 turns DeviceRegistry.devices into a view that yields the
    entries when iterated and reports every mapping use, .values() included
    ("breaks_in_ha_version 2027.9.0"; homeassistant/helpers/
    device_registry.py, _DeprecatedDeviceRegistryItemsView, 2026.10.4). In
    HA 2025.8, the oldest supported version, it is a mapping, and iterating
    it yields device ids.
    """
    devices: Any = dr.async_get(hass).devices
    if isinstance(devices, Mapping):
        return list(devices.values())
    return list(devices)
