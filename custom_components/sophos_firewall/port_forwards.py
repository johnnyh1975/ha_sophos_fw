"""The "Port forwards" device (#67).

Its entities would crowd the firewall's own device (one per server and
service), so they get a device of their own under it. What they show is
worked out in nat.py.
"""
from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.device_registry import DeviceInfo

from .const import DOMAIN, EP_NAT_RULES, MANUFACTURER
from .coordinator import SophosXmlCoordinator
from .mac_hosts import _HAS_VIA_DEVICE_ID, entry_device


def _device_identifier(entry: ConfigEntry) -> str:
    return f"{entry.entry_id}_port_forwards"


def port_forwards_device_info(hass: HomeAssistant, entry: ConfigEntry) -> DeviceInfo:
    """The "Port forwards" device, under the firewall device, named by translation."""
    info = DeviceInfo(
        identifiers={(DOMAIN, _device_identifier(entry))},
        translation_key="port_forwards",
        manufacturer=MANUFACTURER,
    )
    if not _HAS_VIA_DEVICE_ID:
        info["via_device"] = (DOMAIN, entry.entry_id)
    elif firewall := entry_device(hass, entry, entry.entry_id):
        info["via_device_id"] = firewall.id  # type: ignore[typeddict-unknown-key]
    return info


@callback
def async_remove_port_forwards_device(
    hass: HomeAssistant, entry: ConfigEntry, coordinator: SophosXmlCoordinator
) -> None:
    """Remove the device once the "Port forwards" source is switched off.

    Its entities go with the source (configuration-driven); the device would
    otherwise stay behind, empty (quality scale: stale-devices).
    """
    if coordinator.endpoint_configured(EP_NAT_RULES):
        return
    if device := entry_device(hass, entry, _device_identifier(entry)):
        dr.async_get(hass).async_update_device(device.id, remove_config_entry_id=entry.entry_id)
