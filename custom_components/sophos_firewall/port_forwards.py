"""The "Port forwards" device (#67).

Its entities would crowd the firewall's own device (one per server and
service), so they get a device of their own under it. What they show is
worked out in nat.py.
"""
from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.device_registry import DeviceInfo

from .const import DOMAIN, EP_NAT_RULES, MANUFACTURER
from .coordinator import SophosXmlCoordinator
from .devices import build_device_info, entry_device, remove_entry_device, via_firewall


def _device_identifier(entry: ConfigEntry) -> str:
    return f"{entry.entry_id}_port_forwards"


def port_forwards_device_info(hass: HomeAssistant, entry: ConfigEntry) -> DeviceInfo:
    """The "Port forwards" device, under the firewall device, named by translation."""
    # Keyword arguments only: HA 2026.12 makes DeviceInfo a dataclass (#134).
    return build_device_info(
        identifiers={(DOMAIN, _device_identifier(entry))},
        translation_key="port_forwards",
        manufacturer=MANUFACTURER,
        **via_firewall(hass, entry),
    )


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
        remove_entry_device(hass, entry, device)
