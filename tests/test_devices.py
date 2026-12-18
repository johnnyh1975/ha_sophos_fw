"""devices.all_devices on the device registry of each supported HA version."""
from __future__ import annotations

from unittest.mock import patch

from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.sophos_firewall.devices import all_devices


async def test_all_devices_reads_both_registry_shapes(hass: HomeAssistant) -> None:
    """A mapping of id to entry (HA 2025.8) and an iterable of entries (2026.10)."""
    other = MockConfigEntry(domain="router_like", title="Router")
    other.add_to_hass(hass)
    registry = dr.async_get(hass)
    device = registry.async_get_or_create(
        config_entry_id=other.entry_id,
        connections={(dr.CONNECTION_NETWORK_MAC, "02:00:5e:10:00:21")},
        name="Anna's iPad",
    )
    assert all_devices(hass) == [device]
    with patch.object(registry, "devices", {device.id: device}):
        assert all_devices(hass) == [device]
    with patch.object(registry, "devices", (d for d in [device])):
        assert all_devices(hass) == [device]
