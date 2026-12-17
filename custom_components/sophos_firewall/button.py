"""Button platform: "Pause internet" for each parental-control child (R19).

A press blocks the child's internet for the time set in the parental-control
options and allows it again afterwards. The "Internet access" switch of the
same child does the write and keeps the timer (switch.py); the button only
asks it.
"""
from __future__ import annotations

from homeassistant.components.button import ButtonEntity
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import SophosConfigEntry
from .const import DOMAIN, EP_FIREWALL_RULES, EP_MAC_HOSTS
from .coordinator import SophosXmlCoordinator
from .entity import (
    DynamicFamily,
    SophosEntity,
    async_remove_stale_entities,
    async_setup_dynamic_entities,
)
from .mac_hosts import mac_host_device_info
from .models import MacHost
from .parental import parental_devices, parental_items, parental_pause

# The switch serialises the writes; a press only waits for its own.
PARALLEL_UPDATES = 0

PAUSE_PREFIX = "internet_access_pause_"


async def async_setup_entry(
    hass: HomeAssistant,
    entry: SophosConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """One "Pause internet" button per child, while parental control is set up."""
    if not parental_devices(entry):  # also without a rule or without write access
        async_remove_stale_entities(hass, entry, "button", PAUSE_PREFIX, (), remove_all=True)
        return
    async_setup_dynamic_entities(
        hass, entry, entry.runtime_data.xml, "button", async_add_entities,
        [DynamicFamily(PAUSE_PREFIX, EP_MAC_HOSTS, parental_items(entry, PAUSE_PREFIX), SophosPauseButton)],
    )


class SophosPauseButton(SophosEntity[SophosXmlCoordinator], ButtonEntity):
    """Block the internet of a MAC host or MAC list for a while (R19)."""

    _attr_translation_key = "internet_access_pause"

    def __init__(self, coordinator: SophosXmlCoordinator, host: MacHost) -> None:
        super().__init__(coordinator, f"{PAUSE_PREFIX}{host.name}", EP_FIREWALL_RULES)
        self._name = host.name
        self._attr_device_info = mac_host_device_info(
            coordinator.hass, coordinator.config_entry, host
        )

    @property
    def suggested_object_id(self) -> str:
        """The device name (the host) is prepended by Home Assistant."""
        return "pause_internet"

    @property
    def available(self) -> bool:
        switch = self.coordinator.config_entry.runtime_data.internet_access.get(self._name)
        return super().available and switch is not None and switch.available

    async def async_press(self) -> None:
        entry = self.coordinator.config_entry
        switch = entry.runtime_data.internet_access.get(self._name)
        if switch is None:  # its switch is disabled in the entity registry
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="internet_access_switch_missing",
                translation_placeholders={"name": self._name},
            )
        await switch.async_set_access(False, parental_pause(entry), self._context)
