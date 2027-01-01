"""Button platform: "Pause internet" for each child (R19), and "Backup now".

A press of "Pause internet" blocks the child's internet for the time set in the parental-control
options and allows it again afterwards. The "Internet access" switch of the
same child does the write and keeps the timer (switch.py); the button only
asks it.
"""
from __future__ import annotations

from homeassistant.components.button import ButtonEntity
from homeassistant.const import EntityCategory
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
    async_require_admin,
    async_setup_dynamic_entities,
)
from .mac_hosts import mac_host_device_info
from .models import MacHost
from .parental import parental_devices, parental_items, parental_pause
from .rights import WriteFunction, async_not_allowed, may_change
from .sophos_client import SophosAuthError, SophosError, SophosTimeoutError, SophosWriteError

# The switch serialises the writes; a press only waits for its own.
PARALLEL_UPDATES = 0

PAUSE_PREFIX = "internet_access_pause_"
#: Not "button_backup": that was the button of v1.0.x (__init__.py).
BACKUP_NOW = "backup_now"


async def async_setup_entry(
    hass: HomeAssistant,
    entry: SophosConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """"Backup now", and "Pause internet" per child with parental control."""
    if may_change(entry, WriteFunction.BACKUP):
        async_add_entities([SophosBackupButton(entry.runtime_data.xml)])
    else:
        async_remove_stale_entities(hass, entry, "button", BACKUP_NOW, (), remove_all=True)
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


class SophosBackupButton(SophosEntity[SophosXmlCoordinator], ButtonEntity):
    """Make a backup now, sent to the destination set on the firewall (#233)."""

    _attr_translation_key = "backup_now"
    _attr_entity_category = EntityCategory.CONFIG

    def __init__(self, coordinator: SophosXmlCoordinator) -> None:
        super().__init__(coordinator, BACKUP_NOW, None)

    async def async_press(self) -> None:
        await async_require_admin(self.hass, self._context, self.coordinator.config_entry)
        try:
            await self.coordinator.client.start_backup()
        except SophosError as err:
            area = err.area if isinstance(err, SophosWriteError) else None
            key = "backup_failed"
            if area is not None:
                key, area = await async_not_allowed(
                    self.hass, self.coordinator.config_entry, "backup_not_allowed", area
                )
            if isinstance(err, SophosTimeoutError):
                key = "backup_unconfirmed"
            if isinstance(err, SophosAuthError):
                key = "login_rejected"
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key=key,
                translation_placeholders={"error": str(err), "area": area or ""},
            ) from err
