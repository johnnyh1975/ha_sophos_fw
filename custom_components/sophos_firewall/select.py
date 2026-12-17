"""Select platform: timed "Internet" choices per parental-control child (R19).

Only when *Select per child* is on in the parental-control options. The
select shows the child's "Internet access" switch (allowed or blocked, and
for how long if the change was timed) and writes through it, so both always
agree. The switch keeps the timer (switch.py).
"""
from __future__ import annotations

from datetime import timedelta

from homeassistant.components.select import SelectEntity
from homeassistant.core import CALLBACK_TYPE, Event, EventStateChangedData, HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.event import async_track_state_change_event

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
from .parental import internet_access_signal, parental_devices, parental_items, parental_select

PARALLEL_UPDATES = 0

MODE_PREFIX = "internet_access_mode_"

#: option -> (allowed, for how long; None = until changed again)
MODES: dict[str, tuple[bool, timedelta | None]] = {
    "allowed": (True, None),
    "blocked": (False, None),
    "blocked_30m": (False, timedelta(minutes=30)),
    "blocked_1h": (False, timedelta(hours=1)),
    "blocked_2h": (False, timedelta(hours=2)),
    "allowed_30m": (True, timedelta(minutes=30)),
    "allowed_1h": (True, timedelta(hours=1)),
}


async def async_setup_entry(
    hass: HomeAssistant,
    entry: SophosConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """One select per child, only when the option asks for it."""
    if not parental_devices(entry) or not parental_select(entry):
        async_remove_stale_entities(hass, entry, "select", MODE_PREFIX, (), remove_all=True)
        return
    async_setup_dynamic_entities(
        hass, entry, entry.runtime_data.xml, "select", async_add_entities,
        [DynamicFamily(
            MODE_PREFIX, EP_MAC_HOSTS, parental_items(entry, MODE_PREFIX), SophosInternetModeSelect,
        )],
    )


class SophosInternetModeSelect(SophosEntity[SophosXmlCoordinator], SelectEntity):
    """Allow or block a MAC host or MAC list, optionally for a while (R19)."""

    _attr_translation_key = "internet_access_mode"
    _attr_options = list(MODES)

    def __init__(self, coordinator: SophosXmlCoordinator, host: MacHost) -> None:
        super().__init__(coordinator, f"{MODE_PREFIX}{host.name}", EP_FIREWALL_RULES)
        self._name = host.name
        self._attr_device_info = mac_host_device_info(
            coordinator.hass, coordinator.config_entry, host
        )
        self._unsub_switch: CALLBACK_TYPE | None = None

    @property
    def suggested_object_id(self) -> str:
        """The device name (the host) is prepended by Home Assistant."""
        return "internet"

    @property
    def available(self) -> bool:
        switch = self.coordinator.config_entry.runtime_data.internet_access.get(self._name)
        return super().available and switch is not None and switch.available

    @property
    def current_option(self) -> str | None:
        switch = self.coordinator.config_entry.runtime_data.internet_access.get(self._name)
        if switch is None or (allowed := switch.is_on) is None:
            return None
        timed = switch.timed
        if timed is not None and timed.revert_to != allowed:
            for option, mode in MODES.items():
                if mode == (allowed, timed.duration):
                    return option
        # Not timed, or for a time the select does not offer (the action).
        return "allowed" if allowed else "blocked"

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        entry = self.coordinator.config_entry
        self.async_on_remove(async_dispatcher_connect(
            self.hass, internet_access_signal(entry, self._name), self._follow_switch
        ))
        self.async_on_remove(self._stop_following)
        self._follow_switch()

    @callback
    def _follow_switch(self) -> None:
        """Mirror the switch's state; it may be added after this select."""
        switch = self.coordinator.config_entry.runtime_data.internet_access.get(self._name)
        if switch is None:
            return
        self._stop_following()
        self._unsub_switch = async_track_state_change_event(
            self.hass, [switch.entity_id], self._switch_changed
        )
        self.async_write_ha_state()

    @callback
    def _switch_changed(self, _event: Event[EventStateChangedData]) -> None:
        self.async_write_ha_state()

    @callback
    def _stop_following(self) -> None:
        if self._unsub_switch is not None:
            self._unsub_switch()
            self._unsub_switch = None

    async def async_select_option(self, option: str) -> None:
        allowed, duration = MODES[option]
        switch = self.coordinator.config_entry.runtime_data.internet_access.get(self._name)
        if switch is None:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="internet_access_switch_missing",
                translation_placeholders={"name": self._name},
            )
        await switch.async_set_access(allowed, duration, self._context)
