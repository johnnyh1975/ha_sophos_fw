"""Event platform: failed sign-ins of administrators, from syslog (#125)."""
from __future__ import annotations

import ipaddress
from typing import Any, Final

from aio_syslog_netflow import Event
from homeassistant.components.event import EventEntity
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import SophosConfigEntry
from .const import CONF_SYSLOG_ENABLED
from .coordinator import SophosXmlCoordinator
from .entity import SophosEntity, async_remove_entities
from .syslog_receiver import SyslogReceiver

PARALLEL_UPDATES = 0

FAILED_ADMIN_LOGINS: Final = "failed_admin_logins"
EVENT_FAILED: Final = "failed"


async def async_setup_entry(
    hass: HomeAssistant,
    entry: SophosConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """The event entity, while syslog is switched on."""
    if not entry.options.get(CONF_SYSLOG_ENABLED, False):
        async_remove_entities(hass, entry, "event", [FAILED_ADMIN_LOGINS])
    elif (syslog := entry.runtime_data.syslog) is not None:
        async_add_entities([SophosFailedLoginsEvent(entry.runtime_data.xml, syslog)])


class SophosFailedLoginsEvent(SophosEntity[SophosXmlCoordinator], EventEntity):
    """Three failed sign-ins from one address within five minutes.

    The count, the window and a pause of 15 minutes per address come from the
    library's rule: one typing error is no event, and a scan is one event, not
    hundreds.
    """

    _attr_translation_key = "failed_admin_logins"
    _attr_event_types = [EVENT_FAILED]

    def __init__(self, coordinator: SophosXmlCoordinator, syslog: SyslogReceiver) -> None:
        super().__init__(coordinator, FAILED_ADMIN_LOGINS, None)
        self._syslog = syslog

    @property
    def available(self) -> bool:
        """Syslog arrives whether or not the XML API answers."""
        return True

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(self._syslog.async_on_failed_logins(self._async_failed))

    @callback
    def _async_failed(self, event: Event) -> None:
        # The user name is left out: people type a password there by mistake,
        # and an event stays in the history. Whoever tries to sign in chooses
        # that name, and SFOS does not escape quotes in it, so it can carry a
        # made-up src_ip. The library marks such lines; their address is not
        # shown.
        attributes: dict[str, Any] = {
            "source_address": None if event.ambiguous else _address(event.key),
            "attempts": event.count,
            "service": (
                None if event.ambiguous else _service(event.sample.fields.get("log_component"))
            ),
        }
        self._trigger_event(EVENT_FAILED, attributes)
        self.async_write_ha_state()


def _address(value: object) -> str | None:
    """The address, or None. UDP has no proof of the sender: whoever is in the
    network can send lines in the firewall's name, and automations may put the
    attributes into messages and commands."""
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return None
    # The scope of an IPv6 address ("fe80::1%…") may be any text.
    return str(ipaddress.ip_address(address.packed))


def _service(value: object) -> str | None:
    """A short name like "API" or "GUI", or None."""
    text = str(value or "")
    return text if 0 < len(text) <= 32 and text.replace(" ", "").isalnum() else None
