"""The "Port forwards" device (#67).

Its entities would crowd the firewall's own device (one per server and
service), so they get a device of their own under it. What they show is
worked out in nat.py.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import CALLBACK_TYPE, Event, EventStateChangedData, HomeAssistant, callback
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.event import async_track_state_change_event

from .const import CONF_PROTECTED_FORWARDS, DOMAIN, EP_NAT_RULES, MANUFACTURER
from .coordinator import SophosXmlCoordinator
from .devices import build_device_info, entry_device, remove_entry_device, via_firewall
from .entity import SophosEntity
from .issues import (
    ISSUE_PORT_FORWARD_OVERDUE,
    PORT_FORWARD_NOT_ALLOWED_TEXT,
    async_clear_issue,
    async_raise_issue,
)
from .models import XmlData
from .nat import ForwardedServer, forwarded_servers, port_forward_signal
from .rights import rights_text
from .sophos_client import SophosPermissionError, SophosWriteError

if TYPE_CHECKING:
    from .switch import SophosPortForwardSwitch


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


def timed_forwards(entry: ConfigEntry) -> list[str]:
    """The servers whose timer still has to close them.

    Only their switch does that. A change that takes the switch away would
    leave them open, and nothing would say so (#287 review). A server closed
    already, e.g. on the firewall, doesn't count: its timer has nothing left
    to do (#299).
    """
    runtime = getattr(entry, "runtime_data", None)
    switches: dict[str, SophosPortForwardSwitch] = {} if runtime is None else runtime.port_forwards
    return sorted(name for name, switch in switches.items() if switch.end_owed)


def _lacks_right(error: Exception) -> bool:
    """Whether the firewall refused for want of a right (code 599, read or write)."""
    return isinstance(error, SophosPermissionError) or (
        isinstance(error, SophosWriteError) and error.area is not None
    )


@callback
def async_check_overdue(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Say which servers are open past their time because the firewall
    refused to close them, or take the notice back.

    The switch tries again after every successful poll. Nothing but a line in
    the log said so, and the server could stay open for days (second
    independent review of 1.6.0).
    """
    overdue = {
        server: error for server, switch in sorted(entry.runtime_data.port_forwards.items())
        if (error := switch.overdue) is not None
    }
    if overdue:
        # The right can go while a server is open, e.g. taken away on the
        # firewall (Tim's test on an XGS, SFOS 22.0.3, #328): then the text
        # says where to give it back, not "code 599".
        not_allowed = all(_lacks_right(error) for error in overdue.values())
        async_raise_issue(
            hass, entry, ISSUE_PORT_FORWARD_OVERDUE,
            text=rights_text(entry, PORT_FORWARD_NOT_ALLOWED_TEXT) if not_allowed else None,
            servers="\n".join(f"- {server}" for server in overdue),
            error="\n".join(dict.fromkeys(str(error) for error in overdue.values())),
        )
    elif not any(switch.end_due for switch in entry.runtime_data.port_forwards.values()):
        # A timer from before a reload whose end was not tried again yet keeps
        # the notice: it would go and come back (review of #328).
        async_clear_issue(hass, entry, ISSUE_PORT_FORWARD_OVERDUE)


@callback
def async_watch_overdue(hass: HomeAssistant, entry: ConfigEntry) -> CALLBACK_TYPE:
    """Check after every poll, from the second read of the rules on.

    The first one only creates the switches, and with them come the timers
    from before a reload: until then nothing is known about them.
    """
    xml: SophosXmlCoordinator = entry.runtime_data.xml
    first = xml.fetched_at(EP_NAT_RULES)

    @callback
    def _check() -> None:
        nonlocal first
        fetched = xml.fetched_at(EP_NAT_RULES)
        if first is None:
            first = fetched
        if fetched != first:
            async_check_overdue(hass, entry)

    return xml.async_add_listener(_check)


def forward_items(
    entry: ConfigEntry, prefix: str
) -> Callable[[XmlData], dict[str, ForwardedServer] | None]:
    """The servers that get a switch, a select and a "Closes at" sensor, keyed
    for DynamicFamily: all but the protected ones.

    A protected server (Home Assistant's own remote access, a reverse proxy
    in front of it) gets none, so no tap, scene or "turn everything off"
    closes it by accident; its binary sensors stay (agreed in #67).
    """
    protected = frozenset(entry.options.get(CONF_PROTECTED_FORWARDS, ()))

    def items(data: XmlData) -> dict[str, ForwardedServer] | None:
        if data.nat_rules is None:
            return None
        return {
            f"{prefix}{item.server}": item
            for item in forwarded_servers(data.nat_rules.values()).values()
            if item.server not in protected
        }

    return items


class PortForwardFollower(SophosEntity[SophosXmlCoordinator]):
    """An entity that shows the port-forward switch of its server (#67).

    The switch holds the state and the timer (switch.py); this entity reads
    them and is written again whenever the switch's state or attributes
    change, as the children's select follows theirs (select.py).
    """

    _unsub_switch: CALLBACK_TYPE | None = None

    def __init__(self, coordinator: SophosXmlCoordinator, prefix: str, item: ForwardedServer) -> None:
        super().__init__(coordinator, f"{prefix}{item.server}", EP_NAT_RULES)
        self._server = item.server
        self._attr_translation_placeholders = {"name": item.server}
        self._attr_device_info = port_forwards_device_info(coordinator.hass, coordinator.config_entry)

    def _switch(self) -> SophosPortForwardSwitch | None:
        switches: dict[str, SophosPortForwardSwitch] = (
            self.coordinator.config_entry.runtime_data.port_forwards
        )
        return switches.get(self._server)

    @property
    def available(self) -> bool:
        switch = self._switch()
        return super().available and switch is not None and switch.available

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(async_dispatcher_connect(
            self.hass, port_forward_signal(self.coordinator.config_entry, self._server),
            self._follow_switch,
        ))
        self.async_on_remove(self._stop_following)
        self._follow_switch()

    @callback
    def _follow_switch(self) -> None:
        """Follow the switch; it may be added after this entity."""
        if (switch := self._switch()) is None:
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
