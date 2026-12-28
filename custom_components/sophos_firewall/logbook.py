"""Logbook entries for the changes the firewall confirmed (R13, #175).

Home Assistant's logbook names the user or the automation from the
event's context. Its messages are plain text, not translated: the logbook
has no translation lookup for an integration's events.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from homeassistant.components.logbook.const import (
    LOGBOOK_ENTRY_ENTITY_ID,
    LOGBOOK_ENTRY_MESSAGE,
    LOGBOOK_ENTRY_NAME,
)
from homeassistant.core import Event, HomeAssistant, callback

from .changes import (
    EVENT_CHANGE,
    KIND_FIREWALL_RULE,
    KIND_HOST_GROUP,
    KIND_INTERNET_ACCESS,
    KIND_IPSEC_CONNECTION,
    KIND_MAC_HOST,
    KIND_PORT_FORWARD,
    KIND_RULE_SOURCE,
    KIND_URL_GROUP,
    KIND_WEB_FILTER,
    KIND_WIRELESS_NETWORK,
)
from .const import DOMAIN

# Switch kinds: message for "on" and for "off".
_SWITCHES: dict[str, tuple[str, str]] = {
    KIND_FIREWALL_RULE: ("enabled on the firewall", "disabled on the firewall"),
    KIND_WEB_FILTER: ("set to allow on the firewall", "set to deny on the firewall"),
    KIND_WIRELESS_NETWORK: ("enabled on the firewall", "disabled on the firewall"),
    KIND_IPSEC_CONNECTION: ("activated on the firewall", "deactivated on the firewall"),
    KIND_INTERNET_ACCESS: ("Internet access allowed", "Internet access blocked"),
    KIND_PORT_FORWARD: ("port forward opened on the firewall", "port forward closed on the firewall"),
}


def _message(data: Mapping[str, Any]) -> str:
    kind = data.get("kind")
    added = data.get("added")
    if kind in _SWITCHES:
        on, off = _SWITCHES[kind]
        return on if data.get("state") == "on" else off
    if kind == KIND_URL_GROUP:
        return f"{data.get('url')} {'added to' if added else 'removed from'} the URL group"
    if kind == KIND_HOST_GROUP:
        return f"{data.get('ip_address')} {'blocked' if added else 'unblocked'} in the host group"
    if kind == KIND_RULE_SOURCE:
        networks = ", ".join(data.get("networks") or ())
        return f"{networks} {'added to' if added else 'removed from'} the rule's sources"
    if kind == KIND_MAC_HOST:
        return f"MAC host created for {data.get('mac_address')}"
    return "changed on the firewall"


@callback
def async_describe_events(
    hass: HomeAssistant,
    async_describe_event: Callable[
        [str, str, Callable[[Event], dict[str, str]]], None
    ],
) -> None:
    """Describe the integration's change events for the logbook."""

    @callback
    def describe(event: Event) -> dict[str, str]:
        data = event.data
        entry = {
            LOGBOOK_ENTRY_NAME: str(data.get("name", "Sophos Firewall")),
            LOGBOOK_ENTRY_MESSAGE: _message(data),
        }
        if entity_id := data.get("entity_id"):
            entry[LOGBOOK_ENTRY_ENTITY_ID] = entity_id
        return entry

    async_describe_event(DOMAIN, EVENT_CHANGE, describe)
