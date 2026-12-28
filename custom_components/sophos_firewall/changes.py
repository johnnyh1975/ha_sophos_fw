"""Changes the firewall confirmed, as events for the logbook (R13, #175).

The switches show the target state at once and flip back when a write
fails (#94), so Home Assistant's state history can say "turned off" when
the firewall never changed. This event is fired only after the firewall
confirmed a write (``_confirm``, a 2xx code, or the read-back after a
timeout), with the context of the call, so the logbook names the person
or the automation behind it. Failed writes fire nothing: the caller gets
the error. Changes made in the firewall's own web admin are not seen.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import Context, HomeAssistant, callback

from .const import DOMAIN

EVENT_CHANGE: Final = f"{DOMAIN}_change"

# Kinds of change, as in the event's "kind".
KIND_FIREWALL_RULE: Final = "firewall_rule"
KIND_WEB_FILTER: Final = "web_filter"
KIND_WIRELESS_NETWORK: Final = "wireless_network"
KIND_IPSEC_CONNECTION: Final = "ipsec_connection"
KIND_URL_GROUP: Final = "url_group"
KIND_HOST_GROUP: Final = "host_group"
KIND_RULE_SOURCE: Final = "rule_source"
KIND_MAC_HOST: Final = "mac_host"
KIND_INTERNET_ACCESS: Final = "internet_access"
KIND_PORT_FORWARD: Final = "port_forward"


@callback
def async_fire_change(
    hass: HomeAssistant,
    entry: ConfigEntry,
    kind: str,
    name: str,
    *,
    context: Context | None,
    state: str | None = None,
    entity_id: str | None = None,
    details: Mapping[str, Any] | None = None,
) -> None:
    """Fire one confirmed change.

    ``name`` is the firewall object (rule, policy, group); ``state`` the new
    state of a switch ("on"/"off"); ``details`` what an action changed (the
    URL, the address, the networks).
    """
    data: dict[str, Any] = {
        "config_entry_id": entry.entry_id,
        "kind": kind,
        "name": name,
    }
    if state is not None:
        data["state"] = state
    if entity_id is not None:
        data["entity_id"] = entity_id
    if details:
        data |= dict(details)
    hass.bus.async_fire(EVENT_CHANGE, data, context=context)
