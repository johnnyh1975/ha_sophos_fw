"""One XML request at a time per config entry, whoever asks."""
from __future__ import annotations

import asyncio

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_HOST, CONF_PORT
from homeassistant.core import HomeAssistant
from homeassistant.util.hass_dict import HassKey

from .const import DEFAULT_PORT, DOMAIN, XML_MAX_CONCURRENT_REQUESTS

#: By entry id and by host:port, kept across reloads (#143) and shared with the
#: dialogs that work on the firewall while the entry polls it (#233).
SLOTS: HassKey[dict[str, asyncio.Semaphore]] = HassKey(f"{DOMAIN}_request_slots")


def setup_slot(hass: HomeAssistant, host: str, port: int) -> asyncio.Semaphore:
    """The slot of a firewall by its address, with or without an entry."""
    return hass.data.setdefault(SLOTS, {}).setdefault(
        f"{host.lower()}:{port}", asyncio.Semaphore(XML_MAX_CONCURRENT_REQUESTS)
    )


def request_slot(hass: HomeAssistant, entry: ConfigEntry) -> asyncio.Semaphore:
    """The entry's request slot, the same one after a reload.

    A new entry gets the one of its address: a dialog that was closed before
    may still be taking back what it did. Another address later keeps it.
    """
    slots = hass.data.setdefault(SLOTS, {})
    if entry.entry_id not in slots:
        slots[entry.entry_id] = setup_slot(
            hass, entry.data[CONF_HOST], entry.data.get(CONF_PORT, DEFAULT_PORT)
        )
    return slots[entry.entry_id]
