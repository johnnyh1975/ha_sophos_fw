"""One XML request at a time per config entry, whoever asks."""
from __future__ import annotations

import asyncio

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.util.hass_dict import HassKey

from .const import DOMAIN, XML_MAX_CONCURRENT_REQUESTS

#: By entry id (or host:port during a setup), kept across reloads (#143) and shared with the dialogs that
#: work on the firewall while the entry polls it (#233).
SLOTS: HassKey[dict[str, asyncio.Semaphore]] = HassKey(f"{DOMAIN}_request_slots")


def setup_slot(hass: HomeAssistant, host: str, port: int) -> asyncio.Semaphore:
    """The slot of a firewall without an entry yet: a dialog may start while
    an earlier one is still taking back what it did."""
    return hass.data.setdefault(SLOTS, {}).setdefault(
        f"{host}:{port}", asyncio.Semaphore(XML_MAX_CONCURRENT_REQUESTS)
    )


def request_slot(hass: HomeAssistant, entry: ConfigEntry) -> asyncio.Semaphore:
    """The entry's request slot, the same one after a reload."""
    slots = hass.data.setdefault(SLOTS, {})
    if entry.entry_id not in slots:
        slots[entry.entry_id] = asyncio.Semaphore(XML_MAX_CONCURRENT_REQUESTS)
    return slots[entry.entry_id]
