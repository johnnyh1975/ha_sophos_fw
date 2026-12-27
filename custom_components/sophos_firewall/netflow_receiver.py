"""NetFlow of the firewall, received by Home Assistant (#125).

Off unless switched on in the options (page "NetFlow"). For now it only tells
whether the firewall sends: a binary sensor and a repair issue. The records
themselves (who talks to whom) are read, counted and dropped.

Sources:
- SFOS 22.0.3 sends NetFlow v5 over UDP, at once after the server is saved
  (measured 26.12.2026: 60 datagrams with 120 records in about 20 s).
- Only firewall rules with "Log firewall traffic" send NetFlow (Sophos
  documentation, "NetFlow configuration").

The receiver is the library's, as for syslog (syslog_receiver.py).
"""
from __future__ import annotations

import logging
from typing import Final

import aio_syslog_netflow as asnf
from aio_syslog_netflow import AioSyslogNetflowError
from aio_syslog_netflow.errors import ConfigError, ListenerConflictError
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_HOST
from homeassistant.core import HomeAssistant, callback

from .const import (
    CONF_NETFLOW_ENABLED,
    CONF_NETFLOW_PORT,
    CONF_NETFLOW_SOURCE,
    CONF_SYSLOG_PORT,
    CONF_SYSLOG_SOURCE,
    DEFAULT_NETFLOW_PORT,
    DOMAIN,
)
from .issues import (
    ISSUE_NETFLOW_PORT,
    ISSUE_NETFLOW_SILENT,
    NETFLOW_NO_ADDRESS_TEXT,
    async_clear_issue,
    async_raise_issue,
)
from .syslog_receiver import OpenPort, Receiver, async_source, port_errors
from .syslog_receiver import owner as syslog_owner

_LOGGER = logging.getLogger(__name__)

#: As for syslog. A rule that logs has traffic far more often in any network
#: with a device that is switched on.
SILENT_AFTER: Final = 3600.0


def owner(entry: ConfigEntry) -> str:
    """The subscription's name in the library's statistics and conflicts."""
    return f"{syslog_owner(entry)}.netflow"


async def _async_open(port: int, subscription: asnf.Subscription) -> OpenPort:
    listener = asnf.ListenerSpec(asnf.Transport.UDP, port, asnf.Payload.NETFLOW)
    return OpenPort(await asnf.get_hub().subscribe(listener, subscription))


class NetflowReceiver(Receiver):
    """One entry's NetFlow subscription."""

    async def _async_open(self) -> OpenPort:
        return await _async_open(self.port, asnf.Subscription(
            owner(self.entry), [self.source], on_flows=self._on_flows, silent_after=SILENT_AFTER,
        ))

    @callback
    def _on_flows(self, batch: asnf.FlowBatch) -> None:
        if batch.flows:  # else it holds only counts of what was lost
            self._async_arrived()

    @callback
    def _async_show_silence(self, silent: bool) -> None:
        if not silent:
            async_clear_issue(self.hass, self.entry, ISSUE_NETFLOW_SILENT)
            return
        async_raise_issue(
            self.hass, self.entry, ISSUE_NETFLOW_SILENT,
            port=str(self.port), minutes=str(round(SILENT_AFTER / 60)),
        )


async def async_start_netflow(hass: HomeAssistant, entry: ConfigEntry) -> NetflowReceiver | None:
    """Start the receiver if it is switched on; it never breaks the setup."""
    if not entry.options.get(CONF_NETFLOW_ENABLED, False):
        async_clear_issue(hass, entry, ISSUE_NETFLOW_PORT)
        async_clear_issue(hass, entry, ISSUE_NETFLOW_SILENT)
        return None
    port = int(entry.options.get(CONF_NETFLOW_PORT, DEFAULT_NETFLOW_PORT))
    # Resolved at every start, so a new address of the firewall is noticed.
    source = entry.options.get(CONF_NETFLOW_SOURCE) or await async_source(
        hass, entry.data[CONF_HOST]
    )
    receiver = NetflowReceiver(hass, entry, port=port, source=source)
    try:
        await receiver.async_start()
    except (AioSyslogNetflowError, OSError, ValueError) as err:
        _LOGGER.warning("NetFlow on UDP port %s was not started: %r", port, err)
        no_address = isinstance(err, ConfigError) and err.field == "sources"
        async_raise_issue(
            hass, entry, ISSUE_NETFLOW_PORT,
            text=NETFLOW_NO_ADDRESS_TEXT if no_address else None, port=str(port),
        )
        return None
    async_clear_issue(hass, entry, ISSUE_NETFLOW_PORT)
    entry.async_on_unload(receiver.async_close)
    return receiver


async def async_test_port(entry: ConfigEntry | None, port: int, source: str) -> dict[str, str]:
    """Form errors for these settings, by field; see syslog_receiver.py.

    ``entry``: the one that may listen there already; none during the setup.
    """
    fields = {CONF_SYSLOG_PORT: CONF_NETFLOW_PORT, CONF_SYSLOG_SOURCE: CONF_NETFLOW_SOURCE}
    try:
        open_port = await _async_open(port, asnf.Subscription(
            f"{DOMAIN}.port_test", [source], on_flows=lambda batch: None
        ))
    except ListenerConflictError as err:
        if entry is not None and err.owners == (owner(entry),):
            return {}
        if entry is not None and err.owners == (syslog_owner(entry),):
            return {CONF_NETFLOW_PORT: "port_used_twice"}
        return {fields[field]: key for field, key in port_errors(err).items()}
    except AioSyslogNetflowError as err:
        return {fields[field]: key for field, key in port_errors(err).items()}
    await open_port.close()
    return {}
