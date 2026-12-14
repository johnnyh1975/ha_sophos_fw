"""PROTOTYPE: the firewall's own syslog lines, received by Home Assistant.

Two uses:

1. WAN gateway changes (failover) as events on the bus, seconds after the
   firewall logs them instead of the next poll.
2. Silence as a repair issue: when the firewall stops sending (syslog
   server deleted or edited on the firewall, TLS sender not reconnecting
   after a restart, a rule in between), the user is told.

Not reviewed, not for main: an experiment against a receiver library's
API (no release, no docs).

Sources (not checked on a device, see the CLAUDE.md rule 2):
- Gateway lines: SFOS syslog guides 19.0 to 23.0, message ID 17814,
  log_type "Event", log_component "Gateway"; the message text
  "Gateway <name> is <Up|Down>" is the shape the guides' samples show. No
  real line has been captured yet: this needs a capture of a real failover.
"""
from __future__ import annotations

import logging
import re
import time
from collections.abc import Callable
from datetime import timedelta
from typing import Any, Final

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers
from aio_syslog_netflow.errors import (
    AddressNotAvailableError,
    ConfigError,
    ListenerConflictError,
    PermissionDeniedError,
    PortInUseError,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.helpers.event import async_track_time_interval

from .const import DOMAIN
from .issues import async_clear_issue, async_raise_issue

_LOGGER = logging.getLogger(__name__)

CONF_SYSLOG_ENABLED: Final = "syslog_enabled"
CONF_SYSLOG_PORT: Final = "syslog_port"
#: The address the firewall sends syslog from, when it is not the API host
#: (the API host may be a name, or another interface of the firewall).
CONF_SYSLOG_SOURCE: Final = "syslog_source"
DEFAULT_SYSLOG_PORT: Final = 5140

EVENT_GATEWAY: Final = f"{DOMAIN}_gateway"
ISSUE_SYSLOG_SILENT: Final = "syslog_silent"
ISSUE_SYSLOG_PORT: Final = "syslog_port_unavailable"

#: Without lines for this long the firewall is silent. SFOS sends System
#: Health lines every minute or so when that log is ticked (real 22.0.3
#: lines, 12.12.2026 soak test: 6-16 lines/s in total); 10 minutes leaves
#: room for a firewall that only sends events.
SILENT_AFTER: Final = 600.0
#: How often health is read, and how many reads in a row must show the
#: problem before the issue is raised (and is gone again after one ok).
HEALTH_INTERVAL: Final = timedelta(seconds=60)
HEALTH_CONFIRM: Final = 3

_GATEWAY_RULE: Final = "gateway_status"
# See the module docstring: guide sample shape, not a captured line.
_GATEWAY_MESSAGE = re.compile(r"\AGateway (?P<name>.+?) is (?P<state>Up|Down)\Z", re.IGNORECASE)

_SILENCE = frozenset({asnf.HealthProblem.SILENT, asnf.HealthProblem.SENDER_SILENT})


def _gateway_rule() -> asnf.EventRule:
    """The preset's gateway rule (no lookup by name in the preset)."""
    for rule in parsers.SOPHOS_SFOS.rules:
        if rule.name == _GATEWAY_RULE:
            return rule
    raise LookupError(_GATEWAY_RULE)


def owner(entry: ConfigEntry) -> str:
    """The subscription's name in the library's statistics and conflicts."""
    return f"{DOMAIN}.{entry.entry_id}"


class SyslogReceiver:
    """One config entry's syslog subscription, gateway state and health."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry: ConfigEntry,
        *,
        port: int,
        source: str,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.hass = hass
        self.entry = entry
        self.port = port
        self.source = source
        self._clock = clock
        self._rule = _gateway_rule()
        self.gateways: dict[str, str] = {}
        self.gateway_changes = 0
        self.unparsed_gateway_lines = 0
        self._handle: asnf.SubscriptionHandle | None = None
        self._silent_reads = 0
        self._unsub: list[Callable[[], None]] = []

    @property
    def handle(self) -> asnf.SubscriptionHandle | None:
        return self._handle

    def spec(self) -> asnf.ListenerSpec:
        return asnf.ListenerSpec(asnf.Transport.UDP, self.port)

    def subscription(self) -> asnf.Subscription:
        return asnf.Subscription(
            owner(self.entry),
            [self.source],
            self._on_batch,
            parser=parsers.SOPHOS_SFOS,
            silent_after=SILENT_AFTER,
        )

    async def async_start(self) -> None:
        """Bind (or share) the port. Raises the library's bind errors."""
        self._handle = await asnf.get_hub().subscribe(self.spec(), self.subscription())
        self._unsub.append(
            async_track_time_interval(self.hass, self._async_check_health, HEALTH_INTERVAL)
        )

        async def _on_stop(_: Event) -> None:
            # Home Assistant does not unload config entries when it stops.
            await self.async_close()

        self._unsub.append(self.hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, _on_stop))

    async def async_close(self) -> None:
        while self._unsub:
            self._unsub.pop()()
        if self._handle is not None:
            await self._handle.close()

    @callback
    def _on_batch(self, batch: asnf.Batch) -> None:
        # Not EventDetector: its per-key cooldown drops a repeat of the same
        # text, so Down, Up, Down within the cooldown would end on "Up".
        # A gateway state needs every transition; the rule's match is used,
        # its timing is not.
        for message in batch.messages:
            if not self._rule.matches(message):
                continue
            text = message.fields.get("message", "")
            found = _GATEWAY_MESSAGE.match(text)
            if found is None:
                self.unparsed_gateway_lines += 1
                _LOGGER.debug("Gateway line not understood: %r", text)
                continue
            name, state = found["name"], found["state"].lower()
            if self.gateways.get(name) == state:
                continue
            self.gateways[name] = state
            self.gateway_changes += 1
            self.hass.bus.async_fire(
                EVENT_GATEWAY,
                {
                    "entry_id": self.entry.entry_id,
                    "gateway": name,
                    "state": state,
                    "at": message.received_at,
                },
            )

    @callback
    def _async_check_health(self, _now: Any = None) -> None:
        if self._handle is None:
            return
        health = self._handle.health()
        if _SILENCE.intersection(health.problems):
            self._silent_reads += 1
        else:
            self._silent_reads = 0
            async_clear_issue(self.hass, self.entry, ISSUE_SYSLOG_SILENT)
            return
        if self._silent_reads < HEALTH_CONFIRM:
            return
        seen = self._handle.last_seen().get(self.source)
        async_raise_issue(
            self.hass,
            self.entry,
            ISSUE_SYSLOG_SILENT,
            port=str(self.port),
            minutes=str(round(SILENT_AFTER / 60)),
            last_seen=(
                f"{round((self._clock() - seen) / 60)} min" if seen is not None else "never"
            ),
        )

    def diagnostics(self) -> dict[str, Any]:
        """Counters and health, without addresses or message text."""
        if self._handle is None:
            return {"started": False}
        health = self._handle.health()
        return {
            "started": True,
            "port": self.port,
            "health": {
                "status": health.status.value,
                "problems": {problem.value: n for problem, n in health.problems.items()},
            },
            "stats": self._handle.stats(),
            "gateways": len(self.gateways),
            "gateway_changes": self.gateway_changes,
            "unparsed_gateway_lines": self.unparsed_gateway_lines,
        }


async def async_test_port(entry: ConfigEntry | None, port: int, source: str) -> str | None:
    """For a config flow: the error key for this port, or None when usable.

    Binds the real port for a moment. While the entry itself runs on the
    port, the test shares that listener (or conflicts with its own owner).
    """
    own = owner(entry) if entry is not None else None
    try:
        spec = asnf.ListenerSpec(asnf.Transport.UDP, port)
        sub = asnf.Subscription(
            f"{DOMAIN}.port_test", [source], lambda batch: None, parser=parsers.SOPHOS_SFOS
        )
        handle = await asnf.get_hub().subscribe(spec, sub)
    except ConfigError as err:
        return "invalid_source" if err.field == "sources" else "invalid_port"
    except PortInUseError:
        return "port_in_use"
    except PermissionDeniedError:
        return "port_privileged"
    except AddressNotAvailableError:
        return "bind_unavailable"
    except ListenerConflictError as err:
        if own is not None and err.owners == (own,):
            return None
        return "port_used_by_other"
    await handle.close()
    return None


@callback
def async_raise_port_issue(hass: HomeAssistant, entry: ConfigEntry, port: int, why: str) -> None:
    async_raise_issue(hass, entry, ISSUE_SYSLOG_PORT, port=str(port), reason=why)
