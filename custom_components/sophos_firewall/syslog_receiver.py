"""The firewall's own syslog lines, received by Home Assistant (#125).

Off unless switched on in the options (page "Syslog"). Two uses, on purpose
no more: failed sign-ins of administrators as an event entity (event.py), and
whether the firewall still sends, as a binary sensor and a repair issue.

The receiver itself is the library aio-syslog-netflow: it opens the port,
drops senders other than the firewall, bounds what it keeps and parses the
lines. Its hub shares a port with other integrations that use it.

Over TLS the firewall connects when its syslog server is saved, and otherwise
only every 45 minutes (SFOS 22.0.3, measured in December 2026, the library's
docs/sophos-tls.md): after a restart of Home Assistant the lines of up to 45
minutes are lost. UDP has no such gap.

Sources:
- The line of a failed sign-in: SFOS 22.0.3, standard syslog format over UDP,
  captured 26.12.2026 for a login over the API with a name that doesn't exist
  (tests/test_syslog.py). It matches the library's rule
  ``admin_login_failed``. Failed sign-ins to the web admin and over SSH were
  not captured.
- An administrator's sign-in over the API writes a line too, so with
  "Admin events" ticked every poll of the XML API keeps the lines coming
  (same firewall: three such lines during the capture).
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import socket
from collections.abc import Callable, Mapping
from datetime import timedelta
from typing import Any, Final

import aio_syslog_netflow as asnf
from aio_syslog_netflow import AioSyslogNetflowError, parsers
from aio_syslog_netflow.errors import (
    ConfigError,
    ListenerConflictError,
    PermissionDeniedError,
    PortInUseError,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_HOST, EVENT_HOMEASSISTANT_STOP
from homeassistant.core import Event, HassJob, HomeAssistant, callback
from homeassistant.helpers.event import async_call_later, async_track_time_interval
from homeassistant.util import dt as dt_util
from homeassistant.util.hass_dict import HassKey

from .const import (
    CONF_SYSLOG_ENABLED,
    CONF_SYSLOG_PORT,
    CONF_SYSLOG_SOURCE,
    CONF_SYSLOG_TLS,
    CONF_SYSLOG_TRANSPORT,
    DEFAULT_SYSLOG_PORT,
    DOMAIN,
    SYSLOG_TLS,
)
from .issues import (
    ISSUE_SYSLOG_CERTIFICATE,
    ISSUE_SYSLOG_PORT,
    ISSUE_SYSLOG_SILENT,
    SYSLOG_NO_ADDRESS_TEXT,
    SYSLOG_SILENT_TLS_TEXT,
    async_clear_issue,
    async_raise_issue,
)
from .syslog_tls import OWN, certificate_files, valid_until

_LOGGER = logging.getLogger(__name__)

#: Without a line for this long the firewall counts as silent. An hour: the
#: rules are polled every 10 minutes by default, and each poll makes a line
#: (see above), and longer than the 45 minutes between two connections over
#: TLS. Entries with much longer intervals and few log types ticked
#: could be quiet for longer; REFERENCE.md names what to tick.
SILENT_AFTER: Final = 3600.0
#: From then on a notice asks for a new certificate, like for the licences.
EXPIRES_SOON: Final = timedelta(days=30)
#: How often health is read, and how many reads in a row must show silence.
HEALTH_INTERVAL: Final = timedelta(seconds=60)
HEALTH_CONFIRM: Final = 3

_SILENCE = frozenset({asnf.HealthProblem.SILENT, asnf.HealthProblem.SENDER_SILENT})
RULE_FAILED_LOGIN: Final = "admin_login_failed"


def owner(entry: ConfigEntry) -> str:
    """The subscription's name in the library's statistics and conflicts."""
    return f"{DOMAIN}.{entry.entry_id}"


def source_address(event: asnf.Event) -> str | None:
    """The address an event names, or None.

    None too when the line repeats a field (``ambiguous``): whoever signs in
    chooses the user name, and SFOS does not escape quotes in it.
    """
    return None if event.ambiguous else valid_address(event.key)


def valid_address(value: object) -> str | None:
    """The address, or None. UDP has no proof of the sender: whoever is in the
    network can send lines in the firewall's name, and automations may put the
    attributes into messages and commands."""
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return None
    # The scope of an IPv6 address ("fe80::1%…") may be any text.
    return str(ipaddress.ip_address(address.packed))


class Receiver:
    """One subscription of an entry, and whether anything arrives on it."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, *, port: int, source: str) -> None:
        self.hass = hass
        self.entry = entry
        self._open: OpenPort | None = None
        self.port = port
        self.source = source
        #: Whether something arrives; None until the first of it or the first silence.
        self.receiving: bool | None = None
        self._handle: asnf.SubscriptionHandle | None = None
        self._silent_reads = 0
        self._unsub: list[Callable[[], None]] = []
        self._reception_listeners: list[Callable[[], None]] = []

    @property
    def handle(self) -> asnf.SubscriptionHandle | None:
        return self._handle

    async def _async_open(self) -> OpenPort:
        """Subscribe. Raises the library's errors."""
        raise NotImplementedError

    @callback
    def _async_show_silence(self, silent: bool) -> None:
        """Raise or clear the notice."""
        raise NotImplementedError

    async def async_start(self) -> None:
        """Open (or share) the port. Raises the library's errors."""
        self._open = await self._async_open()
        self._handle = self._open.handle
        self._unsub.append(
            async_track_time_interval(self.hass, self._async_check_health, HEALTH_INTERVAL)
        )

        async def _on_stop(_: Event) -> None:
            # Stopping Home Assistant does not unload config entries.
            await self.async_close()

        self._unsub.append(self.hass.bus.async_listen(EVENT_HOMEASSISTANT_STOP, _on_stop))

    async def async_close(self) -> None:
        while self._unsub:
            self._unsub.pop()()
        open_port, self._open = self._open, None
        if open_port is not None:
            await open_port.close()

    @callback
    def async_on_reception(self, listener: Callable[[], None]) -> Callable[[], None]:
        """Call ``listener`` when ``receiving`` changes; returns the undo."""
        self._reception_listeners.append(listener)
        return lambda: self._reception_listeners.remove(listener)

    @callback
    def _async_arrived(self) -> None:
        self._silent_reads = 0
        self._async_set_receiving(True)

    @callback
    def _async_set_receiving(self, receiving: bool) -> None:
        if receiving is self.receiving:
            return
        self.receiving = receiving
        self._async_show_silence(not receiving)
        for listener in list(self._reception_listeners):
            listener()

    @callback
    def _async_check_health(self, _now: Any = None) -> None:
        if self._handle is None:
            return
        if not _SILENCE.intersection(self._handle.health().problems):
            self._silent_reads = 0
            return
        self._silent_reads += 1
        if self._silent_reads >= HEALTH_CONFIRM:
            self._async_set_receiving(False)

    def diagnostics(self) -> dict[str, Any]:
        """Counters and health, without addresses, names or content."""
        if self._handle is None:
            return {"started": False}
        health = self._handle.health()
        return {
            "started": True,
            "receiving": self.receiving,
            "health": {
                "status": health.status.value,
                "problems": {problem.value: n for problem, n in health.problems.items()},
            },
            "stats": self._handle.stats(),
        }


class SyslogReceiver(Receiver):
    """One entry's syslog subscription."""

    def __init__(
        self, hass: HomeAssistant, entry: ConfigEntry, *, port: int, source: str,
        certificate: Mapping[str, Any] | None = None,
    ) -> None:
        """``certificate``: receive over TLS with it (syslog_tls.py), else over UDP."""
        super().__init__(hass, entry, port=port, source=source)
        self._certificate = certificate
        self._own_ends = valid_until(certificate) if certificate and certificate.get(OWN) else None
        self.failed_logins = 0
        self._events = asnf.EventDetector([parsers.SOPHOS_SFOS.rule(RULE_FAILED_LOGIN)])
        self._login_listeners: list[Callable[[asnf.Event], None]] = []

    async def _async_open(self) -> OpenPort:
        return await _async_open(self.hass, self.port, self._certificate, asnf.Subscription(
            owner(self.entry), [self.source], self._on_batch,
            parser=parsers.SOPHOS_SFOS, silent_after=SILENT_AFTER,
        ))

    @callback
    def async_on_failed_logins(self, listener: Callable[[asnf.Event], None]) -> Callable[[], None]:
        """Call ``listener`` for each event of the rule; returns the undo."""
        self._login_listeners.append(listener)
        return lambda: self._login_listeners.remove(listener)

    @callback
    def _on_batch(self, batch: asnf.Batch) -> None:
        self._async_arrived()
        for event in self._events.feed(batch):
            self.failed_logins += 1
            for listener in list(self._login_listeners):
                listener(event)

    @callback
    def _async_show_silence(self, silent: bool) -> None:
        if not silent:
            async_clear_issue(self.hass, self.entry, ISSUE_SYSLOG_SILENT)
            return
        async_raise_issue(
            self.hass, self.entry, ISSUE_SYSLOG_SILENT,
            text=None if self._certificate is None else SYSLOG_SILENT_TLS_TEXT,
            port=str(self.port), minutes=str(round(SILENT_AFTER / 60)),
        )

    @callback
    def _async_check_health(self, _now: Any = None) -> None:
        self._events.prune()
        self.async_check_certificate()
        super()._async_check_health()

    @callback
    def async_check_certificate(self) -> None:
        """Say when the user's own ends soon; the one Home Assistant makes
        lasts for years (syslog_tls.py)."""
        if self._own_ends is None or self._own_ends - dt_util.utcnow() > EXPIRES_SOON:
            async_clear_issue(self.hass, self.entry, ISSUE_SYSLOG_CERTIFICATE)
        else:
            async_raise_issue(
                self.hass, self.entry, ISSUE_SYSLOG_CERTIFICATE,
                until=dt_util.as_local(self._own_ends).date().isoformat(),
            )

    def diagnostics(self) -> dict[str, Any]:
        """Counters and health, without addresses, names or message text."""
        shown = super().diagnostics()
        if self._handle is None:
            return shown
        return {
            **shown,
            "transport": "udp" if self._certificate is None else "tls",
            "failed_login_events": self.failed_logins,
            # The detector's counters, as the library's guide asks.
            "events_ambiguous": self._events.ambiguous,
            "events_evicted": self._events.evicted,
            "events_evicted_cooling": self._events.evicted_cooling,
            "events_limited": self._events.limited,
            "events_suppressed": self._events.suppressed,
        }


class OpenPort:
    """A subscription, and the certificate files its port needs over TLS."""

    def __init__(
        self, handle: asnf.SubscriptionHandle, files: contextlib.AsyncExitStack[Any] | None = None
    ) -> None:
        self.handle = handle
        self._files = files

    async def close(self) -> None:
        await self.handle.close()
        if self._files is not None:
            await self._files.aclose()


async def _async_open(
    hass: HomeAssistant, port: int, certificate: Mapping[str, Any] | None,
    subscription: asnf.Subscription,
) -> OpenPort:
    """Subscribe over TLS with this certificate, or over UDP."""
    async with contextlib.AsyncExitStack() as files:
        if certificate is None:
            listener = asnf.ListenerSpec(asnf.Transport.UDP, port)
        else:
            tls = await files.enter_async_context(certificate_files(hass, certificate))
            listener = asnf.ListenerSpec(asnf.Transport.TLS, port, tls=tls)
        handle = await asnf.get_hub().subscribe(listener, subscription)
        return OpenPort(handle, files.pop_all())


async def async_start_syslog(hass: HomeAssistant, entry: ConfigEntry) -> SyslogReceiver | None:
    """Start the receiver if it is switched on; it never breaks the setup."""
    if not entry.options.get(CONF_SYSLOG_ENABLED, False):
        async_clear_issue(hass, entry, ISSUE_SYSLOG_PORT)
        async_clear_issue(hass, entry, ISSUE_SYSLOG_SILENT)
        async_clear_issue(hass, entry, ISSUE_SYSLOG_CERTIFICATE)
        return None
    port = int(entry.options.get(CONF_SYSLOG_PORT, DEFAULT_SYSLOG_PORT))
    # Resolved at every start, so a new address of the firewall is noticed.
    source = entry.options.get(CONF_SYSLOG_SOURCE) or await async_source(
        hass, entry.data[CONF_HOST]
    )
    tls = entry.options.get(CONF_SYSLOG_TRANSPORT) == SYSLOG_TLS
    receiver = SyslogReceiver(
        hass, entry, port=port, source=source,
        certificate=entry.options.get(CONF_SYSLOG_TLS, {}) if tls else None,
    )
    receiver.async_check_certificate()  # also if the port can't be opened
    try:
        await receiver.async_start()
    except (AioSyslogNetflowError, OSError, ValueError, KeyError) as err:
        _LOGGER.warning(
            "Syslog on %s port %s was not started: %r", "TLS" if tls else "UDP", port, err
        )
        # A host name as the firewall's address, after a change under
        # Reconfigure: another port would not help.
        no_address = isinstance(err, ConfigError) and err.field == "sources"
        async_raise_issue(
            hass, entry, ISSUE_SYSLOG_PORT,
            text=SYSLOG_NO_ADDRESS_TEXT if no_address else None, port=str(port),
        )
        return None
    await async_end_keeping(hass, port, source)
    async_clear_issue(hass, entry, ISSUE_SYSLOG_PORT)
    entry.async_on_unload(receiver.async_close)
    return receiver


async def async_source(hass: HomeAssistant, host: str) -> str:
    """The IPv4 address of ``host``, whose lines are accepted.

    The library takes addresses only. ``host`` itself if the name has none;
    the library refuses that then, and the caller reports it.
    """
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        return await hass.async_add_executor_job(socket.gethostbyname, host)
    except (OSError, UnicodeError):
        return host


async def async_test_port(
    hass: HomeAssistant, entry: ConfigEntry, port: int, source: str,
    certificate: Mapping[str, Any] | None = None,
) -> dict[str, str]:
    """Form errors for these settings, by field; empty when they work.

    Opens the real port for a moment. While the entry listens there itself,
    the test shares that listener.
    """
    try:
        open_port = await _async_open(hass, port, certificate, asnf.Subscription(
            f"{DOMAIN}.port_test", [source], lambda batch: None, parser=parsers.SOPHOS_SFOS
        ))
    except ListenerConflictError as err:
        if err.owners == (f"{owner(entry)}.netflow",):
            return {CONF_SYSLOG_PORT: "port_used_twice"}
        return {} if err.owners == (owner(entry),) else port_errors(err)
    except AioSyslogNetflowError as err:
        return port_errors(err)
    except OSError as err:  # the files for the certificate
        _LOGGER.warning("Port %s for syslog could not be opened: %s", port, err)
        return {CONF_SYSLOG_PORT: "unknown"}
    await open_port.close()
    return {}


def port_errors(err: AioSyslogNetflowError) -> dict[str, str]:
    """The form error for a port that could not be opened, by field."""
    if isinstance(err, ConfigError) and err.field == "sources":
        return {CONF_SYSLOG_SOURCE: "syslog_invalid_source"}
    if isinstance(err, PortInUseError):
        return {CONF_SYSLOG_PORT: "syslog_port_in_use"}
    if isinstance(err, PermissionDeniedError):
        return {CONF_SYSLOG_PORT: "syslog_port_privileged"}
    if isinstance(err, ListenerConflictError):
        return {CONF_SYSLOG_PORT: "syslog_port_used_by_other"}
    return {CONF_SYSLOG_PORT: "syslog_invalid_port"}


class FirstLine:
    """The port, open during the setup until the firewall's first line."""

    def __init__(self) -> None:
        self.number, self.source = 0, ""
        self._arrived = asyncio.Event()
        self._open: OpenPort | None = None
        self._unsub: Callable[[], None] | None = None

    async def async_open(
        self, hass: HomeAssistant, port: int, source: str, certificate: Mapping[str, Any] | None
    ) -> None:
        """Listen. Raises the library's errors."""
        self._open = await _async_open(hass, port, certificate, asnf.Subscription(
            f"{DOMAIN}.setup", [source], lambda batch: self._arrived.set(),
            parser=parsers.SOPHOS_SFOS,
        ))
        self.number, self.source = port, source

        async def on_stop(_: Event) -> None:
            # Or the files with the key would outlive Home Assistant.
            self._unsub = None  # a listener that runs is gone
            await self.async_close()

        self._unsub = hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, on_stop)

    async def async_wait(self, seconds: float) -> bool:
        """Whether a line arrived, now or within this time."""
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(self._arrived.wait(), seconds)
        return self._arrived.is_set()

    async def async_close(self) -> None:
        if self._unsub is not None:
            self._unsub()
            self._unsub = None
        open_port, self._open = self._open, None
        if open_port is not None:
            await open_port.close()


#: How long the setup keeps the syslog port open for the entry to take over.
SYSLOG_HANDOVER: Final = 120
#: The ports kept open that way.
_KEPT: HassKey[set[FirstLine]] = HassKey(f"{DOMAIN}_syslog_kept")


@callback
def async_keep_open(hass: HomeAssistant, port: FirstLine) -> None:
    """Keep the port open until an entry has it too, or for SYSLOG_HANDOVER.

    The firewall's TLS connection lasts only while somebody listens, and the
    firewall would come back only after up to 45 minutes.
    """
    kept = hass.data.setdefault(_KEPT, set())
    kept.add(port)

    async def close(_now: object) -> None:
        kept.discard(port)
        await port.async_close()

    async_call_later(hass, SYSLOG_HANDOVER, HassJob(close, cancel_on_shutdown=True))


async def async_end_keeping(hass: HomeAssistant, number: int, source: str | None = None) -> None:
    """The port has its new listener for this firewall, or (no ``source``) is
    needed for another certificate."""
    kept = hass.data.get(_KEPT, set())
    for port in [p for p in kept if p.number == number and source in (None, p.source)]:
        kept.discard(port)
        await port.async_close()
