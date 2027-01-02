"""The pages that let Home Assistant create its own account (#233).

After the admin login: look at the firewall, ask how much Home Assistant may
do, create profile, account and SNMP user, show the result. The work itself
is in provisioning.py; ``SophosFirewallConfigFlow`` (config_flow.py) has the
pages before and after, and says what to do with the new account.

Home Assistant cancels a dialog's progress task when the dialog is closed.
Here that must not cut off a write halfway, and what was created has to go
again. So every piece of work is a background task of its own, the dialog
only waits for it, and ``async_remove`` hands over to ``_async_abandon``.
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import socket
from collections.abc import Callable, Coroutine, Mapping, Sequence
from dataclasses import replace
from typing import Any

import voluptuous as vol
from aio_syslog_netflow import AioSyslogNetflowError
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigEntryState,
    ConfigFlow,
    ConfigFlowResult,
)
from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_PORT, CONF_USERNAME
from homeassistant.core import CALLBACK_TYPE, HassJob, HomeAssistant, callback
from homeassistant.data_entry_flow import AbortFlow, UnknownFlow, section
from homeassistant.helpers.event import async_call_later
from homeassistant.helpers.selector import (
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
)
from homeassistant.util.hass_dict import HassKey

from . import session as xml_session
from .const import (
    CONF_ACCOUNT,
    CONF_ACCOUNT_FUNCTIONS,
    CONF_ACCOUNT_NAME,
    CONF_ACCOUNT_NETFLOW_SERVER,
    CONF_ACCOUNT_PROFILE,
    CONF_ACCOUNT_SNMP_HOST,
    CONF_ACCOUNT_SNMP_RULE,
    CONF_ACCOUNT_SNMP_USER,
    CONF_ACCOUNT_SYSLOG_CA,
    CONF_ACCOUNT_SYSLOG_SERVER,
    CONF_CERTIFICATE_SHA256,
    CONF_FIREWALL_NAME,
    CONF_NETFLOW_ENABLED,
    CONF_NETFLOW_PORT,
    CONF_NETFLOW_SOURCE,
    CONF_SNMP_ENABLED,
    CONF_SNMP_PROTOCOL,
    CONF_SNMP_V3_AUTH_KEY,
    CONF_SNMP_V3_AUTH_PROTOCOL,
    CONF_SNMP_V3_PRIV_KEY,
    CONF_SNMP_V3_PRIV_PROTOCOL,
    CONF_SNMP_V3_USER,
    CONF_SYSLOG_ENABLED,
    CONF_SYSLOG_PORT,
    CONF_SYSLOG_SOURCE,
    CONF_SYSLOG_TLS,
    CONF_SYSLOG_TRANSPORT,
    CONF_VERIFY_SSL,
    CONF_WRITE_ACCESS,
    DEFAULT_NETFLOW_PORT,
    DEFAULT_SNMP_PROTOCOL_NEW,
    DEFAULT_SYSLOG_PORT,
    DOMAIN,
    SNMP_V3,
    SUGGESTED_SYSLOG_PORT,
    SYSLOG_TLS,
    SYSLOG_UDP,
    TESTED_API_VERSIONS,
    XML_TAG_FIREWALL_RULE,
    XML_TAG_INTERFACE,
    XML_TAG_ADMIN_PROFILE,
    XML_TAG_NETFLOW,
)
from .netflow_receiver import async_test_port as async_test_netflow_port
from .netflow_servers import NoPlaceError, with_server
from .own_certificate import OwnCertificateError, Uploads, page_schema
from .provisioning import (
    AGENT_PLACEHOLDERS,
    ACCOUNT_NAME,
    PROFILE_NAME,
    SNMP_USER_NAME,
    AccountLoginError,
    NameTakenError,
    NetflowPlan,
    Outcome,
    Plan,
    Provisioner,
    SophosAdminClient,
    Survey,
    SyslogPlan,
    SyslogPort,
    SyslogPortError,
    free_name,
    kept_server,
    plan_netflow,
    survey,
    syslog_server_name,
    syslog_servers,
)
from .request_slot import request_slot, setup_slot
from .rights import WriteFunction
from .setup_journal import (
    LEFT_OLD,
    LEFT_SETUP,
    LOST_NETFLOW,
    RIGHTS_UNSURE,
    JournalRecord,
    Objects,
    async_raise_leftovers,
    async_report_left,
)
from .snmp_client import snmp_client_from_options
from .sophos_client import SophosClient, SophosConnectionError, SophosError
from .syslog_receiver import (
    FirstLine,
    async_end_keeping,
    async_keep_open,
    async_source,
    port_errors,
)
from .syslog_tls import ADDRESS, OWN, is_named_after, make_certificate, own_for
from .unfinished import in_the_way

_LOGGER = logging.getLogger(__name__)

#: A page that waits this long for the user is given up: the browser may be
#: closed for good, and an administrator's password is still in memory. What
#: was created is taken back.
FORGOTTEN_AFTER = 15 * 60
#: The same once the account is removed: the entry goes with the dialog.
REMOVED_AFTER = 60

#: Seconds until a started or changed entry is surely on the disk (Home
#: Assistant waits one).
ENTRY_SAVED_AFTER = 5

#: Clean-ups under way, by host:port. A new look waits for them, or it would
#: take names for used that are about to go.
_CLEANUPS: HassKey[dict[str, set[asyncio.Task[None]]]] = HassKey(f"{DOMAIN}_setup_cleanups")

MODE_VIEW, MODE_SWITCH = "view", "switch"
WAY_CREATE, WAY_NO_SNMP, WAY_OWN, WAY_ADMIN = "create", "no_snmp", "own_account", "admin"
NEXT_RETRY, NEXT_FINISH = "retry", "finish"
#: Whose certificate syslog over TLS uses, also in the options.
CERTIFICATE_FROM = "certificate"
CERTIFICATE_MADE, CERTIFICATE_OWN, CERTIFICATE_KEPT = "made", "own", "kept"

SNMP_AUTH, SNMP_PRIV = "sha256", "aes"


def own_ipv4(host: str, port: int) -> str | None:
    """The IPv4 address this machine uses towards the firewall (blocking).

    connect() on a UDP socket only looks up the route, nothing is sent. In a
    container network or behind NAT the firewall sees another address, so
    the user can change it.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((host, port))
            return str(sock.getsockname()[0])
    except OSError:
        return None


class SetupWork:
    """The admin login of one dialog: its sessions, and what it created."""

    def __init__(
        self, hass: HomeAssistant, connection: Mapping[str, Any], *, slot: asyncio.Semaphore,
        entry: ConfigEntry | None = None,
    ) -> None:
        self._hass = hass
        #: The entry that is changed, and whether its syslog had to stop.
        self._entry = entry
        self._syslog_paused = False
        self._first_line: FirstLine | None = None
        self.connection = dict(connection)
        self._sessions = [self._session()]
        self.admin = SophosAdminClient(self._sessions[0], *self._login(
            connection[CONF_USERNAME], connection[CONF_PASSWORD]
        ), slot=slot)
        self.admin.on_netflow_lost = self._report_lost
        self.provisioner: Provisioner | None = None
        self._record: JournalRecord | None = None
        #: The same for the rights of an account that stays.
        self._rights_record: JournalRecord | None = None

    @property
    def firewall(self) -> str:
        """The key of what is per firewall."""
        return f"{self.connection[CONF_HOST].lower()}:{self.connection[CONF_PORT]}"

    def _session(self) -> Any:
        return xml_session.create_xml_session(
            self.connection.get(CONF_VERIFY_SSL, False),
            fingerprint=self.connection.get(CONF_CERTIFICATE_SHA256),
        )

    def _login(self, username: str, password: str) -> tuple[str, int, str, str]:
        return self.connection[CONF_HOST], self.connection[CONF_PORT], username, password

    def plan(self, plan: Plan) -> Provisioner:
        """A provisioner for ``plan`` on this login."""
        self._record = JournalRecord(self._hass, self.connection[CONF_HOST], LEFT_SETUP)
        self.provisioner = Provisioner(
            self.admin, plan, login=self._new_account, ask_snmp=self._ask_snmp,
            open_syslog=self._open_syslog, test_netflow=self._test_netflow,
            note=self._record.note, note_rights=self._note_rights,
        )
        self._rights_record = JournalRecord(
            self._hass, self.connection[CONF_HOST], RIGHTS_UNSURE, plan.functions
        ) if plan.keeps_account else None
        return self.provisioner

    def _rights_object(self) -> Objects:
        assert self.provisioner is not None
        return [(XML_TAG_ADMIN_PROFILE, self.provisioner.plan.profile)]

    async def _note_rights(self, changed: bool) -> None:
        if self._rights_record is not None:
            await self._rights_record.note(self._rights_object() if changed else [])

    async def _report_lost(self, servers: list[str]) -> None:
        await async_report_left(
            self._hass, self.connection[CONF_HOST],
            [(XML_TAG_NETFLOW, server) for server in servers], LOST_NETFLOW,
        )

    async def undo(self) -> None:
        """Take back what was created; a notice names what stays."""
        if self.provisioner is not None and self._record is not None:
            await self._record.finish(await self.provisioner.undo())
            if self._rights_record is not None:
                await self._rights_record.finish(
                    self._rights_object() if self.provisioner.rights_changed else []
                )
            self.provisioner = None

    def _entry_is_starting(self) -> bool:
        return any(
            entry.state is ConfigEntryState.SETUP_IN_PROGRESS
            for entry in self._hass.config_entries.async_entries(DOMAIN)
            if entry.data[CONF_HOST] == self.connection[CONF_HOST]
        )

    async def settle(self) -> None:
        """The account is stored; a notice names what it doesn't need."""
        # Home Assistant writes a new entry after its first start, and a second
        # later. Until then the record is all that would tell of the account
        # after a power cut.
        await asyncio.sleep(ENTRY_SAVED_AFTER)
        while self._entry_is_starting():
            await asyncio.sleep(ENTRY_SAVED_AFTER)
            if not self._entry_is_starting():
                await asyncio.sleep(ENTRY_SAVED_AFTER)
        rights_set = snmp_host = None
        if self.provisioner is not None and self._record is not None:
            await self._record.finish(self.provisioner.leftovers)
            if self._rights_record is not None:
                await self._rights_record.finish([])
                rights_set = self.connection[CONF_HOST], self.provisioner.plan.profile
            if self.provisioner.outcome.snmp_works and self.provisioner.outcome.snmp_rule is None:
                snmp_host = self.connection[CONF_HOST]
            self.provisioner = None
        # An earlier try may have left a notice with a name used now.
        await async_raise_leftovers(
            self._hass, rights_set=rights_set, snmp_host=snmp_host
        )

    async def note_retired(self, objects: Objects) -> JournalRecord:
        """Write down an account that is no longer used, before anything else."""
        record = JournalRecord(self._hass, self.connection[CONF_HOST], LEFT_OLD)
        # Not written down is no reason to leave the old account there: finish()
        # names what stays, unless Home Assistant stops before.
        await record.note(objects, required=False)
        return record

    async def retire(self, objects: Objects, record: JournalRecord | None = None) -> Objects:
        """Remove an account that is no longer used; name and return what stays.

        The SNMP agent stays as it is: other tools may use SNMP by now.
        """
        if record is None:
            record = await self.note_retired(objects)
        for item in objects[:]:
            try:
                await self.admin.remove(*item)
            except Exception as err:  # noqa: BLE001  (the others must go all the same)
                _LOGGER.warning("Could not remove %s from the firewall: %s", item[0], err)
            else:
                objects = [other for other in objects if other != item]
                await record.note(objects, required=False)
        await record.finish(objects)
        return objects

    def _new_account(self, username: str, password: str) -> SophosClient:
        # The same request slot: one request at a time, whoever asks.
        self._sessions.append(self._session())
        return SophosClient(
            self._sessions[-1], *self._login(username, password), slot=self.admin.request_slot()
        )

    async def _ask_snmp(self, user: str, auth: str, priv: str) -> None:
        client = snmp_client_from_options(self.connection[CONF_HOST], snmp_settings(user, auth, priv))
        try:
            await client.preload(self._hass)
            await client.test_connection()
        finally:
            client.close()

    async def _source(self, option: str) -> str:
        """What the firewall sends from: the entry may know another address."""
        stored = None if self._entry is None else self._entry.options.get(option)
        return stored or await async_source(self._hass, self.connection[CONF_HOST])

    async def _test_netflow(self, port: int) -> str | None:
        source = await self._source(CONF_NETFLOW_SOURCE)
        return next(
            iter((await async_test_netflow_port(self._entry, port, source)).values()), None
        )

    async def _open_syslog(self, plan: SyslogPlan) -> tuple[SyslogPort, dict[str, Any] | None]:
        assert self.provisioner is not None
        address = self.provisioner.plan.address
        certificate = None if plan.certificate is None else dict(plan.certificate)
        if plan.transport == SYSLOG_TLS and certificate is None:
            certificate = await self._hass.async_add_executor_job(make_certificate, address)
        source = await self._source(CONF_SYSLOG_SOURCE)
        # An entry made a moment ago has the port itself by now, with another
        # certificate than the one that comes next.
        await async_end_keeping(self._hass, plan.port)
        if plan.transport == SYSLOG_TLS:
            await self._pause_syslog(plan.port)
        port = FirstLine()
        try:
            await port.async_open(self._hass, plan.port, source, certificate)
        except (AioSyslogNetflowError, OSError) as err:
            _LOGGER.warning("Port %s for syslog could not be opened: %s", plan.port, err)
            key = "unknown"  # the files for the certificate could not be written
            if isinstance(err, AioSyslogNetflowError):
                key = next(iter(port_errors(err).values()))
            raise SyslogPortError(key) from err
        self._first_line = port
        return port, certificate

    async def _pause_syslog(self, port: int) -> None:
        """Close the entry's own TLS port: with another certificate it can't be
        shared. Any other port stays: the firewall's connection would be back
        only after up to 45 minutes."""
        if self._entry is None:
            return
        options = self._entry.options
        if not options.get(CONF_SYSLOG_ENABLED, False) or (
            options.get(CONF_SYSLOG_TRANSPORT), options.get(CONF_SYSLOG_PORT)
        ) != (SYSLOG_TLS, port):
            return
        self._syslog_paused = True  # also for an entry that starts meanwhile
        if self._entry.state is not ConfigEntryState.LOADED:
            return
        receiver = self._entry.runtime_data.syslog
        if receiver is not None:
            await receiver.async_close()

    @callback
    def hand_over_syslog(self) -> None:
        """The entry that is stored next takes the open port over."""
        self._syslog_paused = False  # it reloads for its new account
        if self._first_line is not None and self.provisioner is not None:
            if self.provisioner.syslog_port is self._first_line:
                async_keep_open(self._hass, self._first_line)
            self.provisioner.syslog_port = None

    async def close(self) -> None:
        """Close the sessions; the admin password goes with this object."""
        if self.provisioner is not None:
            await self.provisioner.close_syslog_port()
        entry, paused = self._entry, self._syslog_paused
        self._syslog_paused = False
        if paused and entry is not None and entry.state is ConfigEntryState.LOADED:
            self._hass.config_entries.async_schedule_reload(entry.entry_id)
        for session in self._sessions:
            await session.close()


def snmp_settings(user: str, auth: str, priv: str) -> dict[str, Any]:
    """The options for the SNMPv3 user the setup creates."""
    return {
        CONF_SNMP_PROTOCOL: SNMP_V3,
        CONF_SNMP_V3_USER: user,
        CONF_SNMP_V3_AUTH_PROTOCOL: SNMP_AUTH,
        CONF_SNMP_V3_AUTH_KEY: auth,
        CONF_SNMP_V3_PRIV_PROTOCOL: SNMP_PRIV,
        CONF_SNMP_V3_PRIV_KEY: priv,
    }


@callback
def async_clean_up(
    hass: HomeAssistant, work: SetupWork, what: Coroutine[Any, Any, None]
) -> asyncio.Task[None]:
    """Run ``what`` apart from any dialog, then close the admin's sessions."""

    async def run() -> None:
        try:
            await what
        finally:
            await work.close()

    task = hass.async_create_background_task(run(), "sophos_firewall setup clean-up")
    running = hass.data.setdefault(_CLEANUPS, {}).setdefault(work.firewall, set())
    running.add(task)
    task.add_done_callback(running.discard)
    return task


async def async_abandon(work: SetupWork, running: asyncio.Task[Any] | None) -> None:
    """Take back what a dialog created that is gone; name what stays.

    ``running`` is waited for, not cancelled: a write cut off halfway may be
    applied all the same (#46), and then nobody would know about it.
    """
    if running is not None:
        await asyncio.wait({running})
    await work.undo()


@callback
def running_clean_ups(hass: HomeAssistant, work: SetupWork) -> set[asyncio.Task[None]]:
    """What still changes this firewall apart from any dialog."""
    return set(hass.data.get(_CLEANUPS, {}).get(work.firewall, ()))


async def _survey_when_clean(
    hass: HomeAssistant, work: SetupWork, address: str | None, *, nothing: bool = False,
    ours: tuple[str, str] | None = None,
) -> Survey:
    if cleanups := running_clean_ups(hass, work):
        await asyncio.wait(cleanups)
    return Survey(restricted=False) if nothing else await survey(work.admin, address, ours)


#: Ends the name of a tick for something that works already.
_AGAIN = "_again"


class AccountSetupFlow(ConfigFlow):
    """The pages from the admin login to the new account."""

    def __init__(self) -> None:
        # All three may hold a password; see _async_forget.
        self._connection: dict[str, Any] = {}
        self._entered: dict[str, Any] = {}
        self._pending: dict[str, Any] = {}
        self._gone = False
        # The entered login is the one Home Assistant will use: no hurry then,
        # the user may be setting up SNMP on the firewall.
        self._keeps_login = False
        # That login is a full administrator, by the user's choice.
        self._keeps_admin = False
        self._work: SetupWork | None = None
        self._survey: Survey | None = None
        self._address: str | None = None
        self._task: asyncio.Task[Any] | None = None
        # What is left of the work, in order: (progress text, how far it is
        # then, the work).
        self._phases: list[
            tuple[str, float, Callable[[], Coroutine[Any, Any, None]]]
        ] = []
        # The task the dialog waits with, and the phase it shows.
        self._waiter: asyncio.Task[Any] | None = None
        self._phase, self._reached = "", 0.0
        # The choices, and what the preview shows: exactly what is written.
        self._chosen: dict[str, Any] | None = None
        self._received: dict[str, Any] | None = None  # transport and ports
        self._transport = SYSLOG_UDP  # chosen on the page before the port
        self._uploads = Uploads()
        self._own_certificate: Mapping[str, Any] | None = None
        #: What "try again" was sent with, while it waits for other files.
        self._retry: dict[str, Any] | None = None
        self._plan: Plan | None = None
        self._netflow_preview = False  # besides syslog, or on its own
        self._others = ""  # the NetFlow servers that stay
        self._after_undo = "refused"
        self._error = ""
        self._tick: str | None = None  # what the options asked for
        self._missing: tuple[WriteFunction, ...] = ()  # and the functions it lacked
        self._forgotten: CALLBACK_TYPE | None = None
        self._said_untested = False
        # An account of an earlier setup stays if it can: where it may log in
        # from, and whether the user wants a new one all the same.
        self._works_from: str | None = None
        self._renew = False
        self._account_seen: Mapping[str, Any] | None = None

    # ── What the flow has to add ──────────────────────────────────────────────

    def _existing_entry(self) -> ConfigEntry | None:
        """The entry that gets a new account, or None during the setup."""
        raise NotImplementedError

    def _outdated(self) -> str | None:
        """Why the account can't be stored any more: the entries changed while
        the dialog was open. A reason under ``abort``, or None."""
        raise NotImplementedError

    def _account_to_keep(self) -> Mapping[str, Any] | None:
        """The account of the existing entry (its CONF_ACCOUNT), if other
        rights can go into its profile; account_flow.py knows when."""
        return None

    async def _async_switch_account(
        self, data: dict[str, Any], options: dict[str, Any], work: SetupWork
    ) -> ConfigFlowResult:
        """Store the account in the existing entry; closes ``work``."""
        raise NotImplementedError

    async def _async_store_server(
        self, kind: str, outcome: Outcome, options: dict[str, Any], work: SetupWork
    ) -> ConfigFlowResult:
        """Store a new syslog or NetFlow server, or SNMP, alone; closes ``work``."""
        raise NotImplementedError

    async def _async_account_ready(
        self, data: dict[str, Any], options: dict[str, Any]
    ) -> ConfigFlowResult:
        """Store the new account: connection data and options.

        Must not wait for anything: nobody would take the account back if the
        dialog were closed meanwhile."""
        raise NotImplementedError

    async def _async_keep_login(self) -> ConfigFlowResult:
        """Go on with the login of ``self._connection`` instead of a new account."""
        raise NotImplementedError

    async def _async_look_failed(self) -> ConfigFlowResult:
        """The firewall stopped answering while looking at it."""
        raise NotImplementedError

    # ── Work outside the dialog ───────────────────────────────────────────────

    def _start(self, work: Coroutine[Any, Any, Any]) -> asyncio.Task[Any]:
        """Run ``work`` on its own; return the task the dialog waits with."""
        if self._gone:  # closed while a request before this one was running
            work.close()
            raise AbortFlow("setup_expired")
        self._stop_waiting()
        self._task = self.hass.async_create_background_task(work, "sophos_firewall setup")

        return self.hass.async_create_task(
            self._wait(self._task), "sophos_firewall setup dialog"
        )

    @staticmethod
    async def _wait(task: asyncio.Task[Any]) -> None:
        await asyncio.wait({task})

    def _slot(self, connection: Mapping[str, Any]) -> asyncio.Semaphore:
        """One request at a time, also while the existing entry polls."""
        if (entry := self._existing_entry()) is not None:
            return request_slot(self.hass, entry)
        return setup_slot(self.hass, connection[CONF_HOST], connection[CONF_PORT])

    @callback
    def async_remove(self) -> None:
        """The dialog is gone; without a stored account, so is its work."""
        self._gone = True
        self._stop_waiting()
        self._connection, self._entered, self._pending = {}, {}, {}
        if (work := self._work) is not None:
            self._work = None
            async_clean_up(self.hass, work, async_abandon(work, self._task))

    def async_show_form(self, *args: Any, **kwargs: Any) -> ConfigFlowResult:
        """As usual, but a page with a password behind it doesn't wait forever."""
        self._limit_waiting()
        return super().async_show_form(*args, **kwargs)

    @callback
    def async_show_progress_done(self, *, next_step_id: str) -> ConfigFlowResult:
        """See ``async_show_form``: the next page comes only when the browser
        asks for it, and that may be gone by now."""
        self._limit_waiting()
        return super().async_show_progress_done(next_step_id=next_step_id)

    def async_show_menu(self, *args: Any, **kwargs: Any) -> ConfigFlowResult:
        """See ``async_show_form``."""
        self._limit_waiting()
        return super().async_show_menu(*args, **kwargs)

    @callback
    def _stop_waiting(self) -> None:
        if self._forgotten is not None:
            self._forgotten()
            self._forgotten = None

    @callback
    def _limit_waiting(self) -> None:
        self._stop_waiting()
        if self._gone or self._keeps_login or not (
            self._work or self._connection or self._entered or self._pending
            or self._tick  # started by the options: maybe nobody goes on with it
        ):
            return

        @callback
        def forgotten(_now: object) -> None:
            self._forgotten = None
            self._async_give_up()

        self._forgotten = async_call_later(
            self.hass, self._forgotten_after(), HassJob(forgotten, cancel_on_shutdown=True)
        )

    def _forgotten_after(self) -> float:
        return FORGOTTEN_AFTER

    @callback
    def _async_give_up(self) -> None:
        """End the dialog, as if the user had closed it."""
        _LOGGER.info("The setup was left open too long; giving it up")
        with contextlib.suppress(UnknownFlow):
            self.hass.config_entries.flow.async_abort(self.flow_id)

    @callback
    def _async_discard_work(self) -> None:
        """Close the admin login without taking anything back."""
        if (work := self._work) is not None:
            self._work = None
            self.hass.async_create_background_task(
                work.close(), "sophos_firewall close administrator sessions"
            )

    # ── Page: look at the firewall ────────────────────────────────────────────

    async def _async_look(self, connection: dict[str, Any]) -> ConfigFlowResult:
        """Start with a login that turned out to be a full administrator."""
        if self._waiter is not None:  # sent twice
            return await self.async_step_look()
        self._keeps_login = self._keeps_admin = False
        self._async_discard_work()
        if self._address is None:  # else it is the one the user entered
            self._address = await self.hass.async_add_executor_job(
                own_ipv4, connection[CONF_HOST], connection[CONF_PORT]
            )
        if self._gone:  # nobody would close the work any more
            return self.async_abort(reason="setup_expired")
        self._connection = connection
        self._work = SetupWork(
            self.hass, connection, slot=self._slot(connection), entry=self._existing_entry()
        )
        if self._only_reception() and not running_clean_ups(self.hass, self._work):
            # Nothing to wait for. A page with progress that ends at once can
            # leave the browser on it (seen in the demo, HA 2026.10).
            self._survey = Survey(restricted=False)
            return await self.async_step_reception_only()
        return await self.async_step_look()

    async def async_step_look(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Read what is there, up to a minute."""
        if self._work is None:
            return await self._async_look(self._connection)
        if self._waiter is None:
            ours = self._account_seen = self._account_to_keep()
            self._waiter = self._start(_survey_when_clean(
                self.hass, self._work, self._address,
                # For a server alone nothing of it is needed, and it takes up
                # to a minute.
                nothing=self._only_reception(),
                ours=None if ours is None else (
                    ours[CONF_ACCOUNT_NAME], ours[CONF_ACCOUNT_PROFILE]
                ),
            ))
        if not self._waiter.done():
            return self.async_show_progress(
                step_id="look", progress_action="look", progress_task=self._waiter
            )
        self._waiter = None
        assert self._task is not None
        try:
            self._survey = self._task.result()
        except Exception as err:
            if isinstance(err, SophosError):
                _LOGGER.warning("The firewall could not be looked at: %s", err)
            else:
                _LOGGER.exception("Unexpected error while looking at the firewall")
            return self.async_show_progress_done(next_step_id="look_failed")
        if self._works_from is None and self._usable_account() is not None:
            # In a container the account may log in from another address than
            # the one seen here.
            allowed = self._survey.account_addresses
            if allowed and self._address not in allowed:
                self._address = allowed[0]
            self._works_from = self._address
        return self.async_show_progress_done(
            next_step_id="keep_login" if self._survey.restricted
            else {None: "scope", "snmp": "snmp_only"}.get(self._only_server(), "reception_only")
        )

    async def async_step_look_failed(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Back to where the connection was entered."""
        self._async_discard_work()
        return await self._async_look_failed()

    async def async_step_keep_login(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Use the entered login itself."""
        self._async_discard_work()
        return await self._async_keep_login()

    # ── Page: how much, and what will be created ──────────────────────────────

    def _usable_account(self) -> Mapping[str, Any] | None:
        """The account of today, if it can stay as the firewall has it."""
        if self._survey is None or not self._survey.account_usable:
            return None
        return self._account_to_keep()

    async def async_step_scope(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """View only or also switch, and the preview."""
        seen = self._survey
        if seen is None or self._work is None:
            return self.async_abort(reason="setup_expired")
        errors: dict[str, str] = {}
        names: list[str] = []
        existing = self._existing_entry()
        account = free_name(ACCOUNT_NAME, seen.accounts, "-")
        profile = free_name(PROFILE_NAME, seen.profiles, " ")
        snmp_user = free_name(SNMP_USER_NAME, seen.snmp_users, "-")
        if user_input is not None:
            user_input = {key.removesuffix(_AGAIN): value for key, value in user_input.items()}
            way = user_input["other_ways"]["way"] if existing is None else (
                WAY_CREATE if user_input["snmp"] else WAY_NO_SNMP
            )
            if way == WAY_ADMIN:
                self._keeps_admin = True
                return await self.async_step_keep_login()
            if way == WAY_OWN:
                return await self.async_step_own_account()
            details = user_input["details"]
            self._renew = details.get("renew", False)
            try:
                address = str(ipaddress.IPv4Address(details["address"].strip()))
            except ValueError:
                errors["base"] = "address_needed"
            else:
                self._address = address  # also for another try
                self._chosen = user_input  # also for the way back
                switching = user_input["mode"] == MODE_SWITCH
                functions = frozenset(
                    f for f in WriteFunction if switching and details[f.value]
                )
                self._plan = plan = Plan(
                    account, profile, address, functions,
                    snmp_user=None if way == WAY_NO_SNMP else snmp_user,
                )
                if (
                    existing is not None and (ours := self._usable_account()) is not None
                    and not self._renew and address == self._works_from
                ):
                    self._plan = plan = replace(
                        plan, account=ours[CONF_ACCOUNT_NAME], profile=ours[CONF_ACCOUNT_PROFILE],
                        password=existing.data[CONF_PASSWORD],
                    )
                if existing is not None and WriteFunction.RULES not in functions:
                    # Without this right the port forwards and the children
                    # lose their switches.
                    if (held := in_the_way(existing)) is not None:
                        errors["base"], names = held
                if not errors:
                    return await self._async_ask_snmp(plan)
        return self._show_scope(seen, errors, user_input, names)

    def _show_scope(
        self, seen: Survey, errors: dict[str, str], user_input: dict[str, Any] | None = None,
        names: Sequence[str] = (),
    ) -> ConfigFlowResult:
        existing, ours = self._existing_entry(), self._usable_account()
        shown = user_input or self._chosen or {}
        if ours is not None and shown:  # chosen for the user after a refusal
            shown = {**shown, "details": {**shown["details"], "renew": self._renew}}
        return self.async_show_form(
            step_id=self._scope_step(),
            data_schema=self.add_suggested_values_to_schema(
                self._scope_schema(seen),
                {**shown, **{key + _AGAIN: value for key, value in shown.items()}},
            ),
            errors=errors,
            description_placeholders={
                "account": free_name(ACCOUNT_NAME, seen.accounts, "-"),
                "profile": free_name(PROFILE_NAME, seen.profiles, " "),
                "snmp_user": free_name(SNMP_USER_NAME, seen.snmp_users, "-"),
                "snmp_filled": _filled(seen.agent_fills),
                "old_account": "–" if existing is None else existing.data[CONF_USERNAME],
                "old_profile": "–" if ours is None else ours[CONF_ACCOUNT_PROFILE],
                **({"names": ", ".join(names)} if names else {}),
            },
        )

    # ── Page: SNMP where it is closed (#325) ──────────────────────────────────

    async def _async_ask_snmp(self, plan: Plan) -> ConfigFlowResult:
        """Ask before SNMP is allowed for Home Assistant's address, or before a
        try that may fail. Nothing to ask where SNMP is allowed already."""
        seen = self._survey
        assert seen is not None
        self._plan = plan
        if plan.snmp_user is not None:
            if (zone := seen.closed_zone(plan.address)) is not None:
                if not self._own_account_data().get(CONF_ACCOUNT_SNMP_RULE):
                    return await self.async_step_snmp_closed()
                # Allowed before; this is the same for another address.
                self._plan = replace(plan, snmp_zone=zone)
            elif seen.zones_to_offer(plan.address):
                return await self.async_step_snmp_unsure()
        return await self._async_after_question()

    async def async_step_snmp_only(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """SNMP and nothing else, from *Reconfigure*."""
        if (page := self._gone_on()) is not None:  # sent twice
            return await page
        if self._survey is None or self._work is None:
            return self.async_abort(reason="setup_expired")
        errors: dict[str, str] = {}
        # In a container the firewall sees another address. That of an account
        # of ours is right: it can log in only from there.
        ask = self._address is None or (
            self._works_from is None and self._survey.zone_of(self._address) is None
        )
        if user_input is not None:
            try:
                self._address = str(ipaddress.IPv4Address(user_input["address"].strip()))
                ask = False
            except ValueError:
                errors["base"] = "address_needed"
        if ask or errors:
            return self.async_show_form(
                step_id="snmp_only",
                data_schema=self.add_suggested_values_to_schema(vol.Schema({
                    vol.Required("address", default=self._address or ""): str,
                }), user_input),
                errors=errors,
            )
        account = self._own_account_data()
        return await self._async_ask_snmp(Plan(
            account.get(CONF_ACCOUNT_NAME) or "", account.get(CONF_ACCOUNT_PROFILE) or "",
            self._address or "",
            snmp_user=free_name(SNMP_USER_NAME, self._survey.snmp_users, "-"),
        ))

    async def async_step_snmp_closed(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """SNMP is not allowed where Home Assistant is."""
        plan, seen = self._plan, self._survey
        if plan is None or seen is None:
            return self.async_abort(reason="setup_expired")
        return self.async_show_menu(
            step_id="snmp_closed", menu_options=["snmp_allow", "snmp_leave"],
            description_placeholders={
                "zone": seen.zone_of(plan.address) or "–", "address": plan.address,
            },
        )

    async def async_step_snmp_unsure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Nothing tells whether it is allowed there."""
        if self._plan is None:
            return self.async_abort(reason="setup_expired")
        return self.async_show_menu(
            step_id="snmp_unsure", menu_options=["snmp_try", "snmp_leave"],
            description_placeholders={"address": self._plan.address},
        )

    async def async_step_snmp_allow(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Yes: an exception rule for this one address."""
        if self._plan is not None and self._survey is not None:
            self._plan = replace(
                self._plan, snmp_zone=self._survey.closed_zone(self._plan.address)
            )
        return await self._async_after_question()

    async def async_step_snmp_try(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Yes, and see whether it answers."""
        return await self._async_after_question()

    async def async_step_snmp_leave(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """No: no user, no agent, no requests."""
        if self._only_server() is not None:
            return self.async_abort(reason="server_unchanged")
        if self._plan is not None:
            self._plan = replace(self._plan, snmp_user=None, snmp_zone=None)
        return await self._async_after_question()

    async def _async_after_question(self) -> ConfigFlowResult:
        """On to the ports, or to the work."""
        if (page := self._gone_on()) is not None:  # sent twice
            return await page
        if self._plan is None or self._work is None:
            return self.async_abort(reason="setup_expired")
        if any(self._servers_wanted()):
            return self._show_first()
        return await self._async_preview(self._plan, None, None)

    # ── Page: how syslog and NetFlow arrive ───────────────────────────────────

    def _only_server(self) -> str | None:
        """"syslog", "netflow" or "snmp" if only that is set up, and the account
        stays as it is; account_flow.py knows when."""
        return None

    def _only_reception(self) -> bool:
        return self._only_server() in ("syslog", "netflow")

    def _servers_wanted(self) -> tuple[bool, bool]:
        """Whether syslog, and whether NetFlow is to be set up."""
        if (only := self._only_server()) is not None:
            return only == "syslog", only == "netflow"
        chosen = self._chosen or {}
        return bool(chosen.get("syslog")), bool(chosen.get("netflow"))

    async def async_step_reception(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The ports, only of what was ticked.

        On pages of their own, because a form can't show a field when a tick is
        set: at the end of the page before, a user looking for TLS did not
        find it (test on a real firewall, 30.12.2026).
        """
        if (page := self._gone_on()) is not None:  # sent twice
            return await page
        seen, only = self._survey, self._only_server()
        if seen is None or self._work is None or (only is None and self._plan is None):
            return self.async_abort(reason="setup_expired")
        if user_input is None:  # also the way back from a preview
            return self._show_first()
        user_input = {**user_input, CONF_SYSLOG_TRANSPORT: self._transport}
        self._received = user_input  # also for the way back
        if only is not None:
            try:
                self._address = str(ipaddress.IPv4Address(user_input["address"].strip()))
            except ValueError:
                return self._show_reception({"base": "address_needed"})
            # The account of today, which nothing here touches.
            self._plan = Plan(self._own_account_data().get(CONF_ACCOUNT_NAME) or "",
                              self._own_account_data().get(CONF_ACCOUNT_PROFILE) or "",
                              self._address)
        assert self._plan is not None
        stored, wanted = self._stored_certificate(), user_input.get(CERTIFICATE_FROM)
        if wanted in (None, CERTIFICATE_MADE):
            self._own_certificate = None
        elif wanted == CERTIFICATE_KEPT and own_for(stored, self._plan.address):
            self._own_certificate = stored
        elif (
            not own_for(self._own_certificate, self._plan.address)
            or self._own_certificate == stored  # that was "keep"
        ):
            # After an error of this page the files are here already.
            return await self.async_step_own_certificate()
        return await self._async_plan_servers()

    async def async_step_own_certificate(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The files of a certificate the user has made."""
        if self._retry is None and (page := self._gone_on()) is not None:  # sent twice
            return await page
        plan = self._plan
        if plan is None and (provisioner := self._finished()) is not None:
            plan = provisioner.plan
        if plan is None or self._work is None:
            return self.async_abort(reason="setup_expired")
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                self._own_certificate = await self._uploads.async_certificate(
                    self.hass, user_input, plan.address
                )
            except OwnCertificateError as err:
                errors[err.field] = err.key
            else:
                if (entered := self._retry) is not None:
                    self._retry = None
                    del entered[CERTIFICATE_FROM]  # it is in the dialog now
                    return await self.async_step_syslog_missing(entered)
                return await self._async_plan_servers()
        return self.async_show_form(
            step_id="own_certificate", data_schema=page_schema(user_input or {}, errors), errors=errors,
            description_placeholders={"address": plan.address},
        )

    async def _async_plan_servers(self) -> ConfigFlowResult:
        """What the pages before asked for, checked against the firewall."""
        plan, seen, only = self._plan, self._survey, self._only_server()
        user_input = self._received
        if plan is None or seen is None or user_input is None:
            return self.async_abort(reason="setup_expired")
        wants_syslog, wants_netflow = self._servers_wanted()
        syslog = user_input if wants_syslog else None
        netflow = user_input if wants_netflow else None
        if self._one_port_for_both(syslog, netflow):
            return self._show_reception({"base": "port_used_twice"})
        # The errors below may need a tick taken back, which is on the page before.
        try:
            return await self._async_preview(plan, syslog, netflow)
        except NoPlaceError as err:
            error = err.reason
        except SophosError as err:
            _LOGGER.warning("The firewall's servers could not be read: %s", err)
            error = (
                "cannot_connect" if isinstance(err, SophosConnectionError)
                else "servers_unreadable"
            )
        if only is not None:
            return self._show_reception({"base": error})
        return self._show_scope(seen, {"base": error})

    async def async_step_reception_only(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The same for one server and nothing else."""
        return await self.async_step_reception(user_input)

    async def async_step_syslog_transport(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """UDP or TLS, before the port.

        A form can't change one field when another one changes, and an empty
        port field left open which one it would be (test on a real firewall,
        30.12.2026). So the port comes after, with the usual one filled in.
        """
        if (page := self._gone_on()) is not None:  # sent twice
            return await page
        if self._survey is None or self._work is None:
            return self.async_abort(reason="setup_expired")
        if user_input is None:
            return self._show_first()
        self._transport = user_input[CONF_SYSLOG_TRANSPORT]
        return self._show_reception({})

    def _show_first(self) -> ConfigFlowResult:
        """The first page about the reception: the transport, if there is one."""
        self._own_certificate = None  # other files may be wanted
        if not self._servers_wanted()[0]:
            return self._show_reception({})
        shown = (self._received or {}).get(CONF_SYSLOG_TRANSPORT, self._preselected_syslog()[1])
        return self.async_show_form(
            step_id="syslog_transport", data_schema=vol.Schema(_transport_field(shown))
        )

    def _show_reception(self, errors: dict[str, str]) -> ConfigFlowResult:
        fields: dict[vol.Marker, Any] = {}
        syslog, netflow = self._servers_wanted()
        received = dict(self._received or {})
        if syslog:
            _, transport, port = self._preselected_syslog()
            if transport != self._transport or port is None:
                port = SUGGESTED_SYSLOG_PORT[self._transport]
            if received.pop(CONF_SYSLOG_TRANSPORT, None) != self._transport:
                received.pop(CONF_SYSLOG_PORT, None)  # it was for the other one
            fields[vol.Required(CONF_SYSLOG_PORT, default=port)] = _port_field()
            if self._transport == SYSLOG_TLS:
                fields.update(certificate_field(self._stored_certificate()))
        if netflow:
            fields.update(_netflow_fields(self._preselected_netflow()[1]))
        only = self._only_server()
        if only is not None:  # otherwise the page before has it
            fields[vol.Required("address", default=self._address or "")] = str
        return self.async_show_form(
            step_id="reception" if only is None else "reception_only",
            data_schema=self.add_suggested_values_to_schema(vol.Schema(fields), received),
            errors=errors,
        )

    def _preselected(self, seen: Survey) -> tuple[str, dict[WriteFunction, bool], bool]:
        """View or switch, the functions, and whether to set up SNMP."""
        there = {
            WriteFunction.WIRELESS: seen.has_wireless,
            WriteFunction.VPN: seen.has_vpn,
            # Nobody needs it to watch or switch the firewall, so it takes a
            # tick of its own (review of #251).
            WriteFunction.BACKUP: False,
        }
        return MODE_VIEW, {f: there.get(f, True) for f in WriteFunction}, True

    def _preselected_syslog(self) -> tuple[bool, str, int | None]:
        """Whether to set up syslog, over what and on which port, None for the
        suggested one of the transport."""
        return False, SYSLOG_UDP, None

    def _scope_step(self) -> str:
        """The page to go back to from a preview."""
        if self._only_server() is not None:
            return "reception_only"
        if self._existing_entry() is None:
            return "scope"
        return "scope_existing" if self._usable_account() is None else "scope_rights"

    async def _async_preview(
        self, plan: Plan, syslog: Mapping[str, Any] | None, netflow: Mapping[str, Any] | None
    ) -> ConfigFlowResult:
        """Look at the lists that are added to, then show what is new there."""
        kept = True
        if syslog is not None:
            planned, kept = await self._async_syslog_plan(plan.address, syslog)
            plan = replace(plan, syslog=planned)
        netflow_preview = False
        if netflow is not None:
            wanted, netflow_kept = await self._async_netflow_plan(plan.address, netflow)
            plan = replace(plan, netflow=wanted)
            netflow_preview = not netflow_kept
        if (page := self._gone_on()) is not None:
            return await page
        self._plan, self._netflow_preview = plan, netflow_preview
        if not kept:
            return await self.async_step_preview_syslog()
        if self._netflow_preview:
            return await self.async_step_preview_netflow()
        return await self.async_step_write()  # nothing to write to a list

    def _gone_on(self) -> Coroutine[Any, Any, ConfigFlowResult] | None:
        """The page to show instead, if the dialog was sent twice and the other
        one is already creating things."""
        if self._waiter is not None:
            return self.async_step_create()
        if self._finished() is not None:
            return self.async_step_result()
        return None

    def _one_port_for_both(
        self, syslog: Mapping[str, Any] | None, netflow: Mapping[str, Any] | None
    ) -> bool:
        """Whether syslog over UDP and NetFlow would get the same port.

        What the existing entry has counts too, also where it would change:
        it stays if the new one can't be set up.
        """
        stored = {} if (entry := self._existing_entry()) is None else entry.options
        lines = [
            settings for settings in (
                syslog, stored if stored.get(CONF_SYSLOG_ENABLED, False) else None
            ) if settings is not None
            and settings.get(CONF_SYSLOG_TRANSPORT, SYSLOG_UDP) == SYSLOG_UDP
        ]
        flows = [
            settings for settings in (
                netflow, stored if stored.get(CONF_NETFLOW_ENABLED, False) else None
            ) if settings is not None
        ]
        return bool(
            {int(settings.get(CONF_SYSLOG_PORT, DEFAULT_SYSLOG_PORT)) for settings in lines}
            & {int(settings.get(CONF_NETFLOW_PORT, DEFAULT_NETFLOW_PORT)) for settings in flows}
        )

    async def _async_netflow_plan(
        self, address: str, entered: Mapping[str, Any]
    ) -> tuple[NetflowPlan, bool]:
        """The NetFlow server to add, and whether the one of today stays instead."""
        assert self._work is not None
        # What a try before this one may have added goes first.
        tried = [] if self._work.provisioner is None else self._work.provisioner.created
        servers = tuple(
            server for server in await self._work.admin.netflow_servers()
            if (XML_TAG_NETFLOW, server.label) not in tried
        )
        ours = self._own_account_data().get(CONF_ACCOUNT_NETFLOW_SERVER)
        plan = plan_netflow(address, int(entered[CONF_NETFLOW_PORT]), servers, ours)
        self._others = ", ".join(
            "`{}`".format(server.name.replace("`", "'"))
            for server in servers if server.label != ours
        )
        if not plan.keeps:
            with_server(servers, plan.server)  # else a preview would promise too much
        return plan, plan.keeps

    def _own_account_data(self) -> Mapping[str, Any]:
        """What the existing entry's account has, or nothing."""
        entry = self._existing_entry()
        return {} if entry is None else entry.data.get(CONF_ACCOUNT) or {}

    def _stored_certificate(self) -> Mapping[str, Any]:
        """The certificate the existing entry uses, or nothing."""
        entry = self._existing_entry()
        return {} if entry is None else entry.options.get(CONF_SYSLOG_TLS) or {}

    async def _async_syslog_plan(
        self, address: str, entered: Mapping[str, Any], *, add_authority: bool = False
    ) -> tuple[SyslogPlan, bool]:
        """The syslog server to add, and whether the one of today stays instead.

        ``add_authority``: also if it should be on the firewall already. That
        can't be asked there, and somebody may have removed it.
        """
        assert self._work is not None
        servers = await syslog_servers(self._work.admin)
        own = self._own_certificate if entered[CONF_SYSLOG_TRANSPORT] == SYSLOG_TLS else None
        # What an earlier setup added; the options may have another one by now.
        there = self._own_account_data().get(CONF_ACCOUNT_SYSLOG_CA)
        same = own is not None and is_named_after(there, own)
        plan = SyslogPlan(
            entered[CONF_SYSLOG_TRANSPORT], _syslog_port(entered),
            syslog_server_name(servers),
            replaces=self._own_account_data().get(CONF_ACCOUNT_SYSLOG_SERVER),
            certificate=own,
            authority=there if same else None,
            adds_authority=same and add_authority,
        )
        keeps = kept_server(plan, address, servers) is not None
        return replace(plan, keeps=keeps), keeps

    def _preselected_netflow(self) -> tuple[bool, int]:
        """Whether to set up NetFlow, and on which port."""
        return False, DEFAULT_NETFLOW_PORT

    def _scope_schema(self, seen: Survey) -> vol.Schema:
        mode, functions, snmp = self._preselected(seen)
        entry = self._existing_entry()
        existing = entry is not None
        options = {} if entry is None else entry.options

        def tick(kind: str, works: bool, preselected: bool) -> None:
            # An empty tick next to something that works reads as "off" (test on
            # a real firewall, 30.12.2026). A label can't change with the state,
            # so there it is another field, with a label that says so.
            name = kind + _AGAIN if works else kind
            fields[vol.Required(name, default=preselected)] = bool

        fields: dict[vol.Marker, Any] = {
            vol.Required("mode", default=mode): choice((MODE_VIEW, MODE_SWITCH), "setup_mode"),
        }
        if existing:
            tick("snmp", options.get(CONF_SNMP_ENABLED, False)
                 and options.get(CONF_SNMP_PROTOCOL) == SNMP_V3, snmp)
        tick("syslog", options.get(CONF_SYSLOG_ENABLED, False), self._preselected_syslog()[0])
        tick("netflow", options.get(CONF_NETFLOW_ENABLED, False), self._preselected_netflow()[0])
        details: dict[vol.Marker, Any] = {
            vol.Required(f.value, default=on): bool for f, on in functions.items()
        }
        details[vol.Required("address", default=self._address or "")] = str
        if self._usable_account() is not None:
            details[vol.Required("renew", default=self._renew)] = bool
        # Open if something in it has to be filled in, or was ticked for the user.
        fields[vol.Required("details")] = section(
            vol.Schema(details),
            {"collapsed": self._address is not None and not self._missing},
        )
        if existing:
            return vol.Schema(fields)
        fields[vol.Required("other_ways")] = section(vol.Schema({
            vol.Required("way", default=WAY_CREATE): choice(
                (WAY_CREATE, WAY_NO_SNMP, WAY_OWN, WAY_ADMIN), "setup_way"
            ),
        }), {"collapsed": True})
        return vol.Schema(fields)

    # ── Pages: what the firewall gets for syslog and NetFlow ──────────────────

    async def async_step_preview_syslog(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Exactly what will be written, before anything is (#252)."""
        plan = self._plan
        if plan is None or plan.syslog is None:
            return self.async_abort(reason="setup_expired")
        return self.async_show_menu(
            step_id=(
                "preview_syslog" if plan.syslog.transport != SYSLOG_TLS
                else "preview_syslog_tls" if plan.syslog.certificate is None
                else "preview_syslog_own"
            ),
            menu_options=[
                "preview_netflow" if self._netflow_preview else "write",
                self._scope_step() if self._finished() is None else "syslog_missing",
            ],
            description_placeholders={
                "name": plan.syslog.name, "address": plan.address,
                "port": str(plan.syslog.port),
            },
        )

    async def async_step_preview_syslog_tls(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The same with the certificate."""
        return await self.async_step_preview_syslog()

    async def async_step_preview_syslog_own(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The same with the user's own."""
        return await self.async_step_preview_syslog()

    async def async_step_preview_netflow(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The same for NetFlow. It names the servers that stay: the firewall
        has them in one record, so they are written back with the new one."""
        plan = self._plan
        if plan is None or plan.netflow is None:
            return self.async_abort(reason="setup_expired")
        return self.async_show_menu(
            step_id="preview_netflow",
            menu_options=[
                "write", self._scope_step() if self._finished() is None else "netflow_missing"
            ],
            description_placeholders={
                "name": plan.netflow.server.name, "address": plan.netflow.server.address,
                "port": plan.netflow.server.port, "others": self._others or "–",
            },
        )

    async def async_step_write(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The preview is confirmed, or there is nothing it would add."""
        if self._waiter is not None:  # sent twice
            return await self.async_step_create()
        plan, self._plan = self._plan, None
        if plan is None or self._work is None:
            return self.async_abort(reason="setup_expired")
        if (provisioner := self._work.provisioner) is None:
            return await self._async_create(plan)
        # The account is there; only one of the two is tried again.
        if plan.syslog is not None and not provisioner.outcome.syslog_works:
            provisioner.change_syslog(plan.syslog)
            self._phases = [("set_up_syslog", 1.0, provisioner.set_up_syslog)]
        else:
            provisioner.change_netflow(plan.netflow)
            self._phases = [("set_up_netflow", 1.0, provisioner.set_up_netflow)]
        return await self.async_step_create()

    # ── Page: working ─────────────────────────────────────────────────────────

    async def _async_create(self, plan: Plan) -> ConfigFlowResult:
        assert self._work is not None
        provisioner = self._work.plan(plan)
        if self._only_server() is not None:
            self._phases = []
        elif plan.keeps_account:
            # One phase: the dialog may end right after it, and after two short
            # ones the browser asks once more than there are pages.
            self._phases = [("set_rights", 0.7, provisioner.set_rights)]
        else:
            self._phases = [
                ("create_account", 0.5, provisioner.create_account),
                ("check_account", 0.7, provisioner.check_account),
            ]
        if plan.snmp_user is not None:
            self._phases.append(("set_up_snmp", 0.8, provisioner.set_up_snmp))
        if plan.syslog is not None:
            self._phases.append(("set_up_syslog", 0.9, provisioner.set_up_syslog))
        if plan.netflow is not None:
            self._phases.append(("set_up_netflow", 1.0, provisioner.set_up_netflow))
        return await self.async_step_create()

    async def async_step_create(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """One phase after the other; each has its own text."""
        while True:
            if self._waiter is None:
                self._phase, self._reached, phase = self._phases.pop(0)
                self._waiter = self._start(phase())
            if not self._waiter.done():
                return self.async_show_progress(
                    step_id="create", progress_action=self._phase, progress_task=self._waiter
                )
            self._waiter = None
            assert self._task is not None
            if (err := self._task.exception()) is not None:
                return await self._async_refused(err)
            self.async_update_progress(self._reached)
            if not self._phases:
                return self.async_show_progress_done(next_step_id="result")

    async def _async_refused(self, err: BaseException) -> ConfigFlowResult:
        """Something was refused: take all of it back, then say so."""
        if not isinstance(err, SophosError):
            _LOGGER.error("Unexpected error during the setup", exc_info=err)
        else:
            _LOGGER.warning("The firewall refused the account or its rights: %s", err)
        self._phases = []
        self._error = str(err) or type(err).__name__
        next_step = "refused"
        if (provisioner := self._finished()) is not None and provisioner.plan.keeps_account:
            next_step = "refused_rights"
        elif isinstance(err, AccountLoginError):
            next_step = "refused_login"
        elif isinstance(err, NameTakenError):
            next_step = "look_again"  # with the next free name
        self._after_undo = next_step
        return await self.async_step_undo()

    async def async_step_undo(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Take back what was created; also a page with progress."""
        work = self._work
        if work is None:
            return self.async_abort(reason="setup_expired")
        if self._waiter is None:
            self._waiter = self._start(work.undo())
        if not self._waiter.done():
            return self.async_show_progress(
                step_id="undo", progress_action="undo", progress_task=self._waiter
            )
        self._waiter = None
        return self.async_show_progress_done(next_step_id=self._after_undo)

    async def async_step_look_again(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Another try from the preview on."""
        return await self._async_look(self._connection)

    def _after_refusal(self) -> list[str]:
        # An existing entry has its account; another one goes under Reconfigure.
        return ["look_again"] if self._existing_entry() else ["look_again", "own_account"]

    async def async_step_refused(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The firewall refused; nothing is left on it."""
        return self.async_show_menu(
            step_id="refused", menu_options=self._after_refusal(),
            description_placeholders={"error": self._error},
        )

    async def async_step_refused_rights(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The account that stays did not get its new rights."""
        return self.async_show_menu(
            step_id="refused_rights", menu_options=["look_again", "renew_account"],
            description_placeholders={"error": self._error},
        )

    async def async_step_renew_account(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Then a new account with them instead."""
        self._renew = True
        return await self.async_step_look_again()

    async def async_step_refused_login(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The new account can't log in, most likely another address."""
        return self.async_show_menu(
            step_id="refused_login", menu_options=self._after_refusal(),
            description_placeholders={"address": self._address or "–"},
        )

    # ── Page: an account the user made ────────────────────────────────────────

    async def async_step_own_account(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """User and password of an account made by hand."""
        errors: dict[str, str] = {}
        if user_input is not None:
            self._stop_waiting()  # the tests take a while
            connection = {**self._connection, **user_input}
            errors = await self._async_test_login(connection)
            if not errors:
                self._connection = connection
                self._entered, self._pending = {}, {}  # the administrator's
                return await self.async_step_keep_login()
        return self.async_show_form(
            step_id="own_account",
            data_schema=self.add_suggested_values_to_schema(vol.Schema({
                vol.Required(CONF_USERNAME): str, vol.Required(CONF_PASSWORD): str,
            }), user_input),
            errors=errors,
        )

    async def _async_test_login(self, connection: Mapping[str, Any]) -> dict[str, str]:
        """Errors of a login with these settings, for the form."""
        raise NotImplementedError

    # ── Page: the result ──────────────────────────────────────────────────────

    async def async_step_result(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Which of the result pages fits."""
        provisioner = self._finished()
        if provisioner is None:
            return self.async_abort(reason="setup_expired")
        version = None if self._work is None else self._work.admin.api_version
        # Without a version there is nothing to say, as in connection_check.py.
        if not self._said_untested and version is not None and version not in TESTED_API_VERSIONS:
            self._said_untested = True
            return self.async_show_form(
                step_id="untested", data_schema=vol.Schema({}),
                description_placeholders={"version": version},
            )
        if provisioner.plan.snmp_user is not None and not provisioner.outcome.snmp_works:
            return await self.async_step_snmp_missing()
        return await self._async_after_snmp()

    async def _async_after_snmp(self) -> ConfigFlowResult:
        provisioner = self._finished()
        if (
            provisioner is not None and provisioner.plan.syslog is not None
            and not provisioner.outcome.syslog_works
        ):
            return await self.async_step_syslog_missing()
        if (
            provisioner is not None and provisioner.plan.netflow is not None
            and not provisioner.outcome.netflow_works
        ):
            return await self.async_step_netflow_missing()
        return await self.async_step_done()

    async def async_step_netflow_missing(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The account is good, the NetFlow server is not there."""
        provisioner = self._finished()
        if provisioner is None or provisioner.plan.netflow is None:
            return self.async_abort(reason="setup_expired")
        if user_input is not None:
            if user_input["next"] == NEXT_FINISH:
                provisioner.change_netflow(None)
                return await self.async_step_done()
            syslog = provisioner.plan.syslog
            if self._one_port_for_both(
                None if syslog is None else {
                    CONF_SYSLOG_TRANSPORT: syslog.transport, CONF_SYSLOG_PORT: syslog.port
                }, user_input,
            ):
                return self._show_netflow_missing(
                    provisioner.plan.netflow, provisioner, "port_used_twice"
                )
            provisioner.outcome.netflow_port_error = None  # of the port before
            try:
                netflow, kept = await self._async_netflow_plan(
                    provisioner.plan.address, user_input
                )
            except NoPlaceError as err:
                return self._show_netflow_missing(
                    provisioner.plan.netflow, provisioner, err.reason
                )
            except SophosError as err:
                _LOGGER.warning("The NetFlow servers could not be read: %s", err)
                provisioner.outcome.netflow_error = str(err)
            else:
                if self._waiter is not None:  # sent twice
                    return await self.async_step_create()
                self._plan = replace(provisioner.plan, netflow=netflow)
                if kept or netflow == provisioner.plan.netflow:  # already seen
                    return await self.async_step_write()
                return await self.async_step_preview_netflow()
        return self._show_netflow_missing(
            provisioner.plan.netflow, provisioner, provisioner.outcome.netflow_port_error
        )

    def _show_netflow_missing(
        self, plan: NetflowPlan, provisioner: Provisioner, port_error: str | None
    ) -> ConfigFlowResult:
        return self.async_show_form(
            step_id="netflow_missing",
            data_schema=vol.Schema({
                vol.Required("next", default=NEXT_RETRY): choice(
                    (NEXT_RETRY, NEXT_FINISH), "setup_next_netflow"
                ),
                **_netflow_fields(int(plan.server.port)),
            }),
            errors={CONF_NETFLOW_PORT: port_error} if port_error else {},
            description_placeholders={"error": provisioner.outcome.netflow_error or "–"},
        )

    async def async_step_syslog_missing(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The account is good, syslog doesn't arrive: try again or go on."""
        provisioner = self._finished()
        if provisioner is None or provisioner.plan.syslog is None:
            return self.async_abort(reason="setup_expired")
        plan, outcome = provisioner.plan.syslog, provisioner.outcome
        errors = {}
        if outcome.syslog_port_error:
            errors[CONF_SYSLOG_PORT] = outcome.syslog_port_error
        if user_input is not None:
            if user_input["next"] == NEXT_FINISH:
                provisioner.change_syslog(None)
                return await self._async_after_snmp()
            netflow = provisioner.plan.netflow
            if self._one_port_for_both(
                user_input, None if netflow is None else {CONF_NETFLOW_PORT: netflow.server.port}
            ):
                errors[CONF_SYSLOG_PORT] = "port_used_twice"
                return self._show_syslog_missing(plan, provisioner, errors)
            if user_input[CONF_SYSLOG_TRANSPORT] == SYSLOG_TLS:
                wanted = user_input.get(CERTIFICATE_FROM)
                if wanted == CERTIFICATE_OWN:
                    self._retry = dict(user_input)
                    return await self.async_step_own_certificate()
                if wanted is not None:
                    # The one this page offers: another may have been looked
                    # at in a preview since.
                    self._own_certificate = (
                        plan.certificate if wanted == CERTIFICATE_KEPT else None
                    )
            tried = not outcome.syslog_port_error
            errors, outcome.syslog_port_error = {}, None  # of the port before
            try:
                syslog, kept = await self._async_syslog_plan(
                    provisioner.plan.address, user_input, add_authority=tried
                )
            except SophosError as err:
                _LOGGER.warning("The syslog servers could not be read: %s", err)
                provisioner.outcome.syslog_error = str(err)
            else:
                if self._waiter is not None:  # sent twice
                    return await self.async_step_create()
                self._plan = replace(provisioner.plan, syslog=syslog)
                self._netflow_preview = False  # that was seen before
                if kept or syslog == provisioner.plan.syslog:  # already seen
                    return await self.async_step_write()
                return await self.async_step_preview_syslog()
        return self._show_syslog_missing(plan, provisioner, errors)

    def _show_syslog_missing(
        self, plan: SyslogPlan, provisioner: Provisioner, errors: dict[str, str]
    ) -> ConfigFlowResult:
        return self.async_show_form(
            step_id="syslog_missing",
            data_schema=vol.Schema({
                vol.Required("next", default=NEXT_RETRY): choice(
                    (NEXT_RETRY, NEXT_FINISH), "setup_next_syslog"
                ),
                # A port with an error is shown, so it's clear which one is meant.
                **_syslog_fields(
                    plan.transport,
                    plan.port if errors else own_port(plan.transport, plan.port),
                ),
                **({} if plan.certificate is None else certificate_field(plan.certificate)),
            }),
            errors=errors,
            description_placeholders={
                "error": provisioner.outcome.syslog_error or "–",
                "address": provisioner.plan.address,
            },
        )

    async def async_step_untested(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Nobody ran the integration with this SFOS version yet; go on."""
        return await self.async_step_result()

    def _finished(self) -> Provisioner | None:
        return None if self._work is None else self._work.provisioner

    async def async_step_snmp_missing(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The account is good, SNMP doesn't answer: try again or go on."""
        provisioner = self._finished()
        if provisioner is None or self._survey is None:
            return self.async_abort(reason="setup_expired")
        outcome, menu = provisioner.outcome, ["snmp_finish", "snmp_retry"]
        step_id = "snmp_silent"
        if not outcome.snmp_ready:
            step_id = "snmp_refused"
        elif self._survey.zones_to_offer(provisioner.plan.address):
            step_id = "snmp_missing"
            menu.insert(1, "snmp_zone")
        return self.async_show_menu(
            step_id=step_id, menu_options=menu,
            description_placeholders={
                "error": outcome.snmp_error or "–", "address": provisioner.plan.address,
            },
        )

    async def async_step_snmp_refused(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The same when the firewall refused one of the changes."""
        return await self.async_step_snmp_missing()

    async def async_step_snmp_silent(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The same when no exception rule can help."""
        return await self.async_step_snmp_missing()

    async def async_step_snmp_finish(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Go on without SNMP."""
        return await self._async_snmp_phase("take_back_snmp")

    async def async_step_snmp_retry(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The same once more."""
        return await self._async_snmp_phase("set_up_snmp")

    async def _async_snmp_phase(self, name: str) -> ConfigFlowResult:
        provisioner = self._finished()
        if provisioner is None:
            return self.async_abort(reason="setup_expired")
        if self._waiter is None:  # else sent twice
            self._phases = [(name, 1.0, getattr(provisioner, name))]
        return await self.async_step_create()

    async def async_step_snmp_zone(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Where Home Assistant comes in, for an exception rule there."""
        provisioner = self._finished()
        if provisioner is None or self._survey is None:
            return self.async_abort(reason="setup_expired")
        if user_input is not None:
            provisioner.allow_in(user_input["zone"])
            return await self._async_snmp_phase("set_up_snmp")
        address = provisioner.plan.address
        return self.async_show_form(
            step_id="snmp_zone",
            data_schema=vol.Schema({
                # Nothing chosen beforehand: a wrong zone would be of no use.
                vol.Required("zone"): SelectSelector(SelectSelectorConfig(
                    options=list(self._survey.zones_to_offer(address)),
                    mode=SelectSelectorMode.DROPDOWN,
                )),
            }),
            description_placeholders={"address": address},
        )

    def _kept_snmp_user(self) -> str | None:
        """None for a new setup; account_flow.py knows the user of today."""
        return None

    def _shown_rule(self, outcome: Outcome) -> str:
        """The exception rule and its IP host, new or of today."""
        made = made_objects(outcome)
        if CONF_ACCOUNT_SNMP_RULE not in made:
            made = dict(self._own_account_data())
        names = [made.get(key) for key in (CONF_ACCOUNT_SNMP_RULE, CONF_ACCOUNT_SNMP_HOST)]
        return ", ".join(f"`{name}`" for name in names if name) or "–"

    def _reuses_a_removed_server(self, plan: Plan, outcome: Outcome) -> bool:
        """Another dialog removed a server of ours that this one built on."""
        account = self._own_account_data()
        syslog = plan.syslog is not None and outcome.syslog_works and (
            outcome.syslog_server == plan.syslog.replaces
            and account.get(CONF_ACCOUNT_SYSLOG_SERVER) != outcome.syslog_server
        )
        netflow = plan.netflow is not None and outcome.netflow_server is not None and (
            plan.netflow.keeps
            and account.get(CONF_ACCOUNT_NETFLOW_SERVER) != outcome.netflow_server.label
        )
        return syslog or netflow

    def _kept_server(self, kind: str) -> str | None:
        """As for SNMP: the server of today that stays."""
        return None

    async def async_step_done(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """What was found and created; Submit stores the account."""
        provisioner = self._finished()
        if provisioner is None:
            return self.async_abort(reason="setup_expired")
        plan, outcome = provisioner.plan, provisioner.outcome
        only = self._only_server()
        if only is not None and not (
            outcome.syslog_works or outcome.netflow_works or outcome.snmp_works
        ):
            return self.async_abort(reason="server_unchanged")
        if user_input is not None or only is not None or plan.keeps_account:
            # A server alone was confirmed in its preview, and an account that
            # stays with the page before; no page more.
            self._stop_waiting()  # the first start of the entry takes a while
            existing = self._existing_entry()  # may end the dialog: before the rest
            if (reason := self._outdated()) is not None:
                return self.async_abort(reason=reason)
            if self._reuses_a_removed_server(plan, outcome) or (
                plan.keeps_account and self._account_to_keep() != self._account_seen
            ):  # another dialog was faster
                return self.async_abort(reason="setup_expired")
            if only is not None:
                work, self._work = self._work, None
                assert work is not None
                work.hand_over_syslog()
                return await self._async_store_server(only, outcome, _options(plan, outcome), work)
            data = {
                **self._connection,
                CONF_USERNAME: plan.account,
                CONF_PASSWORD: outcome.password,
                CONF_ACCOUNT: {
                    CONF_ACCOUNT_NAME: plan.account,
                    CONF_ACCOUNT_PROFILE: plan.profile,
                    CONF_ACCOUNT_SNMP_USER: plan.snmp_user,
                    CONF_ACCOUNT_FUNCTIONS: sorted(plan.functions),
                },
            }
            data[CONF_ACCOUNT].update(made_objects(outcome))
            if self._survey is not None and self._survey.hostname:
                data[CONF_FIREWALL_NAME] = self._survey.hostname
            # From here on it is not taken back any more.
            options = _options(plan, outcome)
            work, self._work = self._work, None
            assert work is not None
            work.hand_over_syslog()
            if existing is not None:
                return await self._async_switch_account(data, options, work)
            async_clean_up(self.hass, work, work.settle())
            return await self._async_account_ready(data, options)
        return self.async_show_form(
            step_id="done_rights" if outcome.missing else "done", data_schema=vol.Schema({}),
            description_placeholders={
                "account": plan.account, "profile": plan.profile,
                "snmp_user": plan.snmp_user or self._kept_snmp_user() or "–",
                "snmp_filled": _filled(outcome.agent_filled),
                "snmp_rule": self._shown_rule(outcome),
                "syslog_server": outcome.syslog_server or self._kept_server("syslog") or "–",
                "netflow_server": (
                    self._kept_server("netflow") or "–" if outcome.netflow_server is None
                    else outcome.netflow_server.name
                ),
                "rules": str(outcome.found.get(XML_TAG_FIREWALL_RULE, "–")),
                "interfaces": str(outcome.found.get(XML_TAG_INTERFACE, "–")),
                "areas": "\n".join(f"- {area}" for area in outcome.missing),
            },
        )

    async def async_step_done_rights(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The same with areas the account can't read."""
        return await self.async_step_done(user_input)


def made_objects(outcome: Outcome) -> dict[str, Any]:
    """What an account remembers of the servers and the exception rule for SNMP
    the setup made."""
    made: dict[str, Any] = {}
    if outcome.snmp_rule is not None:
        made[CONF_ACCOUNT_SNMP_RULE] = outcome.snmp_rule
        made[CONF_ACCOUNT_SNMP_HOST] = outcome.snmp_host
    if outcome.syslog_works:
        made[CONF_ACCOUNT_SYSLOG_SERVER] = outcome.syslog_server
        made[CONF_ACCOUNT_SYSLOG_CA] = outcome.syslog_ca
    if outcome.netflow_server is not None:
        made[CONF_ACCOUNT_NETFLOW_SERVER] = outcome.netflow_server.label
    return made


def _filled(fields: tuple[str, ...]) -> str:
    """The SNMP agent's fields that get a placeholder, named as on the firewall."""
    return ", ".join(f"{name} `{AGENT_PLACEHOLDERS[name]}`" for name in fields) or "–"


def _options(plan: Plan, outcome: Outcome) -> dict[str, Any]:
    """SNMP and write access as set up."""
    options: dict[str, Any] = {
        CONF_SNMP_ENABLED: plan.snmp_user is not None,
        CONF_SNMP_PROTOCOL: DEFAULT_SNMP_PROTOCOL_NEW,
        CONF_WRITE_ACCESS: bool(plan.functions),
    }
    if plan.snmp_user is not None:
        options.update(snmp_settings(plan.snmp_user, outcome.auth_password, outcome.priv_password))
    if outcome.syslog_works and plan.syslog is not None:
        options.update({
            CONF_SYSLOG_ENABLED: True,
            CONF_SYSLOG_TRANSPORT: plan.syslog.transport,
            CONF_SYSLOG_PORT: plan.syslog.port,
            CONF_SYSLOG_SOURCE: "",  # the firewall's own address
        })
        if outcome.syslog_certificate is not None:
            options[CONF_SYSLOG_TLS] = outcome.syslog_certificate
    if outcome.netflow_server is not None:
        options.update({
            CONF_NETFLOW_ENABLED: True,
            CONF_NETFLOW_PORT: int(outcome.netflow_server.port),
            CONF_NETFLOW_SOURCE: "",  # the firewall's own address
        })
    return options


def _netflow_fields(port: int) -> dict[vol.Marker, Any]:
    return {
        vol.Required(CONF_NETFLOW_PORT, default=port): _port_field(),
    }


def _port_field() -> NumberSelector:
    return NumberSelector(NumberSelectorConfig(
        min=1, max=65535, step=1, mode=NumberSelectorMode.BOX
    ))


def own_port(transport: str, port: int) -> int | None:
    """The syslog port, or None if it is just the suggested one: the field stays
    empty then, and follows the transport."""
    return None if port == SUGGESTED_SYSLOG_PORT[transport] else port


def _syslog_port(entered: Mapping[str, Any]) -> int:
    """The port that was entered, or the suggested one of the transport."""
    return int(entered.get(CONF_SYSLOG_PORT) or SUGGESTED_SYSLOG_PORT[entered[CONF_SYSLOG_TRANSPORT]])


def certificate_field(stored: Mapping[str, Any]) -> dict[vol.Marker, Any]:
    """Made by Home Assistant, or the user's own; the one in use can stay."""
    options: tuple[str, ...] = (CERTIFICATE_MADE, CERTIFICATE_OWN)
    if own_for(stored, stored.get(ADDRESS, "")):
        options = (CERTIFICATE_KEPT, *options)
    # One that has ended needs new files, not another kind.
    first = CERTIFICATE_OWN if stored.get(OWN) and len(options) == 2 else options[0]
    return {
        vol.Required(CERTIFICATE_FROM, default=first): choice(options, "syslog_certificate"),
    }


def _transport_field(transport: str) -> dict[vol.Marker, Any]:
    return {
        vol.Required(CONF_SYSLOG_TRANSPORT, default=transport): choice(
            (SYSLOG_UDP, SYSLOG_TLS), "syslog_transport"
        ),
    }


def _syslog_fields(transport: str, port: int | None) -> dict[vol.Marker, Any]:
    """Both on one page, where something went wrong with them."""
    return {
        **_transport_field(transport),
        # Empty rather than a number that would be wrong for the other transport:
        # a form can't change one field when another one changes.
        vol.Optional(
            CONF_SYSLOG_PORT, description={"suggested_value": port}
        ): _port_field(),
    }


def choice(options: tuple[str, ...], translation_key: str) -> SelectSelector:
    """One of a few, all in sight."""
    return SelectSelector(SelectSelectorConfig(
        options=list(options), translation_key=translation_key, mode=SelectSelectorMode.LIST,
    ))
