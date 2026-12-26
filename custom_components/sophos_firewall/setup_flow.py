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
import ipaddress
import logging
import socket
from collections.abc import Callable, Coroutine, Mapping
from typing import Any

import voluptuous as vol
from aio_syslog_netflow import AioSyslogNetflowError
from homeassistant.config_entries import ConfigEntry, ConfigEntryState, ConfigFlow, ConfigFlowResult
from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_PORT, CONF_USERNAME
from homeassistant.core import CALLBACK_TYPE, HassJob, HomeAssistant, callback
from homeassistant.data_entry_flow import section
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.event import async_call_later
from homeassistant.helpers.selector import (
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
)
from homeassistant.util.ulid import ulid_now

from . import session as xml_session
from .const import (
    CONF_ACCOUNT,
    CONF_ACCOUNT_FUNCTIONS,
    CONF_ACCOUNT_NAME,
    CONF_ACCOUNT_PROFILE,
    CONF_ACCOUNT_SNMP_USER,
    CONF_ACCOUNT_SYSLOG_CA,
    CONF_ACCOUNT_SYSLOG_SERVER,
    CONF_CERTIFICATE_SHA256,
    CONF_FIREWALL_NAME,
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
    DEFAULT_SNMP_PROTOCOL_NEW,
    DEFAULT_SYSLOG_PORT,
    DOMAIN,
    SNMP_V3,
    SYSLOG_TLS,
    SYSLOG_UDP,
    TESTED_API_VERSIONS,
    XML_MAX_CONCURRENT_REQUESTS,
    XML_TAG_ADMIN_PROFILE,
    XML_TAG_CA,
    XML_TAG_FIREWALL_RULE,
    XML_TAG_INTERFACE,
    XML_TAG_SNMP_AGENT,
    XML_TAG_SNMP_USER,
    XML_TAG_SYSLOG_SERVER,
    XML_TAG_USER,
    XML_TAG_ZONE,
)
from .provisioning import (
    ACCOUNT_NAME,
    PROFILE_NAME,
    SNMP_USER_NAME,
    AccountLoginError,
    NameTakenError,
    Outcome,
    Plan,
    Provisioner,
    SophosAdminClient,
    Survey,
    SyslogPlan,
    SyslogPort,
    SyslogPortError,
    free_name,
    survey,
)
from .request_slot import request_slot
from .rights import WriteFunction
from .snmp_client import snmp_client_from_options
from .sophos_client import SophosClient, SophosError
from .syslog_receiver import FirstLine, port_errors
from .syslog_tls import make_certificate

_LOGGER = logging.getLogger(__name__)

#: After this long on the result page everything is taken back: the browser
#: may be closed for good, and the admin password is still in memory.
FORGOTTEN_AFTER = 30 * 60

#: How long the setup keeps the syslog port open for the entry to take over.
SYSLOG_HANDOVER = 120

#: Texts of the notices about what is still on the firewall: from a setup
#: that was given up, or from an account that is no longer used.
LEFT_SETUP, LEFT_OLD = "setup_leftover", "account_leftover"

MODE_VIEW, MODE_SWITCH = "view", "switch"
WAY_CREATE, WAY_NO_SNMP, WAY_OWN, WAY_ADMIN = "create", "no_snmp", "own_account", "admin"
NEXT_RETRY, NEXT_FINISH = "retry", "finish"
KEEP_ZONES = "none"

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


def address_of(host: str) -> str | None:
    """The IPv4 address of the firewall, whose syslog is accepted (blocking)."""
    try:
        return socket.gethostbyname(host)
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
        self.syslog_source: str | None = None
        self.connection = dict(connection)
        self._sessions = [self._session()]
        self.admin = SophosAdminClient(self._sessions[0], *self._login(
            connection[CONF_USERNAME], connection[CONF_PASSWORD]
        ), slot=slot)
        self.provisioner: Provisioner | None = None

    def _session(self) -> Any:
        return xml_session.create_xml_session(
            self.connection.get(CONF_VERIFY_SSL, False),
            fingerprint=self.connection.get(CONF_CERTIFICATE_SHA256),
        )

    def _login(self, username: str, password: str) -> tuple[str, int, str, str]:
        return self.connection[CONF_HOST], self.connection[CONF_PORT], username, password

    def plan(self, plan: Plan) -> Provisioner:
        """A provisioner for ``plan`` on this login."""
        self.provisioner = Provisioner(
            self.admin, plan, login=self._new_account, ask_snmp=self._ask_snmp,
            open_syslog=self._open_syslog,
        )
        return self.provisioner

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

    async def _open_syslog(self, plan: SyslogPlan) -> tuple[SyslogPort, dict[str, str] | None]:
        assert self.provisioner is not None
        address = self.provisioner.plan.address
        certificate = None
        if plan.transport == SYSLOG_TLS:
            certificate = await self._hass.async_add_executor_job(make_certificate, address)
        self.syslog_source = await self._hass.async_add_executor_job(
            address_of, self.connection[CONF_HOST]
        )
        await self._pause_syslog(plan.port)
        port = FirstLine()
        try:
            await port.async_open(
                self._hass, plan.port, self.syslog_source or self.connection[CONF_HOST], certificate
            )
        except AioSyslogNetflowError as err:
            _LOGGER.warning("Port %s for syslog could not be opened: %s", plan.port, err)
            raise SyslogPortError(next(iter(port_errors(err).values()))) from err
        return port, certificate

    async def _pause_syslog(self, port: int) -> None:
        """Close the entry's own port: with another certificate it can't be shared."""
        if self._entry is None or self._entry.state is not ConfigEntryState.LOADED:
            return
        receiver = self._entry.runtime_data.syslog
        if receiver is not None and receiver.port == port:
            self._syslog_paused = True
            await receiver.async_close()

    @callback
    def hand_over_syslog(self) -> None:
        """Keep the port open until the entry has it too.

        The firewall's TLS connection lasts only while somebody listens, and
        the firewall would come back only after up to 45 minutes.
        """
        self._syslog_paused = False  # the entry reloads for its new account
        if self.provisioner is None or (port := self.provisioner.syslog_port) is None:
            return
        self.provisioner.syslog_port = None

        async def close(_now: object) -> None:
            await port.async_close()

        async_call_later(
            self._hass, SYSLOG_HANDOVER, HassJob(close, cancel_on_shutdown=True)
        )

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


async def async_abandon(
    hass: HomeAssistant, work: SetupWork, running: asyncio.Task[Any] | None
) -> None:
    """Take back what a dialog created that is gone; name what stays.

    ``running`` is waited for, not cancelled: a write cut off halfway may be
    applied all the same (#46), and then nobody would know about it.
    """
    try:
        if running is not None:
            await asyncio.wait({running})
        if work.provisioner is not None:
            async_report_leftover(
                hass, work.connection[CONF_HOST], await work.provisioner.undo()
            )
    finally:
        await work.close()


def account_objects(account: Mapping[str, Any]) -> list[tuple[str, str]]:
    """What the setup made for this account, in the order it can be removed:
    a profile in use stays on the firewall."""
    objects = [
        (XML_TAG_SYSLOG_SERVER, account.get(CONF_ACCOUNT_SYSLOG_SERVER)),
        (XML_TAG_CA, account.get(CONF_ACCOUNT_SYSLOG_CA)),  # used by the server
        (XML_TAG_SNMP_USER, account[CONF_ACCOUNT_SNMP_USER]),
        (XML_TAG_USER, account[CONF_ACCOUNT_NAME]),
        (XML_TAG_ADMIN_PROFILE, account[CONF_ACCOUNT_PROFILE]),
    ]
    return [(tag, name) for tag, name in objects if name]


async def async_retire(
    hass: HomeAssistant, work: SetupWork, objects: list[tuple[str, str]]
) -> None:
    """Remove an account that is no longer used; name what stays.

    The SNMP agent and the zones stay as they are: other tools may use SNMP
    by now.
    """
    left = []
    try:
        for tag, name in objects:
            try:
                await work.admin.remove(tag, name)
            except SophosError as err:
                _LOGGER.warning("Could not remove %s from the firewall: %s", tag, err)
                left.append((tag, name))
    finally:
        await work.close()
    async_report_leftover(hass, work.connection[CONF_HOST], left, LEFT_OLD)


@callback
def async_report_account_left(
    hass: HomeAssistant, host: str, account: Mapping[str, Any]
) -> None:
    """The entry is deleted, its account is still on the firewall."""
    async_report_leftover(hass, host, account_objects(account), LEFT_OLD)


@callback
def async_report_leftover(
    hass: HomeAssistant, host: str, left: list[tuple[str, str]], text: str = LEFT_SETUP
) -> None:
    """A repair notice naming what could not be removed, or none."""
    if not left:
        return
    what = {
        XML_TAG_SNMP_AGENT: "Administration > SNMP",
        XML_TAG_ZONE: "Network > Zones: {name} (SNMP)",
        XML_TAG_SYSLOG_SERVER: "System services > Log settings: {name}",
        XML_TAG_CA: "Certificates > Certificate authorities: {name}",
    }
    ir.async_create_issue(
        # Neither persistent nor named after the host: Home Assistant puts
        # both into every diagnostics download (see issues.py).
        hass, DOMAIN, f"{text}_{ulid_now()}",
        is_fixable=False, is_persistent=False, severity=ir.IssueSeverity.WARNING,
        translation_key=text,
        translation_placeholders={
            "host": host,
            "objects": "\n".join(
                f"- {what.get(tag, tag + ': {name}').format(name=name)}" for tag, name in left
            ),
        },
    )


class AccountSetupFlow(ConfigFlow):
    """The pages from the admin login to the new account."""

    def __init__(self) -> None:
        self._connection: dict[str, Any] = {}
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
        self._after_undo = "refused"
        self._error = ""
        self._forgotten: CALLBACK_TYPE | None = None
        self._expired = False
        self._said_untested = False

    # ── What the flow has to add ──────────────────────────────────────────────

    def _existing_entry(self) -> ConfigEntry | None:
        """The entry that gets a new account, or None during the setup."""
        raise NotImplementedError

    async def _async_switch_account(
        self, data: dict[str, Any], options: dict[str, Any], work: SetupWork
    ) -> ConfigFlowResult:
        """Store the new account in the existing entry; closes ``work``."""
        raise NotImplementedError

    async def _async_account_ready(
        self, data: dict[str, Any], options: dict[str, Any]
    ) -> ConfigFlowResult:
        """Store the new account: connection data and options."""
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
        self._task = self.hass.async_create_background_task(work, "sophos_firewall setup")

        return self.hass.async_create_task(
            self._wait(self._task), "sophos_firewall setup dialog"
        )

    @staticmethod
    async def _wait(task: asyncio.Task[Any]) -> None:
        await asyncio.wait({task})

    def _slot(self) -> asyncio.Semaphore:
        """One request at a time, also while the existing entry polls."""
        if (entry := self._existing_entry()) is not None:
            return request_slot(self.hass, entry)
        return asyncio.Semaphore(XML_MAX_CONCURRENT_REQUESTS)

    @callback
    def async_remove(self) -> None:
        """The dialog is gone; without a stored account, so is its work."""
        self._stop_waiting()
        if (work := self._work) is None:
            return
        self._work = None
        self.hass.async_create_background_task(
            async_abandon(self.hass, work, self._task), "sophos_firewall setup clean-up"
        )

    @callback
    def _stop_waiting(self) -> None:
        if self._forgotten is not None:
            self._forgotten()
            self._forgotten = None

    @callback
    def _wait_for_user(self) -> None:
        """From here on something is on the firewall and nobody may come back."""

        @callback
        def forgotten(_now: object) -> None:
            self._forgotten = None
            self._expired = True
            self.async_remove()

        self._stop_waiting()
        self._forgotten = async_call_later(self.hass, FORGOTTEN_AFTER, forgotten)

    async def _async_discard_work(self) -> None:
        """Close the admin login without taking anything back."""
        self._stop_waiting()
        if (work := self._work) is not None:
            self._work = None
            await work.close()

    # ── Page: look at the firewall ────────────────────────────────────────────

    async def _async_look(self, connection: dict[str, Any]) -> ConfigFlowResult:
        """Start with a login that turned out to be a full administrator."""
        await self._async_discard_work()
        self._connection = connection
        self._work = SetupWork(
            self.hass, connection, slot=self._slot(), entry=self._existing_entry()
        )
        self._address = await self.hass.async_add_executor_job(
            own_ipv4, connection[CONF_HOST], connection[CONF_PORT]
        )
        return await self.async_step_look()

    async def async_step_look(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Read what is there, up to a minute."""
        if self._work is None:
            return await self._async_look(self._connection)
        if self._waiter is None:
            self._waiter = self._start(survey(self._work.admin, self._address))
        if not self._waiter.done():
            return self.async_show_progress(
                step_id="look", progress_action="look", progress_task=self._waiter
            )
        self._waiter = None
        assert self._task is not None
        try:
            self._survey = self._task.result()
        except SophosError as err:
            _LOGGER.warning("The firewall could not be looked at: %s", err)
            return self.async_show_progress_done(next_step_id="look_failed")
        return self.async_show_progress_done(
            next_step_id="keep_login" if self._survey.restricted else "scope"
        )

    async def async_step_look_failed(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Back to where the connection was entered."""
        await self._async_discard_work()
        return await self._async_look_failed()

    async def async_step_keep_login(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Use the entered login itself."""
        await self._async_discard_work()
        return await self._async_keep_login()

    # ── Page: how much, and what will be created ──────────────────────────────

    async def async_step_scope(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """View only or also switch, and the preview."""
        seen = self._survey
        if seen is None or self._work is None:
            return self.async_abort(reason="setup_expired")
        errors: dict[str, str] = {}
        existing = self._existing_entry()
        account = free_name(ACCOUNT_NAME, seen.accounts, "-")
        profile = free_name(PROFILE_NAME, seen.profiles, " ")
        snmp_user = free_name(SNMP_USER_NAME, seen.snmp_users, "-")
        if user_input is not None:
            way = user_input["other_ways"]["way"] if existing is None else (
                WAY_CREATE if user_input["snmp"] else WAY_NO_SNMP
            )
            if way == WAY_ADMIN:
                return await self.async_step_keep_login()
            if way == WAY_OWN:
                return await self.async_step_own_account()
            details = user_input["details"]
            try:
                address = str(ipaddress.IPv4Address(details["address"].strip()))
            except ValueError:
                errors["base"] = "address_needed"
            else:
                switching = user_input["mode"] == MODE_SWITCH
                functions = frozenset(
                    f for f in WriteFunction if switching and details[f.value]
                )
                return await self._async_create(Plan(
                    account, profile, address, functions,
                    snmp_user=None if way == WAY_NO_SNMP else snmp_user,
                    snmp_zone=seen.zone if user_input.get("allow_zone") else None,
                    syslog=self._syslog_plan(details) if user_input["syslog"] else None,
                ))
        return self.async_show_form(
            step_id="scope" if existing is None else "scope_existing",
            data_schema=self.add_suggested_values_to_schema(self._scope_schema(seen), user_input),
            errors=errors,
            description_placeholders={
                "account": account, "profile": profile, "snmp_user": snmp_user,
                "zone": seen.zone or "–",
                "old_account": "–" if existing is None else existing.data[CONF_USERNAME],
            },
        )

    def _preselected(self, seen: Survey) -> tuple[str, dict[WriteFunction, bool], bool]:
        """View or switch, the functions, and whether to set up SNMP."""
        there = {WriteFunction.WIRELESS: seen.has_wireless, WriteFunction.VPN: seen.has_vpn}
        return MODE_VIEW, {f: there.get(f, True) for f in WriteFunction}, True

    def _preselected_syslog(self) -> tuple[bool, str, int]:
        """Whether to set up syslog, over what and on which port."""
        return False, SYSLOG_UDP, DEFAULT_SYSLOG_PORT

    def _syslog_plan(self, entered: Mapping[str, Any]) -> SyslogPlan:
        account: Mapping[str, Any] = {}
        if (entry := self._existing_entry()) is not None:
            account = entry.data.get(CONF_ACCOUNT) or {}
        return SyslogPlan(
            entered[CONF_SYSLOG_TRANSPORT], int(entered[CONF_SYSLOG_PORT]),
            replaces=account.get(CONF_ACCOUNT_SYSLOG_SERVER),
        )

    def _scope_schema(self, seen: Survey) -> vol.Schema:
        mode, functions, snmp = self._preselected(seen)
        existing = self._existing_entry() is not None
        fields: dict[vol.Marker, Any] = {
            vol.Required("mode", default=mode): _choice((MODE_VIEW, MODE_SWITCH), "setup_mode"),
        }
        if existing:
            fields[vol.Required("snmp", default=snmp)] = bool
        syslog, transport, port = self._preselected_syslog()
        fields[vol.Required("syslog", default=syslog)] = bool
        if seen.zone_needs_snmp:
            # A change to something that is there: only with a tick of its own.
            fields[vol.Required("allow_zone", default=False)] = bool
        details: dict[vol.Marker, Any] = {
            vol.Required(f.value, default=on): bool for f, on in functions.items()
        }
        details[vol.Required("address", default=self._address or "")] = str
        fields[vol.Required("details")] = section(vol.Schema({
            **details, **_syslog_fields(transport, port),
        }), {"collapsed": self._address is not None})
        if existing:
            return vol.Schema(fields)
        fields[vol.Required("other_ways")] = section(vol.Schema({
            vol.Required("way", default=WAY_CREATE): _choice(
                (WAY_CREATE, WAY_NO_SNMP, WAY_OWN, WAY_ADMIN), "setup_way"
            ),
        }), {"collapsed": True})
        return vol.Schema(fields)

    # ── Page: working ─────────────────────────────────────────────────────────

    async def _async_create(self, plan: Plan) -> ConfigFlowResult:
        assert self._work is not None
        provisioner = self._work.plan(plan)
        self._phases = [
            ("create_account", 0.5, provisioner.create_account),
            ("check_account", 0.7, provisioner.check_account),
        ]
        if plan.snmp_user is not None:
            self._phases.append(("set_up_snmp", 0.8, provisioner.set_up_snmp))
        if plan.syslog is not None:
            self._phases.append(("set_up_syslog", 1.0, provisioner.set_up_syslog))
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
                self._wait_for_user()
                return self.async_show_progress_done(next_step_id="result")

    async def _async_refused(self, err: BaseException) -> ConfigFlowResult:
        """Something was refused: take all of it back, then say so."""
        if not isinstance(err, SophosError):
            _LOGGER.error("Unexpected error during the setup", exc_info=err)
        else:
            _LOGGER.warning("The firewall refused the new account: %s", err)
        self._phases = []
        self._error = str(err) or type(err).__name__
        next_step = "refused"
        if isinstance(err, AccountLoginError):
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
        if work is None or work.provisioner is None:
            return self.async_abort(reason="setup_expired")
        if self._waiter is None:
            self._waiter = self._start(work.provisioner.undo())
        if not self._waiter.done():
            return self.async_show_progress(
                step_id="undo", progress_action="undo", progress_task=self._waiter
            )
        self._waiter = None
        assert self._task is not None
        async_report_leftover(self.hass, work.connection[CONF_HOST], self._task.result())
        work.provisioner = None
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
            connection = {**self._connection, **user_input}
            errors = await self._async_test_login(connection)
            if not errors:
                self._connection = connection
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
        if not self._said_untested and version not in TESTED_API_VERSIONS:
            self._said_untested = True
            return self.async_show_form(
                step_id="untested", data_schema=vol.Schema({}),
                description_placeholders={"version": version or "–"},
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
        return await self.async_step_done()

    async def async_step_syslog_missing(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The account is good, syslog doesn't arrive: try again or go on."""
        provisioner = self._finished()
        if provisioner is None or provisioner.plan.syslog is None:
            return self.async_abort(reason="setup_expired")
        if user_input is not None:
            if user_input["next"] == NEXT_FINISH:
                provisioner.change_syslog(None)
                return await self.async_step_done()
            provisioner.change_syslog(self._syslog_plan(user_input))
            self._stop_waiting()
            self._phases = [("set_up_syslog", 1.0, provisioner.set_up_syslog)]
            return await self.async_step_create()
        plan, outcome = provisioner.plan.syslog, provisioner.outcome
        return self.async_show_form(
            step_id="syslog_missing",
            data_schema=vol.Schema({
                vol.Required("next", default=NEXT_RETRY): _choice(
                    (NEXT_RETRY, NEXT_FINISH), "setup_next_syslog"
                ),
                **_syslog_fields(plan.transport, plan.port),
            }),
            errors={CONF_SYSLOG_PORT: outcome.syslog_port_error} if outcome.syslog_port_error else {},
            description_placeholders={
                "error": outcome.syslog_error or "–", "address": provisioner.plan.address,
            },
        )

    async def async_step_untested(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Nobody ran the integration with this SFOS version yet; go on."""
        return await self.async_step_result()

    def _finished(self) -> Provisioner | None:
        return None if self._expired or self._work is None else self._work.provisioner

    async def async_step_snmp_missing(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The account is good, SNMP doesn't answer: try again or go on."""
        provisioner = self._finished()
        if provisioner is None or self._survey is None:
            return self.async_abort(reason="setup_expired")
        if user_input is not None:
            if user_input["next"] == NEXT_FINISH:
                return await self._async_after_snmp()
            zone = user_input.get("zone", KEEP_ZONES)
            provisioner.allow_zone(None if zone == KEEP_ZONES else zone)
            self._stop_waiting()
            self._phases = [("set_up_snmp", 1.0, provisioner.set_up_snmp)]
            return await self.async_step_create()
        fields: dict[vol.Marker, Any] = {
            vol.Required("next", default=NEXT_RETRY): _choice(
                (NEXT_RETRY, NEXT_FINISH), "setup_next"
            ),
        }
        if self._survey.zones_without_snmp:
            fields[vol.Required("zone", default=KEEP_ZONES)] = SelectSelector(
                SelectSelectorConfig(
                    options=[KEEP_ZONES, *self._survey.zones_without_snmp],
                    translation_key="setup_zone", mode=SelectSelectorMode.DROPDOWN,
                )
            )
        return self.async_show_form(
            step_id="snmp_missing", data_schema=vol.Schema(fields),
            description_placeholders={
                "error": provisioner.outcome.snmp_error or "–",
                "address": provisioner.plan.address,
            },
        )

    async def async_step_done(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """What was found and created; Submit stores the account."""
        provisioner = self._finished()
        if provisioner is None:
            return self.async_abort(reason="setup_expired")
        plan, outcome = provisioner.plan, provisioner.outcome
        if user_input is not None:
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
            if outcome.syslog_works:
                data[CONF_ACCOUNT].update({
                    CONF_ACCOUNT_SYSLOG_SERVER: outcome.syslog_server,
                    CONF_ACCOUNT_SYSLOG_CA: outcome.syslog_ca,
                })
            if self._survey is not None and self._survey.hostname:
                data[CONF_FIREWALL_NAME] = self._survey.hostname
            # From here on it is not taken back any more.
            options = _options(plan, outcome)
            if self._work is not None:
                self._work.hand_over_syslog()
                if outcome.syslog_works:
                    options[CONF_SYSLOG_SOURCE] = self._work.syslog_source or ""
                else:
                    # Only what the syslog step could not take back.
                    async_report_leftover(self.hass, self._connection[CONF_HOST], [
                        item for item in provisioner.created
                        if item[0] in (XML_TAG_SYSLOG_SERVER, XML_TAG_CA)
                    ])
            if self._existing_entry() is not None and self._work is not None:
                self._stop_waiting()
                work, self._work = self._work, None
                return await self._async_switch_account(data, options, work)
            await self._async_discard_work()
            return await self._async_account_ready(data, options)
        return self.async_show_form(
            step_id="done_rights" if outcome.missing else "done", data_schema=vol.Schema({}),
            description_placeholders={
                "account": plan.account, "profile": plan.profile,
                "snmp_user": plan.snmp_user or "–",
                "syslog_server": outcome.syslog_server or "–",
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


def _options(plan: Plan, outcome: Outcome) -> dict[str, Any]:
    """SNMP and write access as set up. SNMP that never answered is off, but
    its user stays stored, so the options can turn it on later."""
    options: dict[str, Any] = {
        CONF_SNMP_ENABLED: outcome.snmp_works,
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
        })
        if outcome.syslog_certificate is not None:
            options[CONF_SYSLOG_TLS] = outcome.syslog_certificate
    return options


def _syslog_fields(transport: str, port: int) -> dict[vol.Marker, Any]:
    return {
        vol.Required(CONF_SYSLOG_TRANSPORT, default=transport): _choice(
            (SYSLOG_UDP, SYSLOG_TLS), "syslog_transport"
        ),
        vol.Required(CONF_SYSLOG_PORT, default=port): NumberSelector(NumberSelectorConfig(
            min=1, max=65535, step=1, mode=NumberSelectorMode.BOX
        )),
    }


def _choice(options: tuple[str, ...], translation_key: str) -> SelectSelector:
    return SelectSelector(SelectSelectorConfig(
        options=list(options), translation_key=translation_key, mode=SelectSelectorMode.LIST,
    ))
