"""An account of our own for a firewall that is already set up (#233).

Reached over *Reconfigure* and, when the firewall no longer accepts the
account, over the login dialog. All of it needs an administrator, asked for
once and never stored.

Other rights only change the profile of our account: that counts from its
next request on, and the profile can be written back as it was (measured on
SFOS 22.0.3, 30.12.2026). The account and its password stay.

A new password, another address and an account the firewall refuses are one
and the same here: a new account is created next to the old one, stored, and
only then is the old one removed. So the integration never stands without a
working account, whatever fails on the way. Updating an account itself was
not measured.
"""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Mapping, Sequence
from typing import Any

import voluptuous as vol
from homeassistant.config_entries import SOURCE_REAUTH, ConfigEntry, ConfigFlowResult
from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_PORT, CONF_USERNAME
from homeassistant.core import callback

from .connection_check import with_all_areas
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
    CONF_NETFLOW_ENABLED,
    CONF_NETFLOW_PORT,
    CONF_NETFLOW_SOURCE,
    CONF_SNMP_ENABLED,
    CONF_SNMP_PROTOCOL,
    CONF_SYSLOG_ENABLED,
    CONF_SYSLOG_PORT,
    CONF_SYSLOG_SOURCE,
    CONF_SYSLOG_TLS,
    CONF_SYSLOG_TRANSPORT,
    CONF_SNMP_V3_USER,
    CONF_VERIFY_SSL,
    CONF_WRITE_ACCESS,
    DEFAULT_NETFLOW_PORT,
    DEFAULT_PORT,
    DEFAULT_SYSLOG_PORT,
    SNMP_V3,
    SNMP_V3_KEYS,
    SYSLOG_UDP,
    XML_TAG_ACCESS_RULE,
    XML_TAG_CA,
    XML_TAG_IP_HOST,
    XML_TAG_NETFLOW,
    XML_TAG_SNMP_USER,
    XML_TAG_SYSLOG_SERVER,
)
from .provisioning import Outcome, Survey
from .rights import WriteFunction, own_account
from .setup_flow import (
    MODE_SWITCH,
    MODE_VIEW,
    REMOVED_AFTER,
    AccountSetupFlow,
    SetupWork,
    async_clean_up,
    made_objects,
    own_port,
    running_clean_ups,
)
from .setup_journal import LEFT_OLD, Objects, account_objects, async_report_left
from .unfinished import in_the_way

_LOGGER = logging.getLogger(__name__)

#: The pages that ask for an administrator.
ADMIN_LOGIN_STEPS = (
    "admin_login", "change_login", "reauth_account", "remove_account", "syslog_off", "netflow_off",
    "server_login", "snmp_login",
)

#: What the options ask *Reconfigure* to choose beforehand, or to switch off.
CONF_TICK = "tick"
#: Functions the user was missing there, ticked as well.
CONF_MISSING = "missing"
TICK_SWITCH, TICK_SYSLOG, TICK_NETFLOW = "switch", "syslog", "netflow"
SYSLOG_OFF, NETFLOW_OFF = "syslog_off", "netflow_off"

LOGIN_FIELDS = vol.Schema({vol.Required(CONF_USERNAME): str, vol.Required(CONF_PASSWORD): str})


def own_server(entry: ConfigEntry, kind: str) -> str | None:
    """The syslog or NetFlow server the setup made on the firewall.

    Also after a change to another login: the server is still ours then.
    """
    key = {"syslog": CONF_ACCOUNT_SYSLOG_SERVER, "netflow": CONF_ACCOUNT_NETFLOW_SERVER}.get(kind)
    return None if key is None else (entry.data.get(CONF_ACCOUNT) or {}).get(key)


def _ask_with(options: Mapping[str, Any], changed: dict[str, Any]) -> None:
    """Turn SNMP with the user in ``options`` on in ``changed``."""
    changed.update({
        k: options[k]
        for k in (CONF_SNMP_ENABLED, CONF_SNMP_PROTOCOL, *SNMP_V3_KEYS) if k in options
    })


def _receive_from(
    made: Mapping[str, Any], options: Mapping[str, Any], changed: dict[str, Any]
) -> None:
    """Turn the reception of the servers in ``made`` on in ``changed``.

    The sender's address stays: the firewall may send from another one than
    its host's.
    """
    if CONF_ACCOUNT_SYSLOG_SERVER in made:
        changed.pop(CONF_SYSLOG_TLS, None)  # UDP now: nobody trusts the old key
        changed.update({
            k: options[k] for k in (
                CONF_SYSLOG_ENABLED, CONF_SYSLOG_TRANSPORT, CONF_SYSLOG_PORT, CONF_SYSLOG_TLS,
            ) if k in options
        })
        changed.setdefault(CONF_SYSLOG_SOURCE, "")
    if CONF_ACCOUNT_NETFLOW_SERVER in made:
        changed.update({
            CONF_NETFLOW_ENABLED: True, CONF_NETFLOW_PORT: options[CONF_NETFLOW_PORT],
        })
        changed.setdefault(CONF_NETFLOW_SOURCE, "")


class ExistingAccountFlow(AccountSetupFlow):
    """Create, change and remove the account of a configured firewall."""

    def __init__(self) -> None:
        super().__init__()
        self._login_step = "admin_login"
        self._remove_entry = False
        # How switching off ended; unless told otherwise, it did nothing.
        self._off_reason = "nothing_switched_off"

    def _existing_entry(self) -> ConfigEntry | None:
        raise NotImplementedError

    async def _async_test_admin(self, connection: Mapping[str, Any]) -> dict[str, str]:
        """Errors unless this login is a full administrator."""
        raise NotImplementedError

    def _certificate_confirmed(self) -> bool:
        """Whether the user confirmed the certificate the entry is pinned to."""
        raise NotImplementedError

    async def _async_start_certificate_step(
        self, back_to: str, entered: Mapping[str, Any], connection: dict[str, Any]
    ) -> ConfigFlowResult:
        """Show the firewall's certificate; then ``_async_admin_login``."""
        raise NotImplementedError

    async def _async_certificate_changed(
        self, back_to: str, connection: dict[str, Any]
    ) -> ConfigFlowResult:
        """Show the certificate the firewall presents now."""
        raise NotImplementedError

    @callback
    def _async_update_and_finish(
        self, entry: ConfigEntry, *, done: str = "reconfigure_successful", **changes: Any
    ) -> ConfigFlowResult:
        raise NotImplementedError

    @property
    def _entry(self) -> ConfigEntry:
        entry = self._existing_entry()
        assert entry is not None
        return entry

    # ── The administrator's login ─────────────────────────────────────────────

    async def async_step_new_account(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Menu: let Home Assistant create its own account."""
        return self._show_login("admin_login")

    async def async_step_change_account(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Menu: other rights, or a new password."""
        return self._show_login("change_login")

    async def async_step_change_login(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """As ``admin_login``, for an account that is there already."""
        return await self._async_login("change_login", user_input)

    async def async_step_admin_login(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """An administrator, then the pages of the setup."""
        return await self._async_login("admin_login", user_input)

    async def async_step_server_login(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """From the options: an administrator, then only the syslog or the
        NetFlow server. The account of the entry has no part in it."""
        return await self._async_login("server_login", user_input)

    async def async_step_add_snmp(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Menu: SNMP was left out, or is off."""
        return self._show_login("snmp_login")

    async def async_step_snmp_login(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """An administrator, then only SNMP. The account stays as it is."""
        return await self._async_login("snmp_login", user_input)

    def _only_server(self) -> str | None:
        if self._login_step == "snmp_login":
            return "snmp"
        return self._tick if self._login_step == "server_login" else None

    async def async_step_reauth_account(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The firewall refuses our own account; nobody knows its password."""
        return await self._async_login("reauth_account", user_input)

    async def async_step_remove_account(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Remove the account from the firewall and the entry with it.

        Not while something only Home Assistant would end still runs; said
        before the password is entered (second independent review of 1.6.0).
        """
        if (held := in_the_way(self._entry)) is not None:
            return self._show_login("remove_account", {"base": held[0]}, user_input, held[1])
        return await self._async_login("remove_account", user_input)

    async def async_step_syslog_off(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Switch syslog off and remove our server from the firewall."""
        return await self._async_login(SYSLOG_OFF, user_input)

    async def async_step_netflow_off(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """As for syslog."""
        return await self._async_login(NETFLOW_OFF, user_input)

    def _show_login(
        self, step_id: str, errors: dict[str, str] | None = None,
        entered: Mapping[str, Any] | None = None, names: Sequence[str] = (),
    ) -> ConfigFlowResult:
        self._login_step = step_id
        entry = self._entry
        shown = {k: v for k, v in (entered or {}).items() if k != CONF_PASSWORD}
        return self.async_show_form(
            step_id=step_id, data_schema=self.add_suggested_values_to_schema(LOGIN_FIELDS, shown),
            errors=errors,
            description_placeholders={
                "host": entry.data[CONF_HOST], "account": entry.data[CONF_USERNAME],
                "server": own_server(entry, step_id.removesuffix("_off")) or "–",
                "names": ", ".join(names),
            },
        )

    async def _async_login(
        self, step_id: str, user_input: dict[str, Any] | None
    ) -> ConfigFlowResult:
        if user_input is None:
            return self._show_login(step_id)
        data = self._entry.data
        connection = {
            CONF_HOST: data[CONF_HOST], CONF_PORT: data.get(CONF_PORT, DEFAULT_PORT),
            CONF_VERIFY_SSL: data.get(CONF_VERIFY_SSL, False),
            **{k: data[k] for k in (CONF_CERTIFICATE_SHA256,) if k in data},
            **user_input,
        }
        if not connection[CONF_VERIFY_SSL] and not self._certificate_confirmed():
            # An administrator's password only goes to a firewall whose
            # certificate the user has seen (#151).
            connection.pop(CONF_CERTIFICATE_SHA256, None)
            return await self._async_start_certificate_step(step_id, user_input, connection)
        return await self._async_admin_login(step_id, connection)

    async def _async_admin_login(
        self, step_id: str, connection: dict[str, Any]
    ) -> ConfigFlowResult:
        """Log in with a certificate that is confirmed or verified."""
        async with self._slot(connection):
            if self._gone:
                return self.async_abort(reason="setup_expired")
            errors = await self._async_test_admin(connection)
        if self._gone:  # closed meanwhile: nothing may start any more
            return self.async_abort(reason="setup_expired")
        if errors == {"base": "certificate_changed"}:
            return await self._async_certificate_changed(step_id, connection)
        if errors:
            return self._show_login(step_id, errors, connection)
        if step_id == "remove_account":
            if (held := in_the_way(self._entry)) is not None:  # since the page opened
                return self._show_login(step_id, {"base": held[0]}, connection, held[1])
            self._connection = connection
            return await self.async_step_removing()
        if step_id in (SYSLOG_OFF, NETFLOW_OFF):
            self._connection = connection
            return await self.async_step_switching_off()
        return await self._async_look(connection)

    async def _async_keep_login(self) -> ConfigFlowResult:
        """The rights went away between the login and the look."""
        return self._show_login(self._login_step, {"base": "admin_needed"})

    async def _async_look_failed(self) -> ConfigFlowResult:
        return self._show_login(self._login_step, {"base": "cannot_connect"})

    # ── What the new account may do ───────────────────────────────────────────

    async def async_step_scope_existing(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """As the setup's page, for a firewall that is already set up."""
        return await self.async_step_scope(user_input)

    async def async_step_scope_rights(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The same if our account can stay: only its rights change."""
        return await self.async_step_scope(user_input)

    def _account_to_keep(self) -> Mapping[str, Any] | None:
        """Not one the firewall refuses: that takes a new account."""
        entry = self._existing_entry()
        if entry is None or self._login_step == "reauth_account":
            return None
        account = own_account(entry)
        return account if account and account[CONF_ACCOUNT_PROFILE] else None

    def _preselected(self, seen: Survey) -> tuple[str, dict[WriteFunction, bool], bool]:
        """View or switch, the functions and SNMP as they are today."""
        if (entry := self._existing_entry()) is None:
            return super()._preselected(seen)
        _mode, functions, _snmp = super()._preselected(seen)
        account = own_account(entry)
        if account is not None and account[CONF_ACCOUNT_FUNCTIONS]:
            functions = {f: f in account[CONF_ACCOUNT_FUNCTIONS] for f in WriteFunction}
        functions |= dict.fromkeys(self._missing, True)
        options = entry.options
        return (
            MODE_SWITCH if self._tick == TICK_SWITCH or options.get(CONF_WRITE_ACCESS, False)
            else MODE_VIEW,
            functions,
            # Working SNMPv3 stays as it is, unless the account is refused:
            # then the address may have changed, which the SNMP user has too.
            # Who comes from the options for the switches gets no SNMP on top.
            self._login_step == "reauth_account"
            or self._tick is None and (
                not options.get(CONF_SNMP_ENABLED, False)
                or options.get(CONF_SNMP_PROTOCOL) != SNMP_V3
            ),
        )

    def _preselected_syslog(self) -> tuple[bool, str, int | None]:
        """The settings of today. Ticked if our own server has to be made anew,
        because the refused account may mean another address."""
        if (entry := self._existing_entry()) is None:
            return super()._preselected_syslog()
        options = entry.options
        ours = (entry.data.get(CONF_ACCOUNT) or {}).get(CONF_ACCOUNT_SYSLOG_SERVER)
        transport = options.get(CONF_SYSLOG_TRANSPORT, SYSLOG_UDP)
        return (
            self._login_step == "reauth_account" and ours is not None
            and options.get(CONF_SYSLOG_ENABLED, False),
            transport,
            own_port(transport, int(options.get(CONF_SYSLOG_PORT, DEFAULT_SYSLOG_PORT))),
        )

    def _preselected_netflow(self) -> tuple[bool, int]:
        """As for syslog."""
        if (entry := self._existing_entry()) is None:
            return super()._preselected_netflow()
        options = entry.options
        return (
            self._login_step == "reauth_account"
            and self._own_account_data().get(CONF_ACCOUNT_NETFLOW_SERVER) is not None
            and options.get(CONF_NETFLOW_ENABLED, False),
            int(options.get(CONF_NETFLOW_PORT, DEFAULT_NETFLOW_PORT)),
        )

    async def _async_switch_account(
        self, data: dict[str, Any], options: dict[str, Any], work: SetupWork
    ) -> ConfigFlowResult:
        """Store the new account, or the new rights of the one that stays;
        then remove what is replaced."""
        entry = self._entry
        stays = all(data[k] == entry.data[k] for k in (CONF_USERNAME, CONF_PASSWORD))
        old = entry.data.get(CONF_ACCOUNT)
        account = dict(data[CONF_ACCOUNT])
        retired = [] if old is None else account_objects(old)
        old_snmp = None if old is None else old[CONF_ACCOUNT_SNMP_USER]
        new_snmp = account[CONF_ACCOUNT_SNMP_USER]
        # It may read by now what it, or an earlier one, was not allowed to.
        changed = {
            **with_all_areas(entry.options), CONF_WRITE_ACCESS: options[CONF_WRITE_ACCESS]
        }
        if new_snmp is not None:
            _ask_with(options, changed)
        else:
            # SNMP stays as it is, and with it the user it needs.
            account[CONF_ACCOUNT_SNMP_USER] = old_snmp
            retired = [item for item in retired if item[0] != XML_TAG_SNMP_USER]
        if old is not None and CONF_ACCOUNT_SNMP_RULE not in account:
            # Nothing needed a new one: what lets SNMP through stays.
            retired = [
                item for item in retired if item[0] not in (XML_TAG_ACCESS_RULE, XML_TAG_IP_HOST)
            ]
            account.update({
                k: old[k] for k in (CONF_ACCOUNT_SNMP_RULE, CONF_ACCOUNT_SNMP_HOST) if k in old
            })
        _receive_from(account, options, changed)
        if CONF_ACCOUNT_SYSLOG_SERVER not in account:
            # Syslog stays as it is, and with it what the firewall sends with.
            retired = [
                item for item in retired if item[0] not in (XML_TAG_SYSLOG_SERVER, XML_TAG_CA)
            ]
            account.update({
                k: old[k] for k in (CONF_ACCOUNT_SYSLOG_SERVER, CONF_ACCOUNT_SYSLOG_CA)
                if old is not None and k in old
            })
        if CONF_ACCOUNT_NETFLOW_SERVER not in account:
            retired = [item for item in retired if item[0] != XML_TAG_NETFLOW]
            if old is not None and CONF_ACCOUNT_NETFLOW_SERVER in old:
                account[CONF_ACCOUNT_NETFLOW_SERVER] = old[CONF_ACCOUNT_NETFLOW_SERVER]
        # An old name that was free again, because someone deleted the object on
        # the firewall, now belongs to the new account.
        retired = [item for item in retired if item not in account_objects(account)]
        stored = {**entry.data, **data, CONF_ACCOUNT: account}
        if CONF_CERTIFICATE_SHA256 not in data:  # verification was turned on
            stored.pop(CONF_CERTIFICATE_SHA256, None)
        # A new account had its page with these; the one that stays has none.
        unreadable = work.provisioner.outcome.missing if stays and work.provisioner else ()
        return self._async_replace(
            entry, stored, changed, retired, work,
            "account_changed" if not stays
            else "rights_changed_partly" if unreadable else "rights_changed",
            {"areas": "\n".join(f"- {area}" for area in unreadable)} if unreadable else None,
        )

    async def _async_store_server(
        self, kind: str, outcome: Outcome, options: dict[str, Any], work: SetupWork
    ) -> ConfigFlowResult:
        """Store the server or SNMP, then remove what it replaces. An entry with a
        login of the user's own gets an account without a name: that is where
        our objects are remembered (see ``_async_without_foreign_account``)."""
        entry = self._entry
        old = entry.data.get(CONF_ACCOUNT) or {
            CONF_ACCOUNT_NAME: None, CONF_ACCOUNT_PROFILE: None,
            CONF_ACCOUNT_SNMP_USER: None, CONF_ACCOUNT_FUNCTIONS: [],
        }
        made = made_objects(outcome)
        changed = dict(entry.options)
        if outcome.snmp_works:
            made[CONF_ACCOUNT_SNMP_USER] = options[CONF_SNMP_V3_USER]
            _ask_with(options, changed)
        account = {**old, **made}
        _receive_from(made, options, changed)
        still = account_objects(account)
        retired = [item for item in account_objects(old) if item not in still]
        return self._async_replace(
            entry, {**entry.data, CONF_ACCOUNT: account}, changed, retired, work,
            f"{kind}_set_up",
        )

    @callback
    def _async_replace(
        self, entry: ConfigEntry, data: dict[str, Any], options: dict[str, Any],
        retired: Objects, work: SetupWork, done: str,
        placeholders: Mapping[str, str] | None = None,
    ) -> ConfigFlowResult:
        """Store the change, then remove what is not used any more."""

        async def replaced() -> None:
            # Noted first: nothing else names them if Home Assistant stops now.
            record = await work.note_retired(retired)
            await work.settle()
            await work.retire(retired, record)

        async_clean_up(self.hass, work, replaced())
        return self._async_update_and_finish(
            entry, done=done, placeholders=placeholders, data=data, options=options
        )

    def _kept_snmp_user(self) -> str | None:
        """The SNMPv3 user that stays when no new one is made."""
        if (entry := self._existing_entry()) is None:
            return super()._kept_snmp_user()
        options = entry.options
        if not options.get(CONF_SNMP_ENABLED) or options.get(CONF_SNMP_PROTOCOL) != SNMP_V3:
            return None
        return options.get(CONF_SNMP_V3_USER)

    def _kept_server(self, kind: str) -> str | None:
        """The syslog or NetFlow server that stays when no new one is made."""
        if (entry := self._existing_entry()) is None:
            return super()._kept_server(kind)
        # NetFlow's label has address and port behind the name.
        name = own_server(entry, kind)
        return None if name is None else name.partition(" (")[0]

    # ── Switching syslog or NetFlow off ───────────────────────────────────────

    async def async_step_switching_off(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Stop receiving, and remove our server while the dialog waits."""
        if self._waiter is None:
            work = SetupWork(self.hass, self._connection, slot=self._slot(self._connection))
            self._waiter = self._start(
                self._async_switch_off(self._entry.entry_id, work, self._login_step)
            )
        if not self._waiter.done():
            return self.async_show_progress(
                step_id="switching_off", progress_action="switch_off", progress_task=self._waiter
            )
        return self.async_show_progress_done(next_step_id="switched_off")

    async def _async_switch_off(self, entry_id: str, work: SetupWork, what: str) -> None:
        # A clean-up too: another dialog's look at the firewall waits for it.
        earlier = running_clean_ups(self.hass, work)
        await async_clean_up(
            self.hass, work, self._async_remove_server(entry_id, work, what, earlier)
        )

    async def _async_remove_server(
        self, entry_id: str, work: SetupWork, what: str, earlier: set[asyncio.Task[None]]
    ) -> None:
        """Only what the setup made goes. What the firewall keeps is named under
        Repairs, and Home Assistant stops receiving all the same."""
        if earlier:  # it may be replacing the very server
            await asyncio.wait(earlier)
        tags = (XML_TAG_SYSLOG_SERVER, XML_TAG_CA) if what == SYSLOG_OFF else (XML_TAG_NETFLOW,)

        def look() -> tuple[ConfigEntry | None, dict[str, Any], Objects]:
            entry = self.hass.config_entries.async_get_entry(entry_id)
            account = dict((entry and entry.data.get(CONF_ACCOUNT)) or {})
            objects = account_objects(account) if account else []
            return entry, account, [item for item in objects if item[0] in tags]

        # Another dialog may have changed the account since this one was opened.
        _, _, ours = look()
        if not ours:
            return
        # Noted first: nothing else names them if Home Assistant stops now.
        record = await work.note_retired(ours)
        entry, account, still_ours = look()
        if entry is None or still_ours != ours:
            await record.finish([])
            return
        options = dict(entry.options)
        if what == SYSLOG_OFF:
            for key in (CONF_ACCOUNT_SYSLOG_SERVER, CONF_ACCOUNT_SYSLOG_CA):
                account.pop(key, None)
            options[CONF_SYSLOG_ENABLED] = False
            options.pop(CONF_SYSLOG_TLS, None)  # nobody trusts the key any more
        else:
            account.pop(CONF_ACCOUNT_NETFLOW_SERVER, None)
            options[CONF_NETFLOW_ENABLED] = False
        data = {**entry.data, CONF_ACCOUNT: account}
        if not account_objects(account):  # another login since; this was the last of it
            del data[CONF_ACCOUNT]
        self.hass.config_entries.async_update_entry(entry, data=data, options=options)
        left = await work.retire(ours, record)
        self._off_reason = "server_left" if left else f"{what}_done"

    async def async_step_switched_off(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The end."""
        return self.async_abort(reason=self._off_reason)

    # ── Removing ──────────────────────────────────────────────────────────────

    async def async_step_removing(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Remove the account while the dialog waits; the entry goes last."""
        if self._waiter is None:
            entry = self._entry
            account = own_account(entry)
            if account is None:
                return self.async_abort(reason="setup_expired")
            work = SetupWork(self.hass, self._connection, slot=self._slot(self._connection))
            self._remove_entry = True
            self._waiter = self._start(
                self._async_remove_account(entry.entry_id, work, account_objects(account))
            )
        if not self._waiter.done():
            return self.async_show_progress(
                step_id="removing", progress_action="remove_account", progress_task=self._waiter
            )
        return self.async_show_progress_done(next_step_id="removed")

    async def _async_remove_account(
        self, entry_id: str, work: SetupWork, objects: Objects
    ) -> None:
        entries = self.hass.config_entries
        try:
            # Stop polling first: with the account gone it would ask for a login.
            try:
                await entries.async_unload(entry_id)
            except Exception as err:  # noqa: BLE001  (it goes in a moment anyway)
                _LOGGER.debug("Could not stop polling before removing the account: %s", err)
            if (entry := entries.async_get_entry(entry_id)) is not None:
                # What stays is named here, not once more when the entry goes.
                entries.async_update_entry(
                    entry, data={k: v for k, v in entry.data.items() if k != CONF_ACCOUNT}
                )
            await work.retire(objects)
        finally:
            await work.close()

    async def async_step_removed(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The end; ``async_remove`` deletes the entry."""
        return self.async_abort(reason="account_removed")

    @callback
    def async_remove(self) -> None:
        """Delete the entry once the dialog is gone, however it went.

        Not before: Home Assistant ends an entry's dialogs with the entry, and
        the last page would never be seen.
        """
        super().async_remove()
        if not self._remove_entry:
            return
        self._remove_entry = False
        task, entry_id = self._task, self.context["entry_id"]

        async def remove() -> None:
            if task is not None:
                await self._wait(task)
            if self.hass.config_entries.async_get_entry(entry_id) is not None:
                await self.hass.config_entries.async_remove(entry_id)

        self.hass.async_create_background_task(remove(), "sophos_firewall remove entry")

    # ── An account typed in by hand ───────────────────────────────────────────

    async def _async_without_foreign_account(self, data: dict[str, Any]) -> dict[str, Any]:
        """Let go of our account when the user entered another one.

        An SNMP user, a syslog and a NetFlow server that are still in use stay ours, so
        they are removed or named later.
        """
        entry = self._entry
        account = own_account(entry)
        if account is None or data[CONF_USERNAME] == entry.data[CONF_USERNAME]:
            return data
        snmp_user = account[CONF_ACCOUNT_SNMP_USER]
        if (
            not entry.options.get(CONF_SNMP_ENABLED, False)
            or entry.options.get(CONF_SNMP_V3_USER) != snmp_user
        ):
            snmp_user = None
        kept = {
            **account, CONF_ACCOUNT_NAME: None, CONF_ACCOUNT_PROFILE: None,
            CONF_ACCOUNT_SNMP_USER: snmp_user, CONF_ACCOUNT_FUNCTIONS: [],
        }
        if not entry.options.get(CONF_SNMP_ENABLED, False):  # else any user needs it
            for key in (CONF_ACCOUNT_SNMP_RULE, CONF_ACCOUNT_SNMP_HOST):
                kept.pop(key, None)
        if not entry.options.get(CONF_SYSLOG_ENABLED, False):
            for key in (CONF_ACCOUNT_SYSLOG_SERVER, CONF_ACCOUNT_SYSLOG_CA):
                kept.pop(key, None)
        if not entry.options.get(CONF_NETFLOW_ENABLED, False):
            kept.pop(CONF_ACCOUNT_NETFLOW_SERVER, None)
        left = [item for item in account_objects(account) if item not in account_objects(kept)]
        await async_report_left(self.hass, entry.data[CONF_HOST], left, LEFT_OLD)
        rest = {k: v for k, v in data.items() if k != CONF_ACCOUNT}
        return {**rest, CONF_ACCOUNT: kept} if account_objects(kept) else rest

    def _forgotten_after(self) -> float:
        # With the account gone, the entry has to go soon.
        return REMOVED_AFTER if self._remove_entry else super()._forgotten_after()

    @callback
    def _async_give_up(self) -> None:
        """Without a working account Home Assistant has to keep asking."""
        entry = self._existing_entry() if self.source == SOURCE_REAUTH else None
        super()._async_give_up()
        if entry is not None:
            entry.async_start_reauth(self.hass)
