"""An account of our own for a firewall that is already set up (#233).

Reached over *Reconfigure* and, when the firewall no longer accepts the
account, over the login dialog. All of it needs an administrator, asked for
once and never stored.

Changing the rights, a new password and another address are one and the same
here: a new account is created next to the old one, stored, and only then is
the old one removed. So the integration never stands without a working
account, whatever fails on the way, and only requests are used that were
measured on real firewalls: updating an account was not.
"""
from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

import voluptuous as vol
from homeassistant.config_entries import ConfigEntry, ConfigFlowResult
from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_PORT, CONF_USERNAME
from homeassistant.core import callback

from .const import (
    CONF_ACCOUNT,
    CONF_ACCOUNT_FUNCTIONS,
    CONF_ACCOUNT_SNMP_USER,
    CONF_ACCOUNT_SYSLOG_CA,
    CONF_ACCOUNT_SYSLOG_SERVER,
    CONF_CERTIFICATE_SHA256,
    CONF_SNMP_ENABLED,
    CONF_SNMP_PROTOCOL,
    CONF_SYSLOG_ENABLED,
    CONF_SYSLOG_PORT,
    CONF_SYSLOG_SOURCE,
    CONF_SYSLOG_TLS,
    CONF_SYSLOG_TRANSPORT,
    CONF_VERIFY_SSL,
    CONF_WRITE_ACCESS,
    DEFAULT_PORT,
    DEFAULT_SYSLOG_PORT,
    SNMP_V3,
    SNMP_V3_KEYS,
    SYSLOG_UDP,
    XML_TAG_CA,
    XML_TAG_SNMP_USER,
    XML_TAG_SYSLOG_SERVER,
)
from .provisioning import Survey
from .rights import WriteFunction
from .setup_flow import (
    LEFT_OLD,
    MODE_SWITCH,
    MODE_VIEW,
    AccountSetupFlow,
    SetupWork,
    account_objects,
    async_report_leftover,
    async_retire,
)

_LOGGER = logging.getLogger(__name__)

_LOGIN = vol.Schema({vol.Required(CONF_USERNAME): str, vol.Required(CONF_PASSWORD): str})


class ExistingAccountFlow(AccountSetupFlow):
    """Create, change and remove the account of a configured firewall."""

    def __init__(self) -> None:
        super().__init__()
        self._login_step = "admin_login"
        self._remove_entry = False

    def _existing_entry(self) -> ConfigEntry | None:
        raise NotImplementedError

    async def _async_test_admin(self, connection: Mapping[str, Any]) -> dict[str, str]:
        """Errors unless this login is a full administrator."""
        raise NotImplementedError

    @callback
    def _async_update_and_finish(self, entry: ConfigEntry, **changes: Any) -> ConfigFlowResult:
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
        return self._show_login("admin_login")

    async def async_step_admin_login(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """An administrator, then the pages of the setup."""
        return await self._async_login("admin_login", user_input)

    async def async_step_reauth_account(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The firewall refuses our own account; nobody knows its password."""
        return await self._async_login("reauth_account", user_input)

    async def async_step_remove_account(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Remove the account from the firewall and the entry with it."""
        return await self._async_login("remove_account", user_input)

    def _show_login(
        self, step_id: str, errors: dict[str, str] | None = None,
        entered: Mapping[str, Any] | None = None,
    ) -> ConfigFlowResult:
        self._login_step = step_id
        entry = self._entry
        return self.async_show_form(
            step_id=step_id, data_schema=self.add_suggested_values_to_schema(_LOGIN, entered),
            errors=errors,
            description_placeholders={
                "host": entry.data[CONF_HOST], "account": entry.data[CONF_USERNAME],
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
        async with self._slot():
            errors = await self._async_test_admin(connection)
        if errors:
            return self._show_login(step_id, errors, user_input)
        if step_id == "remove_account":
            self._connection = connection
            return await self.async_step_removing()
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

    def _preselected(self, seen: Survey) -> tuple[str, dict[WriteFunction, bool], bool]:
        """View or switch, the functions and SNMP as they are today."""
        if (entry := self._existing_entry()) is None:
            return super()._preselected(seen)
        _mode, functions, _snmp = super()._preselected(seen)
        account = entry.data.get(CONF_ACCOUNT)
        if account is not None and account[CONF_ACCOUNT_FUNCTIONS]:
            functions = {f: f in account[CONF_ACCOUNT_FUNCTIONS] for f in WriteFunction}
        options = entry.options
        return (
            MODE_SWITCH if options.get(CONF_WRITE_ACCESS, False) else MODE_VIEW,
            functions,
            # Working SNMPv3 stays as it is, unless the account is refused:
            # then the address may have changed, which the SNMP user has too.
            self._login_step == "reauth_account"
            or not options.get(CONF_SNMP_ENABLED, False)
            or options.get(CONF_SNMP_PROTOCOL) != SNMP_V3,
        )

    def _preselected_syslog(self) -> tuple[bool, str, int]:
        """The settings of today. Ticked only if our own server has to be made
        anew, because the refused account may mean another address."""
        if (entry := self._existing_entry()) is None:
            return super()._preselected_syslog()
        options = entry.options
        ours = (entry.data.get(CONF_ACCOUNT) or {}).get(CONF_ACCOUNT_SYSLOG_SERVER)
        return (
            self._login_step == "reauth_account" and ours is not None
            and options.get(CONF_SYSLOG_ENABLED, False),
            options.get(CONF_SYSLOG_TRANSPORT, SYSLOG_UDP),
            int(options.get(CONF_SYSLOG_PORT, DEFAULT_SYSLOG_PORT)),
        )

    async def _async_switch_account(
        self, data: dict[str, Any], options: dict[str, Any], work: SetupWork
    ) -> ConfigFlowResult:
        """Store the new account, then remove what it replaces."""
        entry = self._entry
        old = entry.data.get(CONF_ACCOUNT)
        account = dict(data[CONF_ACCOUNT])
        retired = [] if old is None else account_objects(old)
        old_snmp = None if old is None else old[CONF_ACCOUNT_SNMP_USER]
        new_snmp = account[CONF_ACCOUNT_SNMP_USER]
        changed = {**entry.options, CONF_WRITE_ACCESS: options[CONF_WRITE_ACCESS]}
        if new_snmp is not None and (
            options[CONF_SNMP_ENABLED] or not entry.options.get(CONF_SNMP_ENABLED, False)
        ):
            changed.update({
                k: options[k]
                for k in (CONF_SNMP_ENABLED, CONF_SNMP_PROTOCOL, *SNMP_V3_KEYS) if k in options
            })
        else:
            # SNMP stays as it is, and with it the user it needs.
            account[CONF_ACCOUNT_SNMP_USER] = old_snmp
            retired = [item for item in retired if item[0] != XML_TAG_SNMP_USER]
            if new_snmp is not None:
                retired.append((XML_TAG_SNMP_USER, new_snmp))
        if CONF_ACCOUNT_SYSLOG_SERVER in account:
            changed.update({
                k: options[k] for k in (
                    CONF_SYSLOG_ENABLED, CONF_SYSLOG_TRANSPORT, CONF_SYSLOG_PORT,
                    CONF_SYSLOG_SOURCE, CONF_SYSLOG_TLS,
                ) if k in options
            })
        else:
            # Syslog stays as it is, and with it what the firewall sends with.
            retired = [
                item for item in retired if item[0] not in (XML_TAG_SYSLOG_SERVER, XML_TAG_CA)
            ]
            account.update({
                k: old[k] for k in (CONF_ACCOUNT_SYSLOG_SERVER, CONF_ACCOUNT_SYSLOG_CA)
                if old is not None and k in old
            })
        # An old name that was free again, because someone deleted the object on
        # the firewall, now belongs to the new account.
        retired = [item for item in retired if item not in account_objects(account)]
        result = self._async_update_and_finish(
            entry, data={**entry.data, **data, CONF_ACCOUNT: account}, options=changed
        )
        self.hass.async_create_background_task(
            async_retire(self.hass, work, retired), "sophos_firewall remove old account"
        )
        return result

    # ── Removing ──────────────────────────────────────────────────────────────

    async def async_step_removing(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Remove the account while the dialog waits; the entry goes last."""
        if self._waiter is None:
            self._remove_entry = True
            self._waiter = self._start(self._async_remove_account())
        if not self._waiter.done():
            return self.async_show_progress(
                step_id="removing", progress_action="remove_account", progress_task=self._waiter
            )
        return self.async_show_progress_done(next_step_id="removed")

    async def _async_remove_account(self) -> None:
        entry = self._entry
        objects = account_objects(entry.data[CONF_ACCOUNT])
        work = SetupWork(self.hass, self._connection, slot=self._slot())
        # Stop polling first: with the account gone it would ask for a login.
        await self.hass.config_entries.async_unload(entry.entry_id)
        self.hass.config_entries.async_update_entry(
            entry, data={k: v for k, v in entry.data.items() if k != CONF_ACCOUNT}
        )
        await async_retire(self.hass, work, objects)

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
        task, entry_id = self._task, self._entry.entry_id

        async def remove() -> None:
            if task is not None:
                await self._wait(task)
            await self.hass.config_entries.async_remove(entry_id)

        self.hass.async_create_background_task(remove(), "sophos_firewall remove entry")

    # ── An account typed in by hand ───────────────────────────────────────────

    def _without_foreign_account(self, data: dict[str, Any]) -> dict[str, Any]:
        """Forget our account when the user entered another one."""
        account = data.get(CONF_ACCOUNT)
        if account is None or data[CONF_USERNAME] == self._entry.data[CONF_USERNAME]:
            return data
        async_report_leftover(self.hass, data[CONF_HOST], account_objects(account), LEFT_OLD)
        return {k: v for k, v in data.items() if k != CONF_ACCOUNT}
