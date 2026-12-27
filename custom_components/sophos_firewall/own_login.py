"""Setup with a login that is kept: mostly an account the user made (#233).

Home Assistant changes nothing on the firewall then. It looks at what the
login may read, and there are three outcomes: everything, in which case one
question is left; some areas are closed, which the user can open or do
without; or all of them are, and there would be nothing to show.

What the login may change is not known: the firewall only refuses the change
itself (599, #151), and that message names the area.
"""
from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

import voluptuous as vol
from homeassistant.config_entries import ConfigFlowResult
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
from homeassistant.data_entry_flow import section

from .account_flow import ExistingAccountFlow
from .connection_check import POLLED_WITH, async_try_xml
from .const import CONF_LEFT_OUT, CONF_WRITE_ACCESS
from .rights import READ_AREA_OF_TAG, READ_AREAS, Area
from .setup_flow import MODE_SWITCH, MODE_VIEW, choice
from .sophos_client import NO_PRIVILEGE_CODE, SophosAPIError, SophosClient, TypeAnswer

_LOGGER = logging.getLogger(__name__)

NEXT_AGAIN, NEXT_WITHOUT, NEXT_OTHER = "again", "without", "other"


def closed_areas(answers: Mapping[str, TypeAnswer]) -> tuple[Area, ...]:
    """The areas of the admin profile the login can't read."""
    refused = {
        READ_AREA_OF_TAG[tag] for tag, answer in answers.items()
        if answer.code == NO_PRIVILEGE_CODE
    }
    return tuple(area for area in READ_AREAS if area in refused)


def without(areas: tuple[Area, ...]) -> dict[str, Any]:
    """Options that don't ask for these areas, nor remind of them."""
    if not areas:
        return {}
    return {
        CONF_LEFT_OUT: [area.key for area in areas],
        **{
            option: False for tag, (option, _default) in POLLED_WITH.items()
            if READ_AREA_OF_TAG[tag] in areas
        },
    }


async def _look(client: SophosClient) -> tuple[str | None, dict[str, TypeAnswer] | None]:
    """The firewall's name, if it can be read, and the answer for every type."""
    hostname: str | None = None
    try:
        hostname = (await client.get_admin_settings()).hostname or None
    except SophosAPIError as err:
        # Its right is none of those the integration asks for.
        _LOGGER.debug("Hostname not readable: %s", err)
    try:
        return hostname, await client.read_types()
    except SophosAPIError as err:
        # The login works; what is missing is reported once it is read.
        _LOGGER.warning("Could not check what the login may read: %s", err)
        return hostname, None


class OwnLoginFlow(ExistingAccountFlow):
    """The pages between the login and SNMP if no account is created."""

    def __init__(self) -> None:
        super().__init__()
        self._options: dict[str, Any] = {}
        self._title = ""
        self._closed: tuple[Area, ...] = ()
        self._reads_all = False
        self._asked_again = False
        self._error_key = ""

    # ── What the flow has to add ──────────────────────────────────────────────

    def _show_connection(self, errors: dict[str, str]) -> ConfigFlowResult:
        """The first page again, without the password."""
        raise NotImplementedError

    async def async_step_snmp(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The page after these."""
        raise NotImplementedError

    # ── Look at what the login may read ───────────────────────────────────────

    async def _async_keep_login(self) -> ConfigFlowResult:
        if self._existing_entry() is not None:
            return await super()._async_keep_login()
        self._options, self._asked_again = {}, False
        return await self.async_step_check_login()

    async def async_step_check_login(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Three requests of a few seconds each."""
        if self._waiter is None:
            self._waiter = self._start(async_try_xml(
                self._connection, _look, SophosClient, slot=self._slot(self._connection)
            ))
        if not self._waiter.done():
            return self.async_show_progress(
                step_id="check_login", progress_action="check_login", progress_task=self._waiter
            )
        self._waiter = None
        assert self._task is not None
        error, found = self._task.result()
        if found is None:
            self._error_key = error or "unknown"
            return self.async_show_progress_done(next_step_id="check_login_failed")
        hostname, answers = found
        self._title = hostname or self._connection["host"]
        self._keeps_login = True
        # Another administrator's login may have come before this one.
        self._entered, self._pending = {}, {}
        self._closed = closed_areas(answers or {})
        self._reads_all = answers is not None and not any(a.code for a in answers.values())
        if len(self._closed) == len(READ_AREAS):
            return self.async_show_progress_done(next_step_id="login_blind")
        return self.async_show_progress_done(
            next_step_id="login_rights" if self._closed else "login_scope"
        )

    async def async_step_check_login_failed(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The firewall stopped answering, or refuses the login by now."""
        return self._show_connection({"base": self._error_key})

    def _placeholders(self) -> dict[str, str]:
        return {"account": self._connection[CONF_USERNAME]}

    async def _async_again(self) -> ConfigFlowResult:
        self._asked_again = True
        return await self.async_step_check_login()

    # ── Page: nothing can be read ─────────────────────────────────────────────

    async def async_step_login_blind(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """No way on: Home Assistant would stay empty."""
        if user_input is not None:
            if user_input["next"] == NEXT_AGAIN:
                return await self._async_again()
            self._keeps_login = False
            return self._show_connection({})
        return self._async_show_login_page("login_blind", {
            vol.Required("next", default=NEXT_AGAIN): choice(
                (NEXT_AGAIN, NEXT_OTHER), "setup_login_blind"
            ),
        })

    # ── Page: some areas are closed ───────────────────────────────────────────

    async def async_step_login_rights(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """What would be missing, and how to open it."""
        if user_input is not None:
            if user_input["other_ways"]["create_account"]:
                return await self.async_step_admin_login()
            if user_input["next"] == NEXT_AGAIN:
                return await self._async_again()
            self._options = without(self._closed)
            return await self.async_step_login_scope()
        return self._async_show_login_page("login_rights", {
            # One section per area: their texts are translated, a list in a
            # placeholder would not be.
            **{
                vol.Optional(area.key): section(vol.Schema({}), {"collapsed": False})
                for area in self._closed
            },
            vol.Required("next", default=NEXT_AGAIN): choice(
                (NEXT_AGAIN, NEXT_WITHOUT), "setup_login_rights"
            ),
            **_other_ways(),
        })

    def _async_show_login_page(
        self, step_id: str, fields: dict[vol.Marker, Any]
    ) -> ConfigFlowResult:
        errors = {"base": "still_closed"} if self._asked_again else {}
        self._asked_again = False
        return self.async_show_form(
            step_id=step_id, data_schema=vol.Schema(fields), errors=errors,
            description_placeholders=self._placeholders(),
        )

    # ── Page: view only, or also switch ───────────────────────────────────────

    async def async_step_login_scope(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The same question as for an account Home Assistant creates."""
        if user_input is not None:
            if user_input["other_ways"]["create_account"]:
                return await self.async_step_admin_login()
            self._options[CONF_WRITE_ACCESS] = user_input["mode"] == MODE_SWITCH
            return await self.async_step_snmp()
        return self.async_show_form(
            step_id="login_scope" if self._reads_all else "login_scope_partial",
            data_schema=vol.Schema({
                vol.Required("mode", default=MODE_VIEW): choice(
                    (MODE_VIEW, MODE_SWITCH), "setup_mode"
                ),
                **_other_ways(),
            }),
            description_placeholders=self._placeholders(),
        )

    async def async_step_login_scope_partial(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The same without some of the data."""
        return await self.async_step_login_scope(user_input)

    # ── Page: an administrator after all ──────────────────────────────────────

    async def async_step_admin_login(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Let Home Assistant create its own account instead."""
        if self._existing_entry() is not None:
            return await super().async_step_admin_login(user_input)
        errors: dict[str, str] = {}
        if user_input is not None:
            # The certificate was verified or confirmed for the first login.
            connection = {**self._connection, **user_input}
            self._entered = {k: v for k, v in connection.items() if k != CONF_PASSWORD}
            async with self._slot(connection):
                errors = await self._async_test_admin(connection)
            if self._gone:
                return self.async_abort(reason="setup_expired")
            if errors == {"base": "certificate_changed"}:
                return await self._async_certificate_changed("user", connection)
            if not errors:
                return await self._async_look(connection)
        shown = {CONF_USERNAME: user_input[CONF_USERNAME]} if user_input else {}
        return self.async_show_form(
            step_id="admin_login",
            data_schema=self.add_suggested_values_to_schema(vol.Schema({
                vol.Required(CONF_USERNAME): str, vol.Required(CONF_PASSWORD): str,
            }), shown),
            errors=errors,
            description_placeholders={"host": self._connection["host"]},
        )


def _other_ways() -> dict[vol.Marker, Any]:
    return {
        vol.Required("other_ways"): section(
            vol.Schema({vol.Required("create_account", default=False): bool}),
            {"collapsed": True},
        ),
    }
