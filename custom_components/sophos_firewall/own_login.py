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
from collections.abc import Mapping, Sequence
from typing import Any

from homeassistant.config_entries import ConfigFlowResult
from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_USERNAME

from .account_flow import LOGIN_FIELDS, ExistingAccountFlow
from .connection_check import POLLED_WITH, async_try_xml
from .const import CONF_CERTIFICATE_SHA256, CONF_LEFT_OUT, CONF_VERIFY_SSL, CONF_WRITE_ACCESS
from .rights import READ_AREA_OF_TAG, READ_AREAS, Area
from .sophos_client import NO_PRIVILEGE_CODE, SophosAPIError, SophosClient, TypeAnswer

_LOGGER = logging.getLogger(__name__)

#: In the list of areas. The text above it says what they mean.
MARK_READS, MARK_CLOSED, MARK_UNKNOWN = "\N{WHITE HEAVY CHECK MARK}", "\N{CROSS MARK}", "\N{BLACK QUESTION MARK ORNAMENT}"


def closed_areas(answers: Mapping[str, TypeAnswer]) -> tuple[Area, ...]:
    """The areas of the admin profile the login can't read."""
    refused = {
        READ_AREA_OF_TAG[tag] for tag, answer in answers.items()
        if answer.code == NO_PRIVILEGE_CODE
    }
    return tuple(area for area in READ_AREAS if area in refused)


def unknown_areas(answers: Mapping[str, TypeAnswer]) -> frozenset[Area]:
    """The areas with an answer that says neither yes nor no."""
    return frozenset(
        area for tag, area in READ_AREA_OF_TAG.items()
        if (answer := answers.get(tag)) is None or not answer.sent
        or answer.code not in (None, NO_PRIVILEGE_CODE)
    )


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
    """The pages between the login and SNMP if no account is created.

    All of them are menus: nothing is entered there, only the next step
    chosen. What the login may read is a list with a mark per area, so the
    names of the areas stay in the translated texts.
    """

    def __init__(self) -> None:
        super().__init__()
        self._options: dict[str, Any] = {}
        self._title = ""
        self._closed: tuple[Area, ...] = ()
        self._unknown: frozenset[Area] = frozenset()
        self._asked_again = False
        self._error_key = ""
        # The kept login, while an administrator is asked for instead of it.
        self._first_login: dict[str, Any] | None = None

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
        if self._first_login is not None and self._survey is not None and self._survey.restricted:
            # Entered to create an account, and it may not: it is not kept, as
            # the page says.
            refused, self._connection, self._first_login = (
                self._connection, self._first_login, None
            )
            return self._show_login("admin_login", {"base": "admin_needed"}, refused)
        self._options, self._asked_again = {}, False
        return await self.async_step_check_login()

    async def async_step_look_failed(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Back to the first page: what is entered there is a first login."""
        self._first_login = None
        return await super().async_step_look_failed(user_input)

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
        self._title = hostname or self._connection[CONF_HOST]
        self._keeps_login = True
        self._first_login = None
        # Another administrator's login may have come before this one.
        self._entered, self._pending = {}, {}
        self._closed = closed_areas(answers or {})
        self._unknown = unknown_areas(answers or {})
        if not self._closed:
            return self.async_show_progress_done(next_step_id="login_scope")
        if self._asked_again:
            return self.async_show_progress_done(next_step_id="login_still_closed")
        blind = len(self._closed) == len(READ_AREAS)
        return self.async_show_progress_done(
            next_step_id="login_blind" if blind else "login_rights"
        )

    async def async_step_check_login_failed(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The firewall stopped answering, or refuses the login by now."""
        if self._error_key == "certificate_changed":
            # The error's text points to Reconfigure, and there is no entry yet.
            self._keeps_login = self._keeps_admin = False
            connection = self._connection
            self._entered = {k: v for k, v in connection.items() if k != CONF_PASSWORD}
            return await self._async_certificate_changed("user", connection)
        return self._back_to_connection({"base": self._error_key})

    def _back_to_connection(self, errors: dict[str, str]) -> ConfigFlowResult:
        # Whatever is entered there is a login to forget again, see
        # ``_limit_waiting``.
        self._keeps_login = self._keeps_admin = False
        return self._show_connection(errors)

    # ── Pages: some areas are closed, or all of them ──────────────────────────

    def _show_closed(self, step_id: str) -> ConfigFlowResult:
        """What the login may read, and how to open the rest."""
        # Else Home Assistant would stay empty.
        some = any(
            default and READ_AREA_OF_TAG[tag] not in self._closed
            for tag, (_option, default) in POLLED_WITH.items()
        )
        return self.async_show_menu(
            step_id=step_id,
            menu_options=[
                "check_again", *(["go_without"] if some else []), "admin_login", "other_login",
            ],
            description_placeholders={
                "account": self._connection[CONF_USERNAME],
                **{area.key: self._mark(area) for area in READ_AREAS},
            },
        )

    def _mark(self, area: Area) -> str:
        if area in self._closed:
            return MARK_CLOSED
        return MARK_UNKNOWN if area in self._unknown else MARK_READS

    async def async_step_login_rights(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Some areas are closed."""
        return self._show_closed("login_rights")

    async def async_step_login_blind(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """All of them are."""
        return self._show_closed("login_blind")

    async def async_step_login_still_closed(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Checked again, and there still are some."""
        return self._show_closed("login_still_closed")

    async def async_step_check_again(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Menu: the rights were given meanwhile."""
        self._asked_again = True
        return await self.async_step_check_login()

    async def async_step_go_without(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Menu: leave the closed areas out."""
        self._options = without(self._closed)
        return await self.async_step_login_scope()

    async def async_step_other_login(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Menu: back to the first page."""
        return self._back_to_connection({})

    # ── Page: view only, or also switch ───────────────────────────────────────

    async def async_step_login_scope(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The same question as for an account Home Assistant creates."""
        step_id = "login_scope"
        if self._keeps_admin:
            step_id = "login_scope_admin"
        elif self._closed:
            step_id = "login_scope_partial"
        elif self._unknown:
            step_id = "login_scope_unknown"
        return self.async_show_menu(
            step_id=step_id,
            menu_options=[
                "view_only", "view_and_switch",
                # Declined a moment ago.
                *([] if self._keeps_admin else ["admin_login"]),
            ],
            description_placeholders={"account": self._connection[CONF_USERNAME]},
        )

    # The same menu under the name of each text it can have.
    async_step_login_scope_partial = async_step_login_scope
    async_step_login_scope_unknown = async_step_login_scope
    async_step_login_scope_admin = async_step_login_scope

    async def async_step_view_only(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Menu: change nothing on the firewall."""
        self._options[CONF_WRITE_ACCESS] = False
        return await self.async_step_snmp()

    async def async_step_view_and_switch(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Menu: also change things, as far as the login may."""
        self._options[CONF_WRITE_ACCESS] = True
        return await self.async_step_snmp()

    # ── Page: an administrator after all ──────────────────────────────────────

    async def async_step_admin_login(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Let Home Assistant create its own account instead."""
        if self._existing_entry() is not None or user_input is None:
            return await super().async_step_admin_login(user_input)
        # An administrator's password from here on, see ``_limit_waiting``.
        self._keeps_login = False
        # The certificate was verified or confirmed for the first login.
        connection = {**self._connection, **user_input}
        self._first_login = dict(self._connection)
        self._entered = {k: v for k, v in connection.items() if k != CONF_PASSWORD}
        return await self._async_admin_login("admin_login", connection)

    def _show_login(
        self, step_id: str, errors: dict[str, str] | None = None,
        entered: Mapping[str, Any] | None = None, names: Sequence[str] = (),
    ) -> ConfigFlowResult:
        if self._existing_entry() is not None:
            return super()._show_login(step_id, errors, entered, names)
        if entered and CONF_CERTIFICATE_SHA256 in {*entered, *self._connection}:
            # A certificate confirmed on the way counts for the next try too.
            for key in (CONF_CERTIFICATE_SHA256, CONF_VERIFY_SSL):
                self._connection.pop(key, None)
                if key in entered:
                    self._connection[key] = entered[key]
        self._pending = {}
        self._keeps_login = True  # no administrator's password any more
        shown = {CONF_USERNAME: entered[CONF_USERNAME]} if entered else {}
        return self.async_show_form(
            step_id=step_id, data_schema=self.add_suggested_values_to_schema(LOGIN_FIELDS, shown),
            errors=errors, description_placeholders={"host": self._connection[CONF_HOST]},
        )
