"""*Check the connection*: what works, and what to change on the firewall (#233).

Reads only. The options show the result, the diagnostics file carries the
last one, and it runs once by itself after a firmware update. It logs in on
its own, so it also works while the entry is not loaded, but shares the
entry's request slot: the firewall still sees one request at a time.

Missing write rights don't show here: the firewall only refuses the change
itself (599), and that message names the area.
"""
from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Any

from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_PORT, CONF_USERNAME
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util
from homeassistant.util.hass_dict import HassKey

from . import session as xml_session
from . import setup_flow
from .const import (
    CONF_ACCOUNT,
    CONF_ACCOUNT_SNMP_RULE,
    CONF_CERTIFICATE_SHA256,
    CONF_LEFT_OUT,
    CONF_POLL_XML_DHCP,
    CONF_POLL_XML_FW_RULES,
    CONF_POLL_XML_INTERFACES,
    CONF_POLL_XML_MAC_HOSTS,
    CONF_POLL_XML_NAT,
    CONF_POLL_XML_WEBFILTER,
    CONF_SNMP_ENABLED,
    CONF_VERIFY_SSL,
    DEFAULT_POLL_XML_DHCP,
    DEFAULT_POLL_XML_FW_RULES,
    DEFAULT_POLL_XML_INTERFACES,
    DEFAULT_POLL_XML_MAC_HOSTS,
    DEFAULT_POLL_XML_NAT,
    DEFAULT_POLL_XML_WEBFILTER,
    DEFAULT_PORT,
    DOMAIN,
    TESTED_API_VERSIONS,
    XML_TAG_DHCP_SERVER,
    XML_TAG_FIREWALL_RULE,
    XML_TAG_INTERFACE,
    XML_TAG_MAC_HOST,
    XML_TAG_NAT_RULE,
    XML_TAG_WEB_FILTER,
)
from .issues import ISSUE_AFTER_UPDATE, async_clear_issue, async_raise_issue
from .provisioning import SophosAdminClient, zone_without_snmp
from .request_slot import request_slot
from .rights import READ_AREA_OF_TAG
from .snmp_client import SophosSNMPAuthError, SophosSNMPError, snmp_client_from_options
from .sophos_client import (
    NO_PRIVILEGE_CODE,
    SophosAccessError,
    SophosAPIError,
    SophosAuthError,
    SophosCertificateChangedError,
    SophosCertificateError,
    SophosClient,
    SophosError,
    TypeAnswer,
)
from .storage import async_save_or_log

if TYPE_CHECKING:
    from homeassistant.config_entries import ConfigEntry

    from . import SophosConfigEntry

_LOGGER = logging.getLogger(__name__)

SNMP_OFF, SNMP_OK = "off", "ok"
SNMP_LOGIN, SNMP_ZONE, SNMP_SILENT = "login", "zone", "silent"


def error_key(err: Exception) -> str:
    """The text for a failed login or connection, a key under ``error``."""
    match err:
        case SophosAuthError():
            return "invalid_auth"
        case SophosAccessError():
            return "api_access_denied"
        case SophosCertificateChangedError():
            return "certificate_changed"
        case SophosCertificateError():
            return "certificate_not_trusted"
        case SophosError():
            return "cannot_connect"
    _LOGGER.error("Unexpected error during XML connection test", exc_info=err)
    return "unknown"


async def async_try_xml[ClientT: SophosClient, T](
    data: Mapping[str, Any],
    attempt: Callable[[ClientT], Awaitable[T]],
    client_type: type[ClientT],
    **settings: Any,
) -> tuple[str | None, T | None]:
    """Run ``attempt`` on a client for these settings: (error key, result)."""
    session = xml_session.create_xml_session(
        data.get(CONF_VERIFY_SSL, False), fingerprint=data.get(CONF_CERTIFICATE_SHA256)
    )
    client = client_type(
        session,
        host=data[CONF_HOST],
        port=data.get(CONF_PORT, DEFAULT_PORT),
        username=data[CONF_USERNAME],
        password=data[CONF_PASSWORD],
        **settings,
    )
    try:
        return None, await attempt(client)
    except Exception as err:  # noqa: BLE001  (error_key logs what is not a SophosError)
        return error_key(err), None
    finally:
        await session.close()


@dataclass(frozen=True, slots=True)
class ConnectionCheck:
    """What one check found. Holds no names or addresses except ``zone``."""

    at: str
    error: str | None = None
    api_version: str | None = None
    types: dict[str, TypeAnswer] = field(default_factory=dict)
    snmp: str = SNMP_OFF
    zone: str | None = None

    @property
    def areas(self) -> list[str]:
        """The closed areas of the admin profile."""
        return list(dict.fromkeys(
            READ_AREA_OF_TAG[tag].label for tag, answer in self.types.items()
            if answer.code == NO_PRIVILEGE_CODE
        ))

    @property
    def unread(self) -> list[str]:
        """Types refused with any other code: unknown to the integration."""
        return [
            f"{tag} ({answer.code})" for tag, answer in self.types.items()
            if answer.code not in (None, NO_PRIVILEGE_CODE)
        ]

    @property
    def tested(self) -> bool:
        """Whether the integration was tried with this SFOS version."""
        return self.api_version is None or self.api_version in TESTED_API_VERSIONS

    @property
    def problems(self) -> list[str]:
        """The pages that say what to do, the most important one first."""
        if self.error is not None:
            return ["check_failed"]
        pages = []
        if self.areas:
            pages.append("check_rights")
        if self.unread:
            pages.append("check_unread")
        if self.snmp not in (SNMP_OFF, SNMP_OK):
            pages.append(f"check_snmp_{self.snmp}")
        return pages

    @property
    def pages(self) -> list[str]:
        """What the options show, one finding per page."""
        pages = self.problems or ["check_ok_no_snmp" if self.snmp == SNMP_OFF else "check_ok"]
        return pages if self.tested else [*pages, "check_untested"]

    @property
    def placeholders(self) -> dict[str, str]:
        """For all pages; each uses its own."""

        def count(tag: str) -> str:
            answer = self.types.get(tag)
            return "–" if answer is None else str(answer.count)

        return {
            "version": self.api_version or "–",
            "rules": count(XML_TAG_FIREWALL_RULE),
            "interfaces": count(XML_TAG_INTERFACE),
            "areas": "\n".join(f"- {area}" for area in self.areas),
            "types": "\n".join(f"- {name}" for name in self.unread),
            "zone": self.zone or "–",
        }

    def as_diagnostics(self) -> dict[str, Any]:
        """Everything but the zone, whose name the user chose."""
        return {
            **{k: v for k, v in asdict(self).items() if k != "zone"},
            "tested_version": self.tested,
        }


_LAST: HassKey[dict[str, ConnectionCheck]] = HassKey(f"{DOMAIN}_last_check")


@callback
def last_check(hass: HomeAssistant, entry: ConfigEntry) -> ConnectionCheck | None:
    """The newest check since Home Assistant started."""
    return hass.data.get(_LAST, {}).get(entry.entry_id)


#: Types that are read only while this option is on; the others also belong to
#: switches and actions.
POLLED_WITH = {
    XML_TAG_INTERFACE:     (CONF_POLL_XML_INTERFACES, DEFAULT_POLL_XML_INTERFACES),
    XML_TAG_FIREWALL_RULE: (CONF_POLL_XML_FW_RULES, DEFAULT_POLL_XML_FW_RULES),
    XML_TAG_DHCP_SERVER:   (CONF_POLL_XML_DHCP, DEFAULT_POLL_XML_DHCP),
    XML_TAG_WEB_FILTER:    (CONF_POLL_XML_WEBFILTER, DEFAULT_POLL_XML_WEBFILTER),
    XML_TAG_MAC_HOST:      (CONF_POLL_XML_MAC_HOSTS, DEFAULT_POLL_XML_MAC_HOSTS),
    XML_TAG_NAT_RULE:      (CONF_POLL_XML_NAT, DEFAULT_POLL_XML_NAT),
}


def with_all_areas(options: Mapping[str, Any]) -> dict[str, Any]:
    """The options for another login: what an earlier one could not read is
    polled again as by default. A right that is still missing is reported."""
    left_out = options.get(CONF_LEFT_OUT, ())
    return {
        **{k: v for k, v in options.items() if k != CONF_LEFT_OUT},
        **{
            option: default for tag, (option, default) in POLLED_WITH.items()
            if READ_AREA_OF_TAG[tag].key in left_out
        },
    }


def without_wanted_areas(options: Mapping[str, Any]) -> dict[str, Any]:
    """The options, where an area no longer counts as left out once some of
    its data is polled."""
    wanted = {
        READ_AREA_OF_TAG[tag].key for tag, (option, _default) in POLLED_WITH.items()
        if options.get(option)
    }
    left_out = [key for key in options.get(CONF_LEFT_OUT, ()) if key not in wanted]
    rest = {k: v for k, v in options.items() if k != CONF_LEFT_OUT}
    return {**rest, CONF_LEFT_OUT: left_out} if left_out else rest


def _is_polled(entry: ConfigEntry, tag: str) -> bool:
    if (option := POLLED_WITH.get(tag)) is None:
        # Left out on purpose in the setup: nothing to remind of.
        return READ_AREA_OF_TAG[tag].key not in entry.options.get(CONF_LEFT_OUT, ())
    return bool(entry.options.get(*option))


async def async_check(hass: HomeAssistant, entry: ConfigEntry) -> ConnectionCheck:
    """Check the connection of an entry with its saved settings."""

    async def read(client: SophosAdminClient) -> tuple[str | None, dict[str, TypeAnswer]]:
        types = await client.read_types()  # its answers tell the version
        return client.api_version, types

    async def needed(client: SophosAdminClient) -> tuple[str | None, dict[str, TypeAnswer]]:
        version, types = await read(client)
        return version, {tag: answer for tag, answer in types.items() if _is_polled(entry, tag)}

    now = dt_util.utcnow().isoformat(timespec="seconds")
    slot = request_slot(hass, entry)
    error, answer = await async_try_xml(entry.data, needed, SophosAdminClient, slot=slot)
    if answer is None:
        check = ConnectionCheck(now, error=error)
    else:
        snmp, zone = SNMP_OFF, None
        if entry.options.get(CONF_SNMP_ENABLED, False):
            snmp = await _async_check_snmp(hass, entry)
        if snmp == SNMP_SILENT:
            address = await hass.async_add_executor_job(
                setup_flow.own_ipv4, entry.data[CONF_HOST], entry.data.get(CONF_PORT, DEFAULT_PORT)
            )
            had_rule = bool((entry.data.get(CONF_ACCOUNT) or {}).get(CONF_ACCOUNT_SNMP_RULE))
            _, zone = await async_try_xml(
                entry.data, lambda client: _closed_zone(client, address, had_rule),
                SophosAdminClient, slot=slot,
            )
            snmp = SNMP_SILENT if zone is None else SNMP_ZONE
        check = ConnectionCheck(now, None, *answer, snmp, zone)
    hass.data.setdefault(_LAST, {})[entry.entry_id] = check
    if not check.problems:
        async_clear_issue(hass, entry, ISSUE_AFTER_UPDATE)
        # The same problem after a later update is a new one then.
        known = await _store(hass).async_load() or {}
        if known.get(entry.entry_id, {}).pop(_FOUND, None) is not None:
            await async_save_or_log(_store(hass), known)
    return check


async def _closed_zone(
    client: SophosAdminClient, address: str | None, had_rule: bool
) -> str | None:
    """Only a hint on top: without the right to read zones there is none, nor
    with an exception rule of ours if the account can't read those."""
    try:
        return await zone_without_snmp(client, address, had_rule=had_rule)
    except SophosAPIError as err:
        _LOGGER.debug("Could not look at the zones and exception rules: %s", err)
        return None


async def _async_check_snmp(hass: HomeAssistant, entry: ConfigEntry) -> str:
    client = snmp_client_from_options(entry.data[CONF_HOST], entry.options)
    try:
        await client.preload(hass)
        await client.test_connection()
    except SophosSNMPAuthError:
        return SNMP_LOGIN
    except SophosSNMPError:
        return SNMP_SILENT
    finally:
        client.close()
    return SNMP_OK


# ── After a firmware update ───────────────────────────────────────────────────

_VERSIONS: HassKey[Store[dict[str, dict[str, str]]]] = HassKey(f"{DOMAIN}_versions")


#: Beside the versions: the problems after the last update.
_FOUND = "found"


def _store(hass: HomeAssistant) -> Store[dict[str, dict[str, str]]]:
    if _VERSIONS not in hass.data:
        hass.data[_VERSIONS] = Store(hass, 1, f"{DOMAIN}.versions")
    return hass.data[_VERSIONS]


async def async_forget(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Drop what is kept of a deleted entry."""
    hass.data.get(_LAST, {}).pop(entry.entry_id, None)
    known = await _store(hass).async_load() or {}
    if known.pop(entry.entry_id, None) is not None:
        await async_save_or_log(_store(hass), known)


async def async_watch_version(hass: HomeAssistant, entry: SophosConfigEntry) -> None:
    """Check once when the firewall reports another version than last time.

    The version is kept on disk: a restart of Home Assistant between two
    firmware versions must not hide the update. SNMP names the firmware, the
    XML API only its own version, which not every update changes; compared is
    what both times were known.
    """
    runtime = entry.runtime_data
    known = await _store(hass).async_load() or {}
    seen = {k: v for k, v in known.get(entry.entry_id, {}).items() if k != _FOUND}
    checking = False

    def current() -> dict[str, str]:
        snmp = runtime.snmp.data if runtime.snmp is not None else None
        versions = {
            "api": runtime.xml.client.api_version,
            "firmware": snmp.device.firmware if snmp is not None and snmp.device else None,
        }
        return {kind: version for kind, version in versions.items() if version}

    async def updated(versions: dict[str, str], changed: bool) -> None:
        nonlocal checking
        found: dict[str, str] = {}
        try:
            if changed:
                firmware = versions.get("firmware")
                version = f"SFOS {firmware}" if firmware else f"API {versions['api']}"
                _LOGGER.info("The firewall now runs %s: checking the connection", version)
                check = await async_check(hass, entry)
                # A firewall that is not there yet, or refuses the login, is
                # reported by the polls.
                if check.error is None and check.problems:
                    found = {_FOUND: ", ".join(
                        (*check.areas, *check.unread, f"SNMP {check.snmp}")
                    )}
                    # The same as after the update before is nothing new.
                    before = (await _store(hass).async_load() or {}).get(entry.entry_id, {})
                    if before.get(_FOUND) != found[_FOUND]:
                        async_raise_issue(hass, entry, ISSUE_AFTER_UPDATE, version=version)
            seen.update(versions)
            stored = await _store(hass).async_load() or {}
            await async_save_or_log(_store(hass), {
                **stored, entry.entry_id: {**stored.get(entry.entry_id, {}), **seen, **found},
            })
        finally:
            checking = False

    @callback
    def look() -> None:
        nonlocal checking
        versions = current()
        if checking or versions.items() <= seen.items():
            return
        checking = True
        changed = any(seen.get(kind, version) != version for kind, version in versions.items())
        entry.async_create_background_task(
            hass, updated(versions, changed), f"{DOMAIN} check after an update"
        )

    entry.async_on_unload(runtime.xml.async_add_listener(look))
    if runtime.snmp is not None:
        entry.async_on_unload(runtime.snmp.async_add_listener(look))
