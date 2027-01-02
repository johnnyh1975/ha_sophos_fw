"""Config flow for the Sophos Firewall integration.

Setup (user flow)
    1. user         host, port, credentials, certificate check  → entry.data
    2. snmp         a menu: SNMPv3 / SNMPv2c / without SNMP     → entry.options
       snmp_v3 /    the credentials for that version, tested
       snmp_v2c     before the entry is created

Write access and polling are not asked during setup (#71): the entry gets
their defaults (write access off), the same values the old setup steps
preselected, and they are changed with the options flow.

Only the connection settings live in entry.data; they are changed with the
reconfigure flow (or the reauth flow for the password). Everything else is an
option and changed with the options flow:

Options (#71)
    init            a menu of the pages below and "Save and close"; with
                    unsaved changes it names their pages (step "unsaved")
    snmp            a menu: SNMPv3 / SNMPv2c / without SNMP, as in setup
    write_access    one switch
    data            the data sources by topic, the intervals collapsed
    syslog          receive the firewall's syslog, and on which port (#125)
    syslog_tls      … over TLS: Home Assistant's address, then its certificate

Each page keeps every other option. The option keys
are the ones from before the menu, so entries need no migration.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
from collections.abc import Awaitable, Callable, Collection, Iterable, Mapping
from typing import Any, cast

import voluptuous as vol
from yarl import URL
from homeassistant import config_entries
from homeassistant.config_entries import (
    SOURCE_REAUTH,
    SOURCE_RECONFIGURE,
    ConfigEntry,
    ConfigEntryState,
    ConfigFlowResult,
    OptionsFlow,
    UnknownEntry,
)
from homeassistant.const import CONF_HOST, CONF_NAME, CONF_PASSWORD, CONF_PORT, CONF_USERNAME
from homeassistant.core import HomeAssistant, callback
from homeassistant.data_entry_flow import AbortFlow, FlowResultType, section
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.translation import async_get_translations
from homeassistant.helpers.selector import (
    BooleanSelector,
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    SelectOptionDict,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .account_flow import (
    ADMIN_LOGIN_STEPS,
    CONF_MISSING,
    CONF_TICK,
    NETFLOW_OFF,
    SYSLOG_OFF,
    TICK_NETFLOW,
    TICK_SWITCH,
    TICK_SYSLOG,
    own_server,
)
from .connection_check import (
    ConnectionCheck,
    async_check,
    async_try_xml,
    with_all_areas,
    without_wanted_areas,
)
from .const import (
    CONF_SETUP_SECRETS,
    CONF_ACCOUNT,
    CONF_ACCOUNT_FUNCTIONS,
    CONF_ALLOWED_USERS,
    CONF_CERTIFICATE_SHA256,
    CONF_FIREWALL_NAME,
    CONF_INTERVAL_FAST,
    CONF_INTERVAL_OPERATIVE,
    CONF_INTERVAL_REALTIME,
    CONF_INTERVAL_STATIC,
    CONF_LEFT_OUT,
    CONF_PARENTAL_DEVICES,
    CONF_PARENTAL_PAUSE_MINUTES,
    CONF_PARENTAL_RULE,
    CONF_PARENTAL_SELECT,
    CONF_POLL_SNMP_HA,
    CONF_POLL_SNMP_HEALTH,
    CONF_POLL_SNMP_LICENSES,
    CONF_POLL_SNMP_SERVICES,
    CONF_POLL_SNMP_STATS,
    CONF_POLL_SNMP_POE,
    CONF_POLL_SNMP_TRAFFIC,
    CONF_POLL_SNMP_WIFI,
    CONF_POLL_XML_MAC_HOSTS,
    CONF_POLL_XML_NAT,
    CONF_PROTECTED_FORWARDS,
    CONF_POLL_XML_WIRELESS,
    CONF_POLL_SNMP_TUNNELS,
    CONF_POLL_XML_BACKUP,
    CONF_POLL_XML_DHCP,
    CONF_POLL_XML_FW_RULES,
    CONF_POLL_XML_INTERFACES,
    CONF_POLL_XML_WEBFILTER,
    CONF_SNMP_COMMUNITY,
    CONF_SNMP_ENABLED,
    CONF_SNMP_PROTOCOL,
    CONF_SNMP_V3_AUTH_KEY,
    CONF_SNMP_V3_AUTH_PROTOCOL,
    CONF_SNMP_V3_PRIV_KEY,
    CONF_SNMP_V3_PRIV_PROTOCOL,
    CONF_SNMP_V3_USER,
    CONF_NETFLOW_ENABLED,
    CONF_NETFLOW_PORT,
    CONF_NETFLOW_SOURCE,
    CONF_SYSLOG_ENABLED,
    CONF_SYSLOG_PORT,
    CONF_SYSLOG_SOURCE,
    CONF_SYSLOG_TLS,
    CONF_SYSLOG_TRANSPORT,
    CONF_VERIFY_SSL,
    CONF_WRITE_ACCESS,
    CONFIG_ENTRY_VERSION,
    DEFAULT_INTERVAL_FAST,
    DEFAULT_INTERVAL_OPERATIVE,
    DEFAULT_INTERVAL_REALTIME,
    DEFAULT_INTERVAL_STATIC,
    DEFAULT_POLL_SNMP_HA,
    DEFAULT_POLL_SNMP_HEALTH,
    DEFAULT_POLL_SNMP_LICENSES,
    DEFAULT_POLL_SNMP_SERVICES,
    DEFAULT_POLL_SNMP_STATS,
    DEFAULT_POLL_SNMP_POE,
    DEFAULT_POLL_SNMP_TRAFFIC,
    DEFAULT_POLL_SNMP_WIFI,
    DEFAULT_POLL_XML_MAC_HOSTS,
    DEFAULT_POLL_XML_NAT,
    DEFAULT_POLL_XML_WIRELESS,
    DEFAULT_POLL_SNMP_TUNNELS,
    DEFAULT_POLL_XML_BACKUP,
    DEFAULT_POLL_XML_DHCP,
    DEFAULT_POLL_XML_FW_RULES,
    DEFAULT_POLL_XML_INTERFACES,
    DEFAULT_POLL_XML_WEBFILTER,
    DEFAULT_PARENTAL_PAUSE_MINUTES,
    DEFAULT_PORT,
    DEFAULT_SNMP_AUTH_PROTOCOL,
    DEFAULT_SNMP_COMMUNITY,
    DEFAULT_SNMP_PRIV_PROTOCOL,
    DEFAULT_NETFLOW_PORT,
    DEFAULT_SYSLOG_PORT,
    DEFAULT_SNMP_PROTOCOL_NEW,
    DEFAULT_USERNAME,
    DOMAIN,
    SETUP_GUIDE_URL,
    SNMP_AUTH_PROTOCOLS,
    SNMP_PRIV_NONE,
    SNMP_PRIV_PROTOCOLS,
    SNMP_V2C,
    SNMP_V3,
    SYSLOG_TLS,
    SYSLOG_UDP,
    SNMP_V3_KEYS,
)
from . import certificate
from .devices import all_devices
from .issues import ISSUE_CERTIFICATE_PINNED, async_clear_issue, issue_id
from .mac_hosts import mac_host_name
from .models import FirewallRule, MacHost
from .nat import forwarded_servers
from .own_login import OwnLoginFlow
from .own_certificate import FILE_AUTHORITY, OwnCertificateError, Uploads, page_schema
from .parental import children_in_the_way, overlaps, stranded
from .port_forwards import timed_forwards
from .rights import (
    WriteFunction,
    async_function_names,
    async_not_allowed,
    lacks_right,
    own_account,
    rights_text,
)
from .setup_flow import (
    CERTIFICATE_FROM,
    CERTIFICATE_KEPT,
    CERTIFICATE_MADE,
    certificate_field,
    own_ipv4,
)
from .setup_journal import async_raise_leftovers
from .snmp_client import SophosSNMPAuthError, SophosSNMPError, snmp_client_from_options
from .sophos_client import (
    SophosClient,
    SophosError,
    SophosWriteError,
)
from .netflow_receiver import async_test_port as async_test_netflow_port
from .syslog_receiver import async_source, async_test_port
from .syslog_tls import ADDRESS, AUTHORITY, OWN, make_certificate, own_for, usable_for

_LOGGER = logging.getLogger(__name__)

type Getter = Callable[[str, Any], Any]


def _defaults(_key: str, default: Any) -> Any:
    return default


# ── Schemas ───────────────────────────────────────────────────────────────────


def _connection_schema(get: Getter = _defaults, *, keep_password: bool = False) -> vol.Schema:
    """The connection form. With ``keep_password`` (reconfigure) the password
    may stay empty and the stored one is kept (#71)."""
    host_default = get(CONF_HOST, None)
    host_key = (
        vol.Required(CONF_HOST) if host_default is None
        else vol.Required(CONF_HOST, default=host_default)
    )
    password_key = vol.Optional(CONF_PASSWORD) if keep_password else vol.Required(CONF_PASSWORD)
    return vol.Schema(
        {
            host_key: str,
            vol.Required(CONF_PORT, default=get(CONF_PORT, DEFAULT_PORT)): vol.All(
                vol.Coerce(int), vol.Range(min=1, max=65535)
            ),
            vol.Required(CONF_USERNAME, default=get(CONF_USERNAME, DEFAULT_USERNAME)): str,
            password_key: str,
            vol.Required(CONF_VERIFY_SSL, default=get(CONF_VERIFY_SSL, False)): bool,
        }
    )


def _select(options: tuple[str, ...], translation_key: str) -> SelectSelector:
    return SelectSelector(
        SelectSelectorConfig(
            options=list(options), translation_key=translation_key,
            mode=SelectSelectorMode.DROPDOWN,
        )
    )


_PASSWORD = TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))


def _snmp_v2c_schema(get: Getter = _defaults) -> vol.Schema:
    return vol.Schema({
        vol.Required(
            CONF_SNMP_COMMUNITY, default=get(CONF_SNMP_COMMUNITY, DEFAULT_SNMP_COMMUNITY)
        ): str,
    })


def _snmp_v3_schema(get: Getter = _defaults, *, keys_stored: bool = False) -> vol.Schema:
    """SNMPv3 user; stored passwords are never shown, empty keeps them."""
    auth_key = vol.Optional if keys_stored else vol.Required
    return vol.Schema({
        vol.Required(CONF_SNMP_V3_USER, default=get(CONF_SNMP_V3_USER, "")): str,
        vol.Required(
            CONF_SNMP_V3_AUTH_PROTOCOL,
            default=get(CONF_SNMP_V3_AUTH_PROTOCOL, DEFAULT_SNMP_AUTH_PROTOCOL),
        ): _select(SNMP_AUTH_PROTOCOLS, "snmp_auth_protocol"),
        auth_key(CONF_SNMP_V3_AUTH_KEY): _PASSWORD,
        vol.Required(
            CONF_SNMP_V3_PRIV_PROTOCOL,
            default=get(CONF_SNMP_V3_PRIV_PROTOCOL, DEFAULT_SNMP_PRIV_PROTOCOL),
        ): _select(SNMP_PRIV_PROTOCOLS, "snmp_priv_protocol"),
        vol.Optional(CONF_SNMP_V3_PRIV_KEY): _PASSWORD,
    })


def _snmp_v3_settings(
    user_input: Mapping[str, Any], stored: Mapping[str, Any]
) -> tuple[dict[str, Any], dict[str, str]]:
    """The SNMPv3 options from a submitted form, or an error.

    An empty password keeps the stored one, but only if v3 was in use.
    """
    keep = stored if stored.get(CONF_SNMP_PROTOCOL) == SNMP_V3 else {}
    priv_protocol = user_input[CONF_SNMP_V3_PRIV_PROTOCOL]
    settings: dict[str, Any] = {
        CONF_SNMP_PROTOCOL: SNMP_V3,
        CONF_SNMP_V3_USER: user_input[CONF_SNMP_V3_USER].strip(),
        CONF_SNMP_V3_AUTH_PROTOCOL: user_input[CONF_SNMP_V3_AUTH_PROTOCOL],
        CONF_SNMP_V3_AUTH_KEY: user_input.get(CONF_SNMP_V3_AUTH_KEY)
        or keep.get(CONF_SNMP_V3_AUTH_KEY),
        CONF_SNMP_V3_PRIV_PROTOCOL: priv_protocol,
    }
    if priv_protocol != SNMP_PRIV_NONE:
        settings[CONF_SNMP_V3_PRIV_KEY] = user_input.get(CONF_SNMP_V3_PRIV_KEY) or keep.get(
            CONF_SNMP_V3_PRIV_KEY
        )
    if not settings[CONF_SNMP_V3_USER] or not all(
        settings.get(key) for key in (CONF_SNMP_V3_AUTH_KEY, CONF_SNMP_V3_PRIV_KEY)
        if key in settings
    ):
        return settings, {"base": "snmp_v3_key_missing"}
    return settings, {}


def _with_snmp_settings(options: Mapping[str, Any], settings: Mapping[str, Any]) -> dict[str, Any]:
    """Options with the SNMP credentials replaced: only the active version's stay."""
    kept = {
        k: v for k, v in options.items()
        if k not in SNMP_V3_KEYS and k not in (CONF_SNMP_COMMUNITY, CONF_SNMP_PROTOCOL)
    }
    return {**kept, **settings}


def _fold(fields: Mapping[vol.Marker, Any], *, opened: bool) -> section:
    """Fields behind a heading, so a page shows the main settings first (#291).

    ``opened``: something in it is set. A collapsed section doesn't show
    that, and nobody should miss a setting that is active (agreed in #291).

    Where an empty answer clears a list, put it under ``vol.Required``: the
    frontend sends collapsed sections too, and an answer without the section
    must be refused, not read as "nobody ticked".
    An error for a field in it has to be one of the page ("base"): the
    frontend shows none inside a section (checked in the demo, HA 2026.10).
    """
    return section(vol.Schema(dict(fields)), {"collapsed": not opened})


def _sender(key: str, value: str) -> dict[vol.Marker, Any]:
    """The firewall's sender address, for syslog and NetFlow: rarely needed."""
    return {vol.Required("sender"): _fold({
        vol.Optional(key, description={"suggested_value": value}): TextSelector(),
    }, opened=bool(value))}


def _on_page(errors: Mapping[str, str], folded: str) -> dict[str, str]:
    """Form errors, the one for the field ``folded`` in a section as one of the page."""
    return {"base" if field == folded else field: error for field, error in errors.items()}


def _data_sections(
    snmp_enabled: bool, get: Getter = _defaults, *, opened: Collection[str] = ()
) -> dict[str, Any]:
    """The data sources by topic, then the four intervals, each in a section.

    Most sources are on by default, so here a section starts open when
    something in it differs from the default: that is what nobody should miss
    (#291). ``opened`` names options whose section has to be open besides:
    what the page refused must not hide in a collapsed section below the
    error (#105 review; checked in the demo, HA 2026.10).

    Which interval a source follows is fixed in the coordinator (its tier);
    the interval labels name the sources they cover. SNMP sources are only
    shown when SNMP is on; a topic left without a source is left out.
    """

    def toggles(*keys: str) -> dict[vol.Marker, Any]:
        return {
            vol.Required(key, default=get(key, _DATA_DEFAULTS[key])): bool
            for key in keys
            if snmp_enabled or not key.startswith("poll_snmp_")
        }

    def interval(key: str) -> dict[vol.Marker, Any]:
        # A number field without min/max: with them, the selector refuses an
        # out-of-range value with Home Assistant's raw English text, and the
        # frontend does not stop it before Submit (checked in the demo, HA
        # 2026.10). async_step_data checks _INTERVAL_RANGES instead and
        # answers in the user's language; each field's description names
        # its range (review of #96). Stored as int, as before.
        return {
            vol.Required(key, default=get(key, _DATA_DEFAULTS[key])): vol.All(
                NumberSelector(NumberSelectorConfig(
                    step=1, mode=NumberSelectorMode.BOX, unit_of_measurement="s",
                )),
                vol.Coerce(int),
            )
        }

    topics = {
        "network": toggles(
            CONF_POLL_XML_INTERFACES,
            CONF_POLL_SNMP_TRAFFIC,
            CONF_POLL_XML_DHCP,
            CONF_POLL_SNMP_POE,
        ),
        "rules": toggles(
            CONF_POLL_XML_FW_RULES,
            CONF_POLL_XML_WEBFILTER,
            CONF_POLL_XML_MAC_HOSTS,
            CONF_POLL_XML_NAT,
        ),
        "vpn_wireless": toggles(
            CONF_POLL_SNMP_TUNNELS,
            CONF_POLL_XML_WIRELESS,
            CONF_POLL_SNMP_WIFI,
        ),
        "system": toggles(
            CONF_POLL_SNMP_STATS,
            CONF_POLL_SNMP_SERVICES,
            CONF_POLL_SNMP_HEALTH,
            CONF_POLL_SNMP_HA,
            CONF_POLL_SNMP_LICENSES,
            CONF_POLL_XML_BACKUP,
        ),
    }
    topics["intervals"] = {
        key: value for k in _INTERVAL_RANGES for key, value in interval(k).items()
    }
    return {
        name: _fold(fields, opened=any(
            key in opened or get(key, _DATA_DEFAULTS[key]) != _DATA_DEFAULTS[key]
            for key in map(str, fields)
        ))
        for name, fields in topics.items()
        if fields
    }


#: interval: default, lowest, highest (seconds)
_INTERVAL_RANGES: dict[str, tuple[int, int, int]] = {
    CONF_INTERVAL_REALTIME:  (DEFAULT_INTERVAL_REALTIME, 10, 300),
    CONF_INTERVAL_FAST:      (DEFAULT_INTERVAL_FAST, 60, 600),
    CONF_INTERVAL_OPERATIVE: (DEFAULT_INTERVAL_OPERATIVE, 60, 3600),
    CONF_INTERVAL_STATIC:    (DEFAULT_INTERVAL_STATIC, 300, 86400),
}


#: Every option of the page "Data and intervals" with its default.
_DATA_DEFAULTS: dict[str, Any] = {
    CONF_POLL_XML_INTERFACES: DEFAULT_POLL_XML_INTERFACES,
    CONF_POLL_SNMP_TRAFFIC:   DEFAULT_POLL_SNMP_TRAFFIC,
    CONF_POLL_XML_DHCP:       DEFAULT_POLL_XML_DHCP,
    CONF_POLL_SNMP_POE:       DEFAULT_POLL_SNMP_POE,
    CONF_POLL_XML_FW_RULES:   DEFAULT_POLL_XML_FW_RULES,
    CONF_POLL_XML_WEBFILTER:  DEFAULT_POLL_XML_WEBFILTER,
    CONF_POLL_XML_MAC_HOSTS:  DEFAULT_POLL_XML_MAC_HOSTS,
    CONF_POLL_XML_NAT:        DEFAULT_POLL_XML_NAT,
    CONF_POLL_SNMP_TUNNELS:   DEFAULT_POLL_SNMP_TUNNELS,
    CONF_POLL_XML_WIRELESS:   DEFAULT_POLL_XML_WIRELESS,
    CONF_POLL_SNMP_WIFI:      DEFAULT_POLL_SNMP_WIFI,
    CONF_POLL_SNMP_STATS:     DEFAULT_POLL_SNMP_STATS,
    CONF_POLL_SNMP_SERVICES:  DEFAULT_POLL_SNMP_SERVICES,
    CONF_POLL_SNMP_HEALTH:    DEFAULT_POLL_SNMP_HEALTH,
    CONF_POLL_SNMP_HA:        DEFAULT_POLL_SNMP_HA,
    CONF_POLL_SNMP_LICENSES:  DEFAULT_POLL_SNMP_LICENSES,
    CONF_POLL_XML_BACKUP:     DEFAULT_POLL_XML_BACKUP,
    **{key: default for key, (default, _low, _high) in _INTERVAL_RANGES.items()},
}


def _interval_out_of_range(flat: Mapping[str, Any]) -> dict[str, str] | None:
    """Placeholders for the first interval outside its range, else None."""
    for key, (_default, low, high) in _INTERVAL_RANGES.items():
        if key in flat and not low <= flat[key] <= high:
            return {"value": str(flat[key]), "min": str(low), "max": str(high)}
    return None


def _polling_defaults(snmp_enabled: bool) -> dict[str, Any]:
    """The polling options a new entry starts with: the defaults of the form."""
    return {
        str(key): key.default()
        for topic in _data_sections(snmp_enabled).values()
        for key in topic.schema.schema
    }


def _flatten(user_input: Mapping[str, Any]) -> dict[str, Any]:
    """Flatten section input ({"network": {...}, ...}) into one dict."""
    flat: dict[str, Any] = {}
    for key, value in user_input.items():
        if isinstance(value, Mapping):
            flat.update(value)
        else:
            flat[key] = value
    return flat


# ── Host field ────────────────────────────────────────────────────────────────


def _split_host(value: str) -> tuple[str, int | None] | None:
    """Host and port from what was typed or pasted into the host field (#71).

    A plain host name or address stays exactly as typed, a bare IPv6
    address included. A pasted URL ("https://fw.example:4444/webconsole/…")
    or "host:port" gives the host and the port; scheme, user and path are
    dropped. None when no host is left or the port is not a valid number.
    """
    value = value.strip()
    if not value:
        return None
    if "://" not in value and not value.startswith("[") and value.count(":") > 1:
        return value, None  # a bare IPv6 address
    if not any(mark in value for mark in ("://", "/", ":", "@", "[", "?", "#")):
        return value, None
    try:
        url = URL(value if "://" in value else f"//{value}")
        host, port = url.host, url.explicit_port
    except ValueError:  # port not a number or out of range
        return None
    if not host or port == 0:
        return None
    return host, port


def _host_in_use(
    entries: Iterable[ConfigEntry], host: str, port: int, *, skip: str | None = None
) -> bool:
    """Whether another entry already reads this firewall.

    Host names are compared without case (DNS ignores it, RFC 4343): a host
    typed plainly stays as typed, a pasted URL gives it in lower case
    (yarl), and both must find the same entry.
    """
    wanted = (host.lower(), port)
    for other in entries:
        if other.entry_id == skip:
            continue
        theirs = (str(other.data.get(CONF_HOST, "")).lower(), other.data.get(CONF_PORT))
        if theirs == wanted or (other.unique_id or "").lower() == f"{host}:{port}".lower():
            return True
    return False


def _connection_input(user_input: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    """The form's input with host and port split; a port in the host wins."""
    if (split := _split_host(user_input[CONF_HOST])) is None:
        return dict(user_input), {CONF_HOST: "invalid_host"}
    host, port = split
    return {**user_input, CONF_HOST: host, **({CONF_PORT: port} if port else {})}, {}


# ── Connection tests ──────────────────────────────────────────────────────────


async def _async_try_xml[T](
    data: Mapping[str, Any], attempt: Callable[[SophosClient], Awaitable[T]]
) -> tuple[dict[str, str], T | None]:
    """Run ``attempt`` on a client for these settings; map failures to errors."""
    error, result = await async_try_xml(data, attempt, SophosClient)
    return {} if error is None else {"base": error}, result


async def async_test_xml_connection(
    hass: HomeAssistant, data: Mapping[str, Any]
) -> dict[str, str]:
    """Try the XML API with the given settings; return an error dict."""
    errors, _ = await _async_try_xml(data, lambda client: client.test_connection())
    return errors


async def async_test_snmp_connection(
    hass: HomeAssistant, host: str, options: Mapping[str, Any]
) -> dict[str, str]:
    """Try SNMP with the given options; return an error dict."""
    client = snmp_client_from_options(host, options)
    try:
        await client.preload(hass)
        await client.test_connection()
    except SophosSNMPAuthError:
        return {"base": "snmp_auth_failed"}
    except SophosSNMPError:
        # A wrong v3 encryption password or algorithm is not answered at all:
        # it looks exactly like an unreachable agent (field data, #57).
        if options.get(CONF_SNMP_PROTOCOL) == SNMP_V3:
            return {"base": "snmp_v3_no_answer"}
        return {"base": "snmp_cannot_connect"}
    except Exception:
        _LOGGER.exception("Unexpected error during SNMP connection test")
        return {"base": "unknown"}
    finally:
        client.close()
    return {}


# ── Config flow ───────────────────────────────────────────────────────────────


class SophosFirewallConfigFlow(OwnLoginFlow, domain=DOMAIN):
    """Set up a Sophos Firewall.

    The pages that create an account of our own are in setup_flow.py, those
    for a firewall that is already set up in account_flow.py, those for a
    login that is kept in own_login.py.
    """

    VERSION = CONFIG_ENTRY_VERSION

    def __init__(self) -> None:
        super().__init__()
        # The certificate step (#151): the form the user came from, what
        # they entered there, and the certificate read before any login.
        self._back_to = "user"
        self._fingerprint = ""
        self._verifies = False
        # (host, port, fingerprint) the user confirmed in this flow: a retry
        # after a wrong password does not ask again for the same certificate.
        self._confirmed: tuple[str, int, str] | None = None

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 1: connection settings."""
        errors: dict[str, str] = {}
        if user_input is None:
            # Without an entry nothing of the integration runs at the start,
            # so this is where a setup cut off by a restart is told.
            await async_raise_leftovers(self.hass)
        if user_input is not None:
            self._entered = dict(user_input)
            connection, errors = _connection_input(user_input)
            if not errors:
                if _host_in_use(
                    self._async_current_entries(include_ignore=False),
                    connection[CONF_HOST],
                    connection[CONF_PORT],
                ):
                    return self.async_abort(reason="already_configured")
                await self.async_set_unique_id(
                    f"{connection[CONF_HOST]}:{connection[CONF_PORT]}"
                )
                self._abort_if_unique_id_configured()
                if not connection[CONF_VERIFY_SSL]:
                    # Verification off: the user confirms the certificate
                    # before the credentials are sent (#151).
                    return await self._async_start_certificate_step("user", user_input, connection)
                return await self._async_setup_login(connection)
        return self._async_show_user(user_input, errors)

    def _async_show_user(
        self, user_input: Mapping[str, Any] | None, errors: dict[str, str]
    ) -> ConfigFlowResult:
        return self.async_show_form(
            step_id="user",
            data_schema=self.add_suggested_values_to_schema(
                _connection_schema(), user_input
            ),
            errors=errors,
            # The URL stays out of the eight translated texts.
            description_placeholders={"docs_url": SETUP_GUIDE_URL},
        )

    async def _async_setup_login(self, connection: dict[str, Any]) -> ConfigFlowResult:
        """The login test of setup. A full administrator goes on to the page
        that creates an account of our own (#233), others to the check of
        what they may read."""
        async with self._slot(connection):
            errors, full_admin = await _async_try_xml(
                connection, lambda client: client.may_read_accounts()
            )
        if errors == {"base": "certificate_changed"}:
            return await self._async_certificate_changed("user", connection)
        if errors == {"base": "api_access_denied"}:
            return await self._async_show_blocked(connection)
        if errors:
            return self._async_show_user(self._entered or connection, errors)
        if full_admin:
            return await self._async_look(connection)
        self._connection = connection
        return await self._async_keep_login()

    async def _async_show_blocked(self, connection: dict[str, Any]) -> ConfigFlowResult:
        """The firewall doesn't let this address use its API: say which one,
        keep everything entered and check again on Submit."""
        self._pending = connection
        address = await self.hass.async_add_executor_job(
            own_ipv4, connection[CONF_HOST], connection[CONF_PORT]
        )
        return self.async_show_form(
            step_id="api_blocked", data_schema=vol.Schema({}),
            description_placeholders={"host": connection[CONF_HOST], "address": address or "–"},
        )

    async def async_step_api_blocked(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Check again."""
        return await self._async_setup_login(self._pending)

    # ── What setup_flow.py leaves to this flow ───────────────────────────────

    async def _async_account_ready(
        self, data: dict[str, Any], options: dict[str, Any]
    ) -> ConfigFlowResult:
        self._connection = data
        self._title = data.get(CONF_FIREWALL_NAME) or data[CONF_HOST]
        self._options = options
        return self._async_finish()

    def _existing_entry(self) -> ConfigEntry | None:
        try:
            if self.source == SOURCE_REAUTH:
                return self._get_reauth_entry()
            if self.source == SOURCE_RECONFIGURE:
                return self._get_reconfigure_entry()
        except UnknownEntry as err:  # deleted while the dialog was open
            raise AbortFlow("entry_removed") from err
        return None

    def _outdated(self) -> str | None:
        entry = self._existing_entry()
        host, port = self._connection[CONF_HOST], self._connection[CONF_PORT]
        if entry is None:
            entries = self._async_current_entries(include_ignore=False)
            return "already_configured" if _host_in_use(entries, host, port) else None
        here = (entry.data[CONF_HOST], entry.data.get(CONF_PORT, DEFAULT_PORT))
        return None if here == (host, port) else "setup_expired"

    async def _async_test_admin(self, connection: Mapping[str, Any]) -> dict[str, str]:
        errors, full_admin = await _async_try_xml(
            connection, lambda client: client.may_read_accounts()
        )
        return errors or ({} if full_admin else {"base": "admin_needed"})

    def _show_connection(self, errors: dict[str, str]) -> ConfigFlowResult:
        return self._async_show_user(self._without_password(), errors)

    async def _async_look_failed(self) -> ConfigFlowResult:
        if self._existing_entry() is not None:
            return await super()._async_look_failed()
        return self._async_show_user(self._without_password(), {"base": "cannot_connect"})

    def _without_password(self) -> dict[str, Any]:
        """What was entered, for the form again. It may be an administrator's
        login: like the other pages that ask for one."""
        entered = self._entered or self._connection
        return {k: v for k, v in entered.items() if k != CONF_PASSWORD}

    async def _async_test_login(self, connection: Mapping[str, Any]) -> dict[str, str]:
        async with self._slot(connection):
            return await async_test_xml_connection(self.hass, connection)

    # ── The certificate step (#151) ──────────────────────────────────────────

    async def _async_start_certificate_step(
        self, back_to: str, entered: Mapping[str, Any], connection: dict[str, Any]
    ) -> ConfigFlowResult:
        """Read the certificate (no request, no credentials) and show it.

        Verification first: if Home Assistant trusts the certificate, the
        step recommends turning verification on instead of pinning.
        """
        self._back_to, self._entered, self._pending = back_to, dict(entered), connection
        host, port = connection[CONF_HOST], connection[CONF_PORT]
        try:
            self._fingerprint = await certificate.async_read_fingerprint(host, port)
            self._verifies = await certificate.async_certificate_verifies(host, port)
        except SophosError:
            return self._async_show_back({"base": "cannot_connect"})
        if self._confirmed == (host, port, self._fingerprint):
            return await self._async_continue(self._pinned())
        return self._async_show_certificate()

    def _pinned(self) -> dict[str, Any]:
        """The pending connection with the shown certificate pinned."""
        pending = self._pending
        self._confirmed = (pending[CONF_HOST], pending[CONF_PORT], self._fingerprint)
        return {**pending, CONF_CERTIFICATE_SHA256: self._fingerprint}

    async def _async_certificate_changed(
        self, back_to: str, connection: dict[str, Any]
    ) -> ConfigFlowResult:
        """The certificate changed between the step and the login: show the
        step again with the certificate presented now, instead of an error
        that points to Reconfigure (review of #151)."""
        unpinned = {k: v for k, v in connection.items() if k != CONF_CERTIFICATE_SHA256}
        # Always ask: if the handshake keeps reading a certificate the session
        # then refuses (a host with several addresses), skipping the step for
        # an already confirmed certificate would loop.
        self._confirmed = None
        return await self._async_start_certificate_step(back_to, self._entered or unpinned, unpinned)

    def _async_show_certificate(self) -> ConfigFlowResult:
        placeholders = {
            "host": self._pending[CONF_HOST],
            "fingerprint": certificate.format_fingerprint(self._fingerprint),
            "command": certificate.compare_command(
                self._pending[CONF_HOST], self._pending[CONF_PORT]
            ),
        }
        if self._verifies:
            return self.async_show_form(
                step_id="certificate_trusted",
                data_schema=vol.Schema({vol.Required(CONF_VERIFY_SSL, default=True): bool}),
                description_placeholders=placeholders,
            )
        return self.async_show_form(
            step_id="certificate", data_schema=vol.Schema({}),
            description_placeholders=placeholders,
        )

    def _async_show_back(self, errors: dict[str, str]) -> ConfigFlowResult:
        """The form the certificate step came from, with an error."""
        if self._back_to == "reconfigure":
            return self._async_show_reconfigure(self._entered, errors)
        if self._back_to in ADMIN_LOGIN_STEPS:
            return self._show_login(self._back_to, errors, self._entered)
        return self._async_show_user(self._entered, errors)

    async def async_step_certificate(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The user confirmed the certificate: pin it, then log in with it."""
        if user_input is None:
            return self._async_show_certificate()
        return await self._async_continue(self._pinned())

    async def async_step_certificate_trusted(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The certificate verifies: turn verification on, or pin it anyway."""
        if user_input is None:
            return self._async_show_certificate()
        if user_input[CONF_VERIFY_SSL]:
            connection = {**self._pending, CONF_VERIFY_SSL: True}
            connection.pop(CONF_CERTIFICATE_SHA256, None)
        else:
            connection = self._pinned()
        return await self._async_continue(connection)

    async def _async_continue(self, connection: dict[str, Any]) -> ConfigFlowResult:
        if self._back_to == "reconfigure":
            return await self._async_reconfigure_login(connection)
        if self._back_to in ADMIN_LOGIN_STEPS:
            entry = self._existing_entry()  # none during the setup
            pinned = connection.get(CONF_CERTIFICATE_SHA256)
            if entry is not None and pinned is not None and pinned == entry.data.get(CONF_CERTIFICATE_SHA256):
                async_clear_issue(self.hass, entry, ISSUE_CERTIFICATE_PINNED)
            return await self._async_admin_login(self._back_to, connection)
        return await self._async_setup_login(connection)

    def _certificate_confirmed(self) -> bool:
        """Whether the user saw the certificate the entry is pinned to. An
        entry from before 1.5.0 took the first one it met (#151)."""
        entry = self._entry
        issue = ir.async_get(self.hass).async_get_issue(
            DOMAIN, issue_id(ISSUE_CERTIFICATE_PINNED, entry)
        )
        return CONF_CERTIFICATE_SHA256 in entry.data and (
            issue is None or issue.dismissed_version is not None
        )

    async def async_step_snmp(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 2: SNMP version or none, one click (v3 first, recommended)."""
        return self.async_show_menu(
            step_id="snmp", menu_options=["snmp_v3", "snmp_v2c", "no_snmp"]
        )

    async def async_step_no_snmp(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Without SNMP: create the entry right away."""
        # v3 stays stored as the version, as the old setup form preselected
        # it, so turning SNMP on later in the options offers v3 first.
        self._options.update(
            {CONF_SNMP_ENABLED: False, CONF_SNMP_PROTOCOL: DEFAULT_SNMP_PROTOCOL_NEW}
        )
        return self._async_finish()

    async def async_step_snmp_v2c(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 2b: the SNMPv2c community, tested."""
        errors: dict[str, str] = {}
        if user_input is not None:
            settings = {CONF_SNMP_PROTOCOL: SNMP_V2C, **user_input}
            errors = await async_test_snmp_connection(
                self.hass, self._connection[CONF_HOST], settings
            )
            if not errors:
                self._options.update({CONF_SNMP_ENABLED: True, **settings})
                return self._async_finish()
        return self.async_show_form(
            step_id="snmp_v2c",
            data_schema=self.add_suggested_values_to_schema(_snmp_v2c_schema(), user_input),
            errors=errors,
        )

    async def async_step_snmp_v3(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 2b: the SNMPv3 user, tested."""
        errors: dict[str, str] = {}
        if user_input is not None:
            settings, errors = _snmp_v3_settings(user_input, {})
            if not errors:
                errors = await async_test_snmp_connection(
                    self.hass, self._connection[CONF_HOST], settings
                )
            if not errors:
                self._options.update({CONF_SNMP_ENABLED: True, **settings})
                return self._async_finish()
        # After a failed test the form keeps what the user just typed,
        # passwords included, so one wrong key needn't mean retyping all (#57).
        return self.async_show_form(
            step_id="snmp_v3",
            data_schema=self.add_suggested_values_to_schema(
                _snmp_v3_schema(), user_input
            ),
            errors=errors,
        )

    def _async_finish(self) -> ConfigFlowResult:
        """Create the entry, with defaults for polling.

        The message after setup names the firewall and says where write
        access and polling went (strings.json: config.create_entry).
        """
        snmp_enabled = self._options[CONF_SNMP_ENABLED]
        options = {
            CONF_WRITE_ACCESS: False,
            **_polling_defaults(snmp_enabled),
            **self._options,
        }
        placeholders = {"name": self._title, "account": self._connection[CONF_USERNAME]}
        data = self._connection
        if CONF_ACCOUNT in data:
            # Home Assistant sends the options back to the browser, the data
            # not. Nobody but the firewall is to see generated passwords.
            secret = {
                key: options.pop(key)
                for key in (CONF_SNMP_V3_AUTH_KEY, CONF_SNMP_V3_PRIV_KEY, CONF_SYSLOG_TLS)
                if key in options
            }
            if secret:
                data = {**data, CONF_SETUP_SECRETS: secret}
        return self.async_create_entry(
            title=self._title,
            data=data,
            options=options,
            description=(
                "own_account" if CONF_ACCOUNT in self._connection
                else "kept_login"
                + ("_partial" if CONF_LEFT_OUT in options else "")
                + ("_switching" if options[CONF_WRITE_ACCESS] else "")
            ),
            description_placeholders=placeholders,
        )

    async def async_step_reauth(self, entry_data: Mapping[str, Any]) -> ConfigFlowResult:
        """Start re-authentication after the firewall rejected the credentials."""
        if own_account(self._entry) is not None:
            return await self.async_step_reauth_account()
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for the new password."""
        errors: dict[str, str] = {}
        entry = self._entry
        if user_input is not None:
            errors = await async_test_xml_connection(
                self.hass, {**entry.data, CONF_PASSWORD: user_input[CONF_PASSWORD]}
            )
            if not errors:
                return self._async_update_and_finish(
                    entry, data={**entry.data, CONF_PASSWORD: user_input[CONF_PASSWORD]}
                )
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema({vol.Required(CONF_PASSWORD): str}),
            description_placeholders={
                "host": entry.data[CONF_HOST],
                "username": entry.data[CONF_USERNAME],
            },
            errors=errors,
        )

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The connection, or the account Home Assistant uses on the firewall.

        From the options, straight to the account, with what the user wants
        to change already chosen on its page.
        """
        own = own_account(self._entry) is not None
        if user_input is not None and CONF_TICK in user_input:
            self._tick = user_input[CONF_TICK]
            self._missing = tuple(WriteFunction(f) for f in user_input.get(CONF_MISSING, ()))
            if self._tick == SYSLOG_OFF:
                return await self.async_step_syslog_off()
            if self._tick == NETFLOW_OFF:
                return await self.async_step_netflow_off()
            if self._tick in (TICK_SYSLOG, TICK_NETFLOW):
                return await self.async_step_server_login()
            return await (self.async_step_change_account() if own else self.async_step_new_account())
        off = [f"{kind}_off" for kind in ("syslog", "netflow") if own_server(self._entry, kind)]
        return self.async_show_menu(step_id="reconfigure", menu_options=[
            "reconfigure_connection", "change_account" if own else "new_account",
            *([] if self._entry.options.get(CONF_SNMP_ENABLED, False) else ["add_snmp"]), *off,
            *(["remove_account"] if own else []),
        ])

    async def async_step_reconfigure_connection(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Change the connection settings of an existing entry.

        Entity unique_ids do not contain host or port (since v1.1.0), so a new
        address keeps every entity and its history.
        """
        entry = self._entry
        errors: dict[str, str] = {}
        if user_input is not None:
            self._entered = dict(user_input)
            connection, errors = _connection_input(user_input)
            # An empty password keeps the stored one (#71): the form cannot
            # show it, and retyping it only to change the host is a trap.
            if not connection.get(CONF_PASSWORD):
                connection[CONF_PASSWORD] = entry.data[CONF_PASSWORD]
            host, port = connection[CONF_HOST], connection[CONF_PORT]
            if not errors and _host_in_use(
                self._async_current_entries(include_ignore=False), host, port, skip=entry.entry_id
            ):
                return self.async_abort(reason="already_configured")
            if not errors:
                if connection[CONF_VERIFY_SSL]:
                    # A pin only applies without verification: drop it, so an
                    # old one can't come back if verification is turned off
                    # again later (#151).
                    return await self._async_reconfigure_login(connection)
                stored = entry.data.get(CONF_CERTIFICATE_SHA256)
                if stored and not entry.data.get(CONF_VERIFY_SSL, False):
                    try:
                        same = await certificate.async_read_fingerprint(host, port) == stored
                    except SophosError:
                        same = False  # the certificate step reports it
                    if same:  # the confirmed certificate: nothing to confirm again
                        return await self._async_reconfigure_login(
                            {**connection, CONF_CERTIFICATE_SHA256: stored}
                        )
                return await self._async_start_certificate_step(
                    "reconfigure", user_input, connection
                )
        return self._async_show_reconfigure(user_input, errors)

    def _async_show_reconfigure(
        self, user_input: Mapping[str, Any] | None, errors: dict[str, str]
    ) -> ConfigFlowResult:
        entry = self._entry
        schema = _connection_schema(
            lambda key, default: entry.data.get(key, default), keep_password=True
        )
        if user_input:
            # Keep what was typed, except the password field (never shown).
            shown = {k: v for k, v in user_input.items() if k != CONF_PASSWORD}
            schema = self.add_suggested_values_to_schema(schema, shown)
        return self.async_show_form(
            step_id="reconfigure_connection",
            data_schema=schema,
            description_placeholders={"host": entry.data[CONF_HOST]},
            errors=errors,
        )

    async def _async_reconfigure_login(self, connection: dict[str, Any]) -> ConfigFlowResult:
        """Test the new connection and store it; the pin goes with it."""
        entry = self._entry
        errors = await async_test_xml_connection(self.hass, connection)
        if errors == {"base": "certificate_changed"}:
            return await self._async_certificate_changed("reconfigure", connection)
        if errors:
            return self._async_show_reconfigure(self._entered or connection, errors)
        host = connection[CONF_HOST]
        data = await self._async_without_foreign_account({**entry.data, **connection})
        if CONF_CERTIFICATE_SHA256 not in connection:
            data.pop(CONF_CERTIFICATE_SHA256, None)
        same_login = data[CONF_USERNAME] == entry.data[CONF_USERNAME]
        return self._async_update_and_finish(
            entry,
            options=dict(entry.options) if same_login else with_all_areas(entry.options),
            unique_id=f"{host}:{connection[CONF_PORT]}",
            title=host if entry.title == entry.data[CONF_HOST] else entry.title,
            data=data,
        )

    def _async_update_and_finish(
        self, entry: ConfigEntry, *, done: str = "reconfigure_successful",
        placeholders: Mapping[str, str] | None = None, **changes: Any
    ) -> ConfigFlowResult:
        """Store new connection data and reload the entry exactly once.

        A loaded entry has an update listener that reloads it when its data
        changes (__init__.py); Home Assistant's async_update_reload_and_abort
        would reload it a second time, and warns about exactly that from
        2026.x on. An entry that is not loaded (setup failed) has no listener,
        and unchanged data (the same password entered again) does not make
        the listener reload — both are reloaded here, so polling that stopped
        on rejected credentials always starts again.
        """
        if changes["data"].get(CONF_CERTIFICATE_SHA256) != entry.data.get(CONF_CERTIFICATE_SHA256):
            # The notice of the first pin shows a fingerprint that is no
            # longer the one in use (review of #151).
            async_clear_issue(self.hass, entry, ISSUE_CERTIFICATE_PINNED)
        reason = "reauth_successful" if self.source == SOURCE_REAUTH else done
        if entry.state is not ConfigEntryState.LOADED:
            result = self.async_update_reload_and_abort(entry, reason=reason, **changes)
            result["description_placeholders"] = placeholders
            return result
        # The listener reloads for new options as well.
        changed = changes["data"] != dict(entry.data) or (
            changes.get("options", entry.options) != entry.options
        )
        self.hass.config_entries.async_update_entry(entry, **changes)
        if not changed:
            self.hass.config_entries.async_schedule_reload(entry.entry_id)
        return self.async_abort(reason=reason, description_placeholders=placeholders)

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> SophosOptionsFlow:
        """Return the options flow handler."""
        return SophosOptionsFlow()


# The options menu, and the start of the option keys each page changes. First
# what Home Assistant does with the firewall, then how it reads it; parental
# control comes after Allow changes, which it needs.
OPTION_PAGES: dict[str, tuple[str, ...]] = {
    "write_access": (CONF_WRITE_ACCESS, CONF_ALLOWED_USERS, CONF_PROTECTED_FORWARDS),
    "parental_control": ("parental_",),
    "data": ("poll_", "interval_"),
    "snmp": ("snmp_",),
    "syslog": ("syslog_",),
    "netflow": ("netflow_",),
}


def _option_defaults() -> dict[str, Any]:
    """What the pages show for options the entry doesn't have."""
    return {
        CONF_WRITE_ACCESS: False,
        CONF_ALLOWED_USERS: [],
        CONF_PROTECTED_FORWARDS: [],
        CONF_PARENTAL_RULE: "",
        CONF_PARENTAL_DEVICES: [],
        CONF_PARENTAL_PAUSE_MINUTES: DEFAULT_PARENTAL_PAUSE_MINUTES,
        CONF_PARENTAL_SELECT: False,
        CONF_SYSLOG_ENABLED: False,
        CONF_SYSLOG_PORT: DEFAULT_SYSLOG_PORT,
        CONF_SYSLOG_SOURCE: "",
        CONF_SYSLOG_TRANSPORT: SYSLOG_UDP,
        CONF_NETFLOW_ENABLED: False,
        CONF_NETFLOW_PORT: DEFAULT_NETFLOW_PORT,
        CONF_NETFLOW_SOURCE: "",
        **_DATA_DEFAULTS,
    }


class SophosOptionsFlow(OptionsFlow):
    """Configure as a menu: one entry per page of OPTION_PAGES, and the check (#71).

    Each page's Submit keeps its changes in the flow and returns to the
    menu; "Save and close" saves them all at once, so the entry reloads once
    and the flow never works against a reloaded entry (#128, option A). The
    checks stay on each page's Submit, so the menu never holds a value that
    would be refused. Closing the dialog discards what wasn't saved; the
    menu says when there is something to save. Creating a block rule or a
    MAC list is the exception: it writes the firewall at once, so it also
    saves and closes at once, see ``_async_save_created``.
    """

    def __init__(self) -> None:
        self._working: dict[str, Any] | None = None
        # The syslog page, until the pages for TLS are done too.
        self._syslog: dict[str, Any] = {}
        # The user's own certificate, and the address it has to be for.
        self._uploads = Uploads()
        self._certificate_address = ""
        # The options this flow started from.
        self._before: dict[str, Any] = {}
        # Rules and MAC hosts read for the parental-control page, once a flow.
        self._parental_objects: tuple[dict[str, FirewallRule], dict[str, MacHost]] | None = None
        # The running check, what it found, and the pages still to show.
        self._checking: asyncio.Task[ConnectionCheck] | None = None
        self._found: ConnectionCheck | None = None
        self._pages: list[str] = []
        # What to go on with in *Reconfigure*.
        self._tick = TICK_SWITCH
        # Functions the account lacks for what the user was about to do.
        self._missing: list[WriteFunction] = []

    @property
    def _options(self) -> dict[str, Any]:
        """The options as changed in this flow so far."""
        if self._working is None:
            self._before = dict(self.config_entry.options)
            self._working = dict(self._before)
        return self._working

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The menu; with unsaved changes it names their pages (step "unsaved")."""
        # Parental control is always listed, so it can be found; without
        # Allow changes its page says what to turn on first.
        menu = [*OPTION_PAGES, "check", "save"]
        self._missing = []
        if self._options == self._before:
            return self.async_show_menu(step_id="init", menu_options=menu)
        return self.async_show_menu(
            step_id="unsaved", menu_options=menu,
            description_placeholders={"pages": await self._async_changed_pages()},
        )

    def _changed(self) -> list[str]:
        """The options with unsaved changes.

        A page submits every field: an option the entry didn't have, with the
        value the page shows for it, is no change.
        """
        now, defaults = self._options, _option_defaults()
        before = {**defaults, **self._before}
        return [
            key for key in {**self._before, **now}
            if now.get(key, defaults.get(key)) != before.get(key)
        ]

    async def _async_changed_pages(self) -> str:
        """The titles of the pages with unsaved changes, as the menu shows them.

        By the options that differ, not by the pages submitted: a page changed
        back is not listed, and one whose options another page changed is
        (a block rule turns data sources on). Home Assistant translates only
        whole texts for the reader, not what is filled in, so the titles come
        in the language of the installation.
        """
        changed = self._changed()
        texts = await async_get_translations(
            self.hass, self.hass.config.language, "options", {DOMAIN}
        )
        return ", ".join(
            texts.get(f"component.{DOMAIN}.options.step.init.menu_options.{page}", page)
            for page, prefixes in OPTION_PAGES.items()
            if any(key.startswith(prefixes) for key in changed)
        )

    async def async_step_unsaved(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The menu, shown while there are unsaved changes."""
        return await self.async_step_init()

    # ── Check the connection (#233) ───────────────────────────────────────────

    async def async_step_check(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Check with the saved settings; reads only, so it may be closed."""
        if self._checking is None:
            self._checking = self.hass.async_create_task(
                async_check(self.hass, self.config_entry), f"{DOMAIN} check"
            )
        if not self._checking.done():
            return self.async_show_progress(
                step_id="check", progress_action="check", progress_task=self._checking
            )
        self._found = self._checking.result()
        self._checking = None
        self._pages = [
            rights_text(self.config_entry, page) if page == "check_rights" else page
            for page in self._found.pages
        ]
        return self.async_show_progress_done(next_step_id="check_result")

    async def async_step_check_result(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """One finding per page, then back to the menu."""
        if self._found is None or not self._pages:
            return await self.async_step_init()
        page = self._pages.pop(0)
        return self.async_show_form(
            step_id=page, data_schema=vol.Schema({}),
            errors={"base": self._found.error} if self._found.error else None,
            description_placeholders=self._found.placeholders,
        )

    async_step_check_ok = async_step_check_result
    async_step_check_ok_no_snmp = async_step_check_result
    async_step_check_failed = async_step_check_result
    async_step_check_rights = async_step_check_result
    async_step_check_rights_ha_account = async_step_check_result
    async_step_check_unread = async_step_check_result
    async_step_check_snmp_login = async_step_check_result
    async_step_check_snmp_zone = async_step_check_result
    async_step_check_snmp_silent = async_step_check_result
    async_step_check_untested = async_step_check_result

    async def async_step_save(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Save every change of this flow at once and close."""
        return self.async_create_entry(data=self._merged())

    def _merged(self) -> dict[str, Any]:
        """The entry's options of now, with what this flow changed.

        Reconfigure can store others while this dialog is open: a new SNMP
        user and Allow changes. The old ones must not come back, and neither
        may the defaults of a page that was submitted as it was shown.
        """
        working, before = self._options, self._before
        now, really = self.config_entry.options, set(self._changed())
        gone = before.keys() - working.keys()
        changed = {
            k: v for k, v in working.items()
            if k in really or k not in before and k not in now
        }
        kept = {k: v for k, v in now.items() if k not in gone}
        return without_wanted_areas({**kept, **changed})

    async def _async_save_created(self, **changes: Any) -> ConfigFlowResult:
        """Save and close right after creating an object on the firewall.

        The object is there from now on, so the options must know it, whatever
        becomes of the dialog. When creating went on to the next page instead,
        a dialog closed in between left an unused Drop rule at the top of the
        firewall's rules that nothing in Home Assistant showed (field test of
        1.5.0rc1, #150). The other changes of this flow were checked on their
        page's Submit and are saved too: closing would lose them.

        Written to the entry here, not only by the flow's result: a create can
        take up to a minute (#46), and Home Assistant drops the result of a
        dialog closed meanwhile (``FlowManager._async_handle_step``).
        """
        self._working = {**self._options, **changes}
        self.hass.config_entries.async_update_entry(self.config_entry, options=self._merged())
        return await self.async_step_save()

    async def async_step_snmp(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """SNMP version or none, the same menu as in setup, plus "back".

        Back leads to the options menu without touching anything: with
        unsaved changes, the only other ways out were a version page or
        closing the dialog, which discards them (review of #132).
        """
        return self.async_show_menu(
            step_id="snmp", menu_options=["snmp_v3", "snmp_v2c", "no_snmp", "back"]
        )

    async def async_step_back(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Return to the options menu; nothing changes."""
        return await self.async_step_init()

    async def async_step_no_snmp(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Turn SNMP off. Version and credentials stay stored, as with the
        old "Use SNMP" checkbox, so turning it on again needs no retyping."""
        return await self._update({CONF_SNMP_ENABLED: False})

    async def async_step_write_access(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Allow changes, and who besides the admins may use them (#104).

        "Also allowed for" lists the active users without admin rights that
        are not system users, by name. It is left out when there is nobody
        to list. Deleted users and users who became admins drop out of the
        stored list the next time this page is saved.
        """
        candidates = await self._allowed_user_candidates()
        servers = self._forwarded_servers()
        errors: dict[str, str] = {}
        placeholders: dict[str, str] = {}
        account = own_account(self.config_entry)
        read_only = account is not None and not account[CONF_ACCOUNT_FUNCTIONS]
        if user_input is not None:
            user_input = _flatten(user_input)
        if user_input is not None and (
            timed := self._open_for_a_while(
                None if not user_input[CONF_WRITE_ACCESS]
                else user_input.get(CONF_PROTECTED_FORWARDS, ())
            )
        ):
            # Protecting it, or turning Allow changes off, would take its
            # switch, and with it the timer that closes it: it would stay
            # open, and nothing would say so (#287 review).
            errors["base"] = "port_forward_timer_running"
            placeholders["names"] = ", ".join(timed)
        elif user_input is not None and not user_input[CONF_WRITE_ACCESS] and (
            held := children_in_the_way(self.config_entry)
        ):
            errors["base"], placeholders["names"] = held[0], ", ".join(held[1])
        if user_input is not None and not errors:
            users = user_input.get(CONF_ALLOWED_USERS, ())
            chosen = {CONF_ALLOWED_USERS: [uid for uid in candidates if uid in users]}
            if servers:
                protected = user_input.get(CONF_PROTECTED_FORWARDS, ())
                chosen[CONF_PROTECTED_FORWARDS] = [name for name in servers if name in protected]
            if user_input[CONF_WRITE_ACCESS] and read_only:
                # The switches would never appear: lead to where the rights are.
                self._keep(chosen)
                return await self.async_step_write_needs_rights()
            return await self._update({CONF_WRITE_ACCESS: user_input[CONF_WRITE_ACCESS], **chosen})
        if user_input is None and read_only:
            # Said before anything is ticked, not after (#67, test on an XGS).
            errors["base"] = "write_needs_rights"
        # After an error the page shows what was entered, not the saved
        # values (#287 review).
        options = {**self._options, **(user_input or {})}
        schema: dict[vol.Marker, Any] = {
            vol.Required(
                CONF_WRITE_ACCESS, default=options.get(CONF_WRITE_ACCESS, False)
            ): bool,
        }
        if not read_only and (left_out := [
            function for function in WriteFunction if lacks_right(self.config_entry, function)
        ]):
            # Otherwise nothing says why there is no switch for them. A section
            # without fields: its text is in the reader's language, and it is
            # only there when there is something to say (review of #329).
            # Plain text there, no list, and some names have a comma in them.
            placeholders["functions"] = "; ".join(
                await async_function_names(self.hass, left_out)
            )
            schema[vol.Optional("left_out")] = _fold({}, opened=True)
        if candidates:
            stored = options.get(CONF_ALLOWED_USERS, ())
            users = [uid for uid in candidates if uid in stored]
            schema[vol.Required("people")] = _fold({
                vol.Optional(CONF_ALLOWED_USERS, default=users): SelectSelector(
                    SelectSelectorConfig(
                        options=[
                            SelectOptionDict(value=uid, label=name)
                            for uid, name in candidates.items()
                        ],
                        multiple=True,
                        mode=SelectSelectorMode.LIST,
                    )
                ),
            }, opened=bool(users))
        if servers:
            stored = options.get(CONF_PROTECTED_FORWARDS, ())
            protected = [name for name in servers if name in stored]
            schema[vol.Required("protection")] = _fold({
                vol.Optional(CONF_PROTECTED_FORWARDS, default=protected): SelectSelector(
                    SelectSelectorConfig(
                        options=servers, multiple=True, mode=SelectSelectorMode.LIST
                    )
                ),
            }, opened=bool(protected))
        return self.async_show_form(
            step_id="write_access", data_schema=vol.Schema(schema), errors=errors,
            description_placeholders=placeholders,
        )

    def _open_for_a_while(self, chosen: Iterable[str] | None) -> list[str]:
        """The servers whose switch has a timer that still has to close them,
        and is about to go: those about to be protected, or with ``None``
        every server (Allow changes or the "Port forwards" source turned off)."""
        timed = timed_forwards(self.config_entry)
        if chosen is None:
            return timed
        added = set(chosen) - set(self._options.get(CONF_PROTECTED_FORWARDS, ()))
        return [name for name in timed if name in added]

    async def async_step_write_needs_rights(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Our own account may only read: give it rights, or leave it."""
        return self.async_show_menu(
            step_id="write_needs_rights", menu_options=["write_access_firewall", "back"]
        )

    async def async_step_write_access_firewall(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        return await self._async_go_on_in_reconfigure(TICK_SWITCH)

    async def _async_needs_rights(self, *functions: WriteFunction) -> ConfigFlowResult | None:
        """The page that says what the account lacks, or None if nothing.

        Before anything is filled in or created: a list or a rule on the
        firewall without a switch in Home Assistant helps nobody.
        """
        self._missing = [f for f in functions if lacks_right(self.config_entry, f)]
        return await self.async_step_parental_needs_rights() if self._missing else None

    async def async_step_parental_needs_rights(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Parental control needs more than our account may: give it that, or leave it."""
        names = await async_function_names(self.hass, self._missing)
        return self.async_show_menu(
            step_id="parental_needs_rights",
            menu_options=["write_access_firewall", "parental_back"],
            description_placeholders={"functions": "\n".join(f"- {name}" for name in names)},
        )

    def _forwarded_servers(self) -> list[str]:
        """The servers to offer as protected (#67): those the last read of the
        NAT rules forwards to, and those already protected, even if their
        rules are gone for now. Empty without the "Port forwards" source.
        """
        stored = self._options.get(CONF_PROTECTED_FORWARDS, ())
        runtime = getattr(self.config_entry, "runtime_data", None)
        rules = runtime.xml.data.nat_rules if runtime is not None else None
        known = {item.server for item in forwarded_servers((rules or {}).values()).values()}
        return sorted(known | set(stored))

    async def async_step_parental_control(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Parental control: the settings, or create what they need first.

        Without Allow changes the page only says to turn that on: parental
        control writes the firewall.
        """
        if not self._options.get(CONF_WRITE_ACCESS, False):
            if user_input is not None:
                return await self.async_step_init()
            return self.async_show_form(
                step_id="parental_control", data_schema=vol.Schema({}),
                errors={"base": "parental_needs_write"},
            )
        # The creates write to the firewall at once, so they need "Allow
        # changes" as saved, not just ticked in this dialog (#185 review).
        if not self.config_entry.options.get(CONF_WRITE_ACCESS, False):
            return self.async_show_menu(
                step_id="parental_control", menu_options=["parental_settings", "back"]
            )
        # The menu follows the setup (#175, Tim's answer of 18.12.2026, then
        # Jean-Christoph's pick): without a block rule it starts a short
        # setup, the rule first (create one or pick one), then the children.
        # With a rule it shows what is needed day to day, adding a child first
        # (#150, field test of 1.5.0rc2), and changing the rule moves to the
        # end. Creating saves and closes, so the next visit
        # goes on with the children.
        if not self._options.get(CONF_PARENTAL_RULE):
            menu = ["parental_new_rule", "parental_pick_rule", "back"]
        else:
            menu = ["parental_new_list", "parental_settings", "parental_block_rule", "back"]
        return self.async_show_menu(step_id="parental_control", menu_options=menu)

    async def async_step_parental_block_rule(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Change the block rule: let Home Assistant make one, or pick one."""
        return self.async_show_menu(
            step_id="parental_block_rule",
            menu_options=["parental_new_rule", "parental_pick_rule", "parental_back"],
        )

    async def async_step_parental_children(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The setup's second step: a child's new MAC list, or existing objects."""
        return self.async_show_menu(
            step_id="parental_children",
            menu_options=["parental_new_list", "parental_settings", "parental_back"],
        )

    async def async_step_parental_back(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Return to the parental-control menu; nothing changes."""
        self._missing = []
        return await self.async_step_parental_control()

    async def async_step_parental_pick_rule(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Pick a block rule the firewall already has; the children follow.

        Refused like the settings page while it would leave a blocked child
        without a switch (parental.stranded).
        """
        if (page := await self._async_needs_rights(WriteFunction.RULES)) is not None:
            return page
        if self._parental_objects is None or user_input is not None:
            try:
                self._parental_objects = await self._read_parental_objects()
            except SophosError as err:
                _LOGGER.debug("Parental control: could not read the firewall: %s", err)
        if self._parental_objects is None:
            if user_input is not None:
                return await self.async_step_init()
            return self.async_show_form(
                step_id="parental_pick_rule", data_schema=vol.Schema({}),
                errors={"base": "parental_cannot_read"},
            )
        rules, _hosts = self._parental_objects
        errors: dict[str, str] = {}
        placeholders = {"names": ""}
        if user_input is not None:
            rule = str(user_input[CONF_PARENTAL_RULE])
            saved = self.config_entry.options
            if left := stranded(
                rules, saved.get(CONF_PARENTAL_RULE), saved.get(CONF_PARENTAL_DEVICES, ()),
                rule, self._options.get(CONF_PARENTAL_DEVICES, ()),
            ):
                errors["base"] = "parental_still_blocked"
                placeholders["names"] = ", ".join(left)
            elif left := self._allowed_for_a_while(
                saved.get(CONF_PARENTAL_RULE), rule,
                list(self._options.get(CONF_PARENTAL_DEVICES, ())),
            ):
                errors["base"] = "parental_timer_running"
                placeholders["names"] = ", ".join(left)
            else:
                self._working = {
                    **self._options, CONF_PARENTAL_RULE: rule,
                    CONF_POLL_XML_FW_RULES: True, CONF_POLL_XML_MAC_HOSTS: True,
                }
                return await self.async_step_parental_children()
        current = self._options.get(CONF_PARENTAL_RULE) or ""
        key = (
            vol.Required(CONF_PARENTAL_RULE, default=current) if current in rules
            else vol.Required(CONF_PARENTAL_RULE)
        )
        return self.async_show_form(
            step_id="parental_pick_rule",
            data_schema=vol.Schema({key: SelectSelector(SelectSelectorConfig(
                options=list(rules), mode=SelectSelectorMode.DROPDOWN, sort=True,
            ))}),
            errors=errors, description_placeholders=placeholders,
        )

    async def async_step_parental_settings(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The block rule and who gets an "Internet access" switch (R12, #175).

        Rules and MAC hosts are read from the firewall when the page opens,
        so objects made on the firewall a minute ago are offered. Leaving the
        rule empty turns parental control off. Picking a rule turns on the
        polling of firewall rules and MAC hosts, which the switches read.
        They are read again on saving: who is blocked may have changed
        since the page opened, and the check for stranded children needs
        the rule as it is now.
        """
        stored_rule = self._options.get(CONF_PARENTAL_RULE) or ""
        if not stored_rule and (
            page := await self._async_needs_rights(WriteFunction.RULES)
        ) is not None:
            return page
        if self._parental_objects is None or user_input is not None:
            try:
                self._parental_objects = await self._read_parental_objects()
            except SophosError as err:
                _LOGGER.debug("Parental control: could not read the firewall: %s", err)
        if self._parental_objects is None:
            if user_input is not None:
                return await self.async_step_init()
            return self.async_show_form(
                step_id="parental_settings", data_schema=vol.Schema({}),
                errors={"base": "parental_cannot_read"},
            )
        rules, hosts = self._parental_objects
        hosts = {name: host for name, host in hosts.items() if host.macs}
        errors: dict[str, str] = {}
        placeholders = {"names": ""}
        options: Mapping[str, Any] = self._options
        if user_input is not None:
            user_input = _flatten(user_input)
            rule = user_input.get(CONF_PARENTAL_RULE) or ""
            chosen = [name for name in hosts if name in user_input.get(CONF_PARENTAL_DEVICES, ())]
            if clash := overlaps(hosts, chosen):
                errors["base"] = "parental_overlap"
                placeholders["names"] = ", ".join(clash)
            elif left := stranded(
                rules, options.get(CONF_PARENTAL_RULE),
                options.get(CONF_PARENTAL_DEVICES, ()), rule, chosen,
            ):
                errors["base"] = "parental_still_blocked"
                placeholders["names"] = ", ".join(left)
            elif left := self._allowed_for_a_while(options.get(CONF_PARENTAL_RULE), rule, chosen):
                errors["base"] = "parental_timer_running"
                placeholders["names"] = ", ".join(left)
            changes: dict[str, Any] = {
                CONF_PARENTAL_RULE: rule, CONF_PARENTAL_DEVICES: chosen,
                CONF_PARENTAL_PAUSE_MINUTES: int(user_input.get(
                    CONF_PARENTAL_PAUSE_MINUTES, DEFAULT_PARENTAL_PAUSE_MINUTES
                )),
                CONF_PARENTAL_SELECT: bool(user_input.get(CONF_PARENTAL_SELECT, False)),
            }
            if not errors:
                if (
                    rule and (rule != stored_rule
                              or set(chosen) - set(self._options.get(CONF_PARENTAL_DEVICES, ())))
                    and (page := await self._async_needs_rights(WriteFunction.RULES)) is not None
                ):
                    return page
                if rule:
                    changes |= {CONF_POLL_XML_FW_RULES: True, CONF_POLL_XML_MAC_HOSTS: True}
                return await self._update(changes)
            options = {**options, **changes}  # keep what was entered
        stored_rule = options.get(CONF_PARENTAL_RULE) or ""
        # A suggested value, not a default: the frontend leaves a cleared
        # field out, and a default would put the old rule back, so parental
        # control could never be turned off from here (#185 review).
        rule_key = (
            vol.Optional(CONF_PARENTAL_RULE, description={"suggested_value": stored_rule})
            if stored_rule in rules else vol.Optional(CONF_PARENTAL_RULE)
        )
        stored = options.get(CONF_PARENTAL_DEVICES, ())
        pause = options.get(CONF_PARENTAL_PAUSE_MINUTES, DEFAULT_PARENTAL_PAUSE_MINUTES)
        select = options.get(CONF_PARENTAL_SELECT, False)
        schema = {
            rule_key: SelectSelector(SelectSelectorConfig(
                options=list(rules), mode=SelectSelectorMode.DROPDOWN, sort=True,
            )),
            vol.Optional(
                CONF_PARENTAL_DEVICES, default=[name for name in hosts if name in stored]
            ): SelectSelector(SelectSelectorConfig(
                options=[
                    SelectOptionDict(
                        value=name, label=f"{name} ({len(host.macs)})" if host.is_list else name,
                    )
                    for name, host in sorted(hosts.items(), key=lambda item: item[0].casefold())
                ],
                multiple=True,
                mode=SelectSelectorMode.LIST,
            )),
            # R19: the "Pause internet" button's time, and the select per child.
            vol.Required("more"): _fold({
                vol.Optional(CONF_PARENTAL_PAUSE_MINUTES, default=pause): vol.All(
                    NumberSelector(NumberSelectorConfig(
                        min=1, max=1440, step=1, mode=NumberSelectorMode.BOX,
                        unit_of_measurement="min",
                    )),
                    vol.Coerce(int),
                ),
                vol.Optional(CONF_PARENTAL_SELECT, default=select): BooleanSelector(),
            }, opened=select or pause != DEFAULT_PARENTAL_PAUSE_MINUTES),
        }
        return self.async_show_form(
            step_id="parental_settings", data_schema=vol.Schema(schema),
            errors=errors, description_placeholders=placeholders,
        )

    async def async_step_parental_new_rule(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Create the block rule on the firewall.

        Drop, from the chosen zone to the chosen zone, first of all rules,
        switched off (SophosClient.create_block_rule). It becomes the picked
        block rule and is saved at once; the children follow on the next
        visit. Refused before anything is created while it would leave a
        blocked child of the old rule without a switch (parental.stranded),
        and when the firewall already has a rule with this name: that is the
        user's own, or one made with 1.5.0rc1 and not saved, which can be
        picked instead (#193 review).
        """
        if self.config_entry.state is not ConfigEntryState.LOADED:
            return await self._parental_unreadable(user_input, "parental_new_rule")
        if (page := await self._async_needs_rights(WriteFunction.RULES)) is not None:
            return page
        if user_input == {}:  # Submit on the "could not be read" page
            return await self.async_step_init()
        client: SophosClient = self.config_entry.runtime_data.xml.client
        errors: dict[str, str] = {}
        placeholders = {"error": "", "area": "", "name": "", "names": ""}
        if user_input is not None:
            name = str(user_input[CONF_NAME]).strip()
            saved = self.config_entry.options
            try:
                rules = await client.get_firewall_rules()
                if name in rules:
                    errors["base"] = "parental_name_taken"
                    placeholders["name"] = name
                elif left := stranded(
                    rules, saved.get(CONF_PARENTAL_RULE), saved.get(CONF_PARENTAL_DEVICES, ()),
                    name, self._options.get(CONF_PARENTAL_DEVICES, ()),
                ):
                    errors["base"] = "parental_still_blocked"
                    placeholders["names"] = ", ".join(left)
                if not errors and (left := self._allowed_for_a_while(
                    saved.get(CONF_PARENTAL_RULE), name,
                    list(self._options.get(CONF_PARENTAL_DEVICES, ())),
                )):
                    errors["base"] = "parental_timer_running"
                    placeholders["names"] = ", ".join(left)
                if not errors:
                    await client.create_block_rule(
                        name, user_input["source_zone"], user_input["destination_zone"]
                    )
            except SophosError as err:
                errors["base"] = await _async_create_error(
                    self.hass, self.config_entry, err, placeholders
                )
            if not errors:
                return await self._async_save_created(**{
                    CONF_PARENTAL_RULE: name,
                    CONF_POLL_XML_FW_RULES: True, CONF_POLL_XML_MAC_HOSTS: True,
                })
        try:
            zones = await client.get_zone_names()
        except SophosError as err:
            _LOGGER.debug("Parental control: could not read the zones: %s", err)
            return await self._parental_unreadable(user_input, "parental_new_rule")
        defaults = user_input or {}
        schema: dict[vol.Marker, Any] = {
            vol.Required(CONF_NAME, default=defaults.get(CONF_NAME, PARENTAL_RULE_NAME)):
                TextSelector(),
        }
        for key, wanted in (("source_zone", "LAN"), ("destination_zone", "WAN")):
            default = defaults.get(key) or (wanted if wanted in zones else (zones or [""])[0])
            schema[vol.Required(key, default=default)] = SelectSelector(SelectSelectorConfig(
                options=zones, mode=SelectSelectorMode.DROPDOWN,
            ))
        return self.async_show_form(
            step_id="parental_new_rule", data_schema=vol.Schema(schema),
            errors=errors, description_placeholders=placeholders,
        )

    async def async_step_parental_new_list(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Create a MAC list for one child.

        The addresses come from the devices Home Assistant knows a MAC address
        of (FRITZ!Box, UniFi, ESPHome …) and from addresses typed in. The new
        list is saved at once and gets an "Internet access" switch.
        """
        if self.config_entry.state is not ConfigEntryState.LOADED:
            return await self._parental_unreadable(user_input, "parental_new_list")
        # Without the rules the list would be made, but get no switch.
        if (page := await self._async_needs_rights(
            WriteFunction.RULES, WriteFunction.OBJECTS
        )) is not None:
            return page
        if user_input == {}:  # Submit on the "could not be read" page
            return await self.async_step_init()
        known = _known_macs(self.hass, self.config_entry)
        errors: dict[str, str] = {}
        placeholders = {"error": "", "area": "", "mac": "", "name": "", "names": ""}
        if user_input is not None:
            name = str(user_input[CONF_NAME]).strip()
            macs = [mac for mac in user_input.get("devices", ()) if mac in known]
            for typed in _split_macs(user_input.get("other_macs", "")):
                if (mac := _normal_mac(typed)) is None:
                    errors["other_macs"] = "parental_bad_mac"
                    placeholders["mac"] = typed
                    break
                macs.append(mac)
            macs = list(dict.fromkeys(macs))
            if not errors and not macs:
                errors["base"] = "parental_list_empty"
            if not errors:
                client: SophosClient = self.config_entry.runtime_data.xml.client
                try:
                    hosts = dict(await client.get_mac_hosts())
                    taken = name in hosts
                    # A chosen single device that is also in the new list
                    # would get two switches that can disagree (#185 review).
                    hosts[name] = MacHost(name=name, description=None, is_list=True, macs=tuple(macs))
                    chosen = [*self._options.get(CONF_PARENTAL_DEVICES, ()), name]
                    if taken:
                        errors["base"] = "parental_list_name_taken"
                        placeholders["name"] = name
                    elif clash := overlaps(hosts, chosen):
                        errors["base"] = "parental_overlap"
                        placeholders["names"] = ", ".join(clash)
                    else:
                        await client.create_mac_list(name, macs)
                except SophosError as err:
                    # 502: the name is taken, here by an IP host, which shares
                    # its names with the MAC hosts (field data, #52).
                    if isinstance(err, SophosWriteError) and err.code == "502":
                        errors["base"] = "parental_list_name_taken"
                        placeholders["name"] = name
                    else:
                        errors["base"] = await _async_create_error(
                    self.hass, self.config_entry, err, placeholders
                )
                if not errors:
                    devices = list(self._options.get(CONF_PARENTAL_DEVICES, ()))
                    return await self._async_save_created(**{
                        CONF_PARENTAL_DEVICES: [*devices, name],
                        CONF_POLL_XML_MAC_HOSTS: True,
                    })
        defaults = user_input or {}
        schema = {
            vol.Required(CONF_NAME, default=defaults.get(CONF_NAME, "")): TextSelector(),
            vol.Optional("devices", default=list(defaults.get("devices", ()))):
                SelectSelector(SelectSelectorConfig(
                    options=[
                        SelectOptionDict(value=mac, label=label)
                        for mac, label in sorted(known.items(), key=lambda i: i[1].casefold())
                    ],
                    multiple=True, mode=SelectSelectorMode.DROPDOWN,
                )),
            vol.Optional("other_macs", default=defaults.get("other_macs", "")): TextSelector(),
        }
        return self.async_show_form(
            step_id="parental_new_list", data_schema=vol.Schema(schema),
            errors=errors, description_placeholders=placeholders,
        )

    async def _parental_unreadable(
        self, user_input: dict[str, Any] | None, step_id: str
    ) -> ConfigFlowResult:
        """The page when the firewall can't be read; Submit returns to the menu."""
        if user_input is not None:
            return await self.async_step_init()
        return self.async_show_form(
            step_id=step_id, data_schema=vol.Schema({}),
            errors={"base": "parental_cannot_read"},
            description_placeholders={"error": "", "area": "", "mac": "", "name": "", "names": ""},
        )

    def _allowed_for_a_while(
        self, old_rule: str | None, new_rule: str, new_devices: list[str]
    ) -> list[str]:
        """Children "allowed for a while" who would lose their switch.

        The timer goes with the switch, so the block would never come back
        (#192 review, finding 6). A pause is covered by ``stranded``: a
        paused child is blocked.
        """
        if self.config_entry.state is not ConfigEntryState.LOADED:
            return []
        keep = set(new_devices) if new_rule == old_rule else set()
        return sorted(
            name
            for name, switch in self.config_entry.runtime_data.internet_access.items()
            if (timed := switch.timed) is not None and not timed.revert_to and name not in keep
        )

    async def _read_parental_objects(
        self,
    ) -> tuple[dict[str, FirewallRule], dict[str, MacHost]] | None:
        """Firewall rules and MAC hosts, read now; None if the entry is not running."""
        if self.config_entry.state is not ConfigEntryState.LOADED:
            return None
        client: SophosClient = self.config_entry.runtime_data.xml.client
        return await client.get_firewall_rules(), await client.get_mac_hosts()

    async def _allowed_user_candidates(self) -> dict[str, str]:
        """User ID to name of everyone "Also allowed for" can list, sorted by name."""
        users = [
            user for user in await self.hass.auth.async_get_users()
            if user.is_active and not user.system_generated and not user.is_admin
        ]
        users.sort(key=lambda user: ((user.name or "").casefold(), user.id))
        return {user.id: user.name or user.id for user in users}

    async def async_step_data(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The data sources by topic and the intervals."""
        options = self._options
        shown: Mapping[str, Any] = options
        errors: dict[str, str] = {}
        placeholders: dict[str, str] | None = None
        opened: list[str] = []
        if user_input is not None:
            flat = _flatten(user_input)
            placeholders = _interval_out_of_range(flat)
            held: tuple[str, list[str]] | None = None
            if not flat.get(CONF_POLL_XML_NAT, options.get(CONF_POLL_XML_NAT, DEFAULT_POLL_XML_NAT)) and (
                timed := self._open_for_a_while(None)
            ):
                held = "port_forward_timer_running", timed
            elif not all(flat.get(key, options.get(key, default)) for key, default in (
                (CONF_POLL_XML_FW_RULES, DEFAULT_POLL_XML_FW_RULES),
                (CONF_POLL_XML_MAC_HOSTS, DEFAULT_POLL_XML_MAC_HOSTS),
            )):
                held = children_in_the_way(self.config_entry)
            if placeholders is None and held is None:
                # SNMP sources hidden while SNMP is off keep their stored values.
                return await self._update(flat)
            if placeholders is None and held is not None:
                # Without the source the switches go, with their timers (#287
                # review), as for Allow changes.
                errors["base"] = held[0]
                placeholders = {"names": ", ".join(held[1])}
            else:
                errors["base"] = "interval_out_of_range"
            shown = {**options, **flat}  # keep what was typed
            # What was refused is in one of the changed sections.
            opened = [
                key for key, value in flat.items()
                if value != options.get(key, _DATA_DEFAULTS[key])
            ]
        return self.async_show_form(
            step_id="data",
            data_schema=vol.Schema(
                _data_sections(
                    bool(options.get(CONF_SNMP_ENABLED, False)),
                    lambda key, default: shown.get(key, default),
                    opened=opened,
                )
            ),
            errors=errors,
            description_placeholders=placeholders,
        )

    async def async_step_syslog(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Change syslog on the firewall too, or only here."""
        return self._show_server_menu("syslog")

    def _show_server_menu(self, kind: str) -> ConfigFlowResult:
        entry = self.hass.config_entries.async_get_entry(self._config_entry_id)
        off = [f"{kind}_off"] if entry is not None and own_server(entry, kind) else []
        options = self._options
        renew = ["syslog_replace"] if (
            kind == "syslog" and options.get(CONF_SYSLOG_TRANSPORT) == SYSLOG_TLS
            and (options.get(CONF_SYSLOG_TLS) or {}).get(OWN)
        ) else []
        return self.async_show_menu(
            step_id=kind, menu_options=[f"{kind}_firewall", *renew, *off, f"{kind}_here", "back"]
        )

    async def async_step_netflow(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """As for syslog."""
        return self._show_server_menu("netflow")

    async def async_step_syslog_firewall(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        return await self._async_go_on_in_reconfigure(TICK_SYSLOG)

    async def async_step_netflow_firewall(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        return await self._async_go_on_in_reconfigure(TICK_NETFLOW)

    async def async_step_syslog_off(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        return await self._async_go_on_in_reconfigure(SYSLOG_OFF)

    async def async_step_netflow_off(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        return await self._async_go_on_in_reconfigure(NETFLOW_OFF)

    async def _async_go_on_in_reconfigure(self, tick: str) -> ConfigFlowResult:
        """Go on in *Reconfigure*; ask first if that saves other changes.

        Cancelling there does not take them back, so it must not come as a
        surprise (independent usability review).
        """
        self._tick = tick
        if self.hass.config_entries.async_get_entry(self._config_entry_id) is None:
            return self.async_abort(reason="entry_removed")  # deleted while the dialog was open
        if not hasattr(config_entries, "FlowType"):
            return await self.async_step_use_reconfigure()
        if self._changed():
            return await self.async_step_save_first()
        return await self.async_step_save_and_go_on()

    async def async_step_save_first(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Name the pages that would be saved."""
        return self.async_show_menu(
            step_id="save_first", menu_options=["save_and_go_on", "back"],
            description_placeholders={"pages": await self._async_changed_pages()},
        )

    async def async_step_save_and_go_on(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Save, and go on in the same dialog with the pages of *Reconfigure*.

        Only an administrator may change these settings on the firewall, and
        those pages ask for one, show what will be written and take it back
        if it fails. They belong to a config flow; Home Assistant's dialog
        moves on to the flow a result names in ``next_flow``. Its helpers set
        that only for config flows, its options API hands it on as it is
        (config_entries.py, OptionsFlowManager.async_finish_flow; tried in the
        demo, HA 2026.10). An older Home Assistant without it gets a page
        that names the way. So does one whose pages don't start: aborting here
        would lose what was changed on the other pages.
        """
        try:
            entry_id = self.config_entry.entry_id
        except UnknownEntry:  # deleted on the page before
            return self.async_abort(reason="entry_removed")
        flow = await self.hass.config_entries.flow.async_init(
            DOMAIN,
            context={"source": SOURCE_RECONFIGURE, "entry_id": entry_id},
            data={CONF_TICK: self._tick, CONF_MISSING: list(self._missing)},
        )
        if flow["type"] is FlowResultType.ABORT:
            return await self.async_step_use_reconfigure()
        result = await self.async_step_save()
        cast(dict[str, Any], result)["next_flow"] = ("config_flow", flow["flow_id"])
        return result

    async def async_step_use_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Where to change it, then back to the menu, which still has the changes."""
        if user_input is not None:
            return await self.async_step_init()
        if self._tick in (SYSLOG_OFF, NETFLOW_OFF):
            step = self._tick
        else:
            step = "new_account" if own_account(self.config_entry) is None else "change_account"
        # In the language of the installation, like the titles in the menu.
        texts = await async_get_translations(
            self.hass, self.hass.config.language, "config", {DOMAIN}
        )
        key = f"component.{DOMAIN}.config.step.reconfigure.menu_options.{step}"
        return self.async_show_form(
            step_id="use_reconfigure", data_schema=vol.Schema({}),
            description_placeholders={"entry": texts.get(key, step)},
        )

    async def async_step_syslog_here(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Receive the firewall's syslog or not (#125).

        When it is switched on, the port is opened for a moment as a test;
        over TLS on the next page, where the certificate is made.
        """
        shown: Mapping[str, Any] = self._options
        host = str(self.config_entry.data[CONF_HOST])
        errors: dict[str, str] = {}
        if user_input is not None:
            user_input = _flatten(user_input)
            settings = {
                CONF_SYSLOG_ENABLED: user_input[CONF_SYSLOG_ENABLED],
                CONF_SYSLOG_PORT: int(user_input[CONF_SYSLOG_PORT]),
                CONF_SYSLOG_SOURCE: (user_input.get(CONF_SYSLOG_SOURCE) or "").strip(),
                CONF_SYSLOG_TRANSPORT: user_input[CONF_SYSLOG_TRANSPORT],
            }
            if settings[CONF_SYSLOG_ENABLED]:
                if (
                    settings[CONF_SYSLOG_TRANSPORT] == SYSLOG_UDP
                    and shown.get(CONF_NETFLOW_ENABLED, False)
                    and settings[CONF_SYSLOG_PORT] == shown[CONF_NETFLOW_PORT]
                ):
                    errors[CONF_SYSLOG_PORT] = "port_used_twice"
                elif settings[CONF_SYSLOG_TRANSPORT] == SYSLOG_TLS:
                    self._syslog = settings
                    return await self.async_step_syslog_tls()
                else:
                    errors = await async_test_port(
                        self.hass, self.config_entry, settings[CONF_SYSLOG_PORT],
                        settings[CONF_SYSLOG_SOURCE] or await async_source(self.hass, host),
                    )
            if not errors:
                return await self._update(settings)
            shown = settings
        port = NumberSelectorConfig(min=1, max=65535, step=1, mode=NumberSelectorMode.BOX)
        return self.async_show_form(
            step_id="syslog_here",
            data_schema=vol.Schema({
                vol.Required(
                    CONF_SYSLOG_ENABLED, default=shown.get(CONF_SYSLOG_ENABLED, False)
                ): bool,
                vol.Required(
                    CONF_SYSLOG_TRANSPORT, default=shown.get(CONF_SYSLOG_TRANSPORT, SYSLOG_UDP)
                ): SelectSelector(SelectSelectorConfig(
                    options=[SYSLOG_UDP, SYSLOG_TLS], translation_key="syslog_transport",
                    mode=SelectSelectorMode.LIST,
                )),
                vol.Required(
                    CONF_SYSLOG_PORT, default=shown.get(CONF_SYSLOG_PORT, DEFAULT_SYSLOG_PORT)
                ): NumberSelector(port),
                **_sender(CONF_SYSLOG_SOURCE, shown.get(CONF_SYSLOG_SOURCE, "")),
            }),
            errors=_on_page(errors, CONF_SYSLOG_SOURCE),
            description_placeholders={"host": host},
        )

    async def async_step_netflow_here(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Receive the firewall's NetFlow or not (#125)."""
        shown: Mapping[str, Any] = self._options
        host = str(self.config_entry.data[CONF_HOST])
        errors: dict[str, str] = {}
        if user_input is not None:
            user_input = _flatten(user_input)
            settings = {
                CONF_NETFLOW_ENABLED: user_input[CONF_NETFLOW_ENABLED],
                CONF_NETFLOW_PORT: int(user_input[CONF_NETFLOW_PORT]),
                CONF_NETFLOW_SOURCE: (user_input.get(CONF_NETFLOW_SOURCE) or "").strip(),
            }
            if settings[CONF_NETFLOW_ENABLED]:
                if (
                    shown.get(CONF_SYSLOG_ENABLED, False)
                    and shown.get(CONF_SYSLOG_TRANSPORT, SYSLOG_UDP) == SYSLOG_UDP
                    and settings[CONF_NETFLOW_PORT] == shown[CONF_SYSLOG_PORT]
                ):
                    errors[CONF_NETFLOW_PORT] = "port_used_twice"
                else:
                    errors = await async_test_netflow_port(
                        self.config_entry, settings[CONF_NETFLOW_PORT],
                        settings[CONF_NETFLOW_SOURCE] or await async_source(self.hass, host),
                    )
            if not errors:
                return await self._update(settings)
            shown = settings
        port = NumberSelectorConfig(min=1, max=65535, step=1, mode=NumberSelectorMode.BOX)
        return self.async_show_form(
            step_id="netflow_here",
            data_schema=vol.Schema({
                vol.Required(
                    CONF_NETFLOW_ENABLED, default=shown.get(CONF_NETFLOW_ENABLED, False)
                ): bool,
                vol.Required(
                    CONF_NETFLOW_PORT, default=shown.get(CONF_NETFLOW_PORT, DEFAULT_NETFLOW_PORT)
                ): NumberSelector(port),
                **_sender(CONF_NETFLOW_SOURCE, shown.get(CONF_NETFLOW_SOURCE, "")),
            }),
            errors=_on_page(errors, CONF_NETFLOW_SOURCE),
            description_placeholders={"host": host},
        )

    async def async_step_syslog_tls(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The address the firewall sends to: it has to be in the certificate."""
        host = str(self.config_entry.data[CONF_HOST])
        stored = self._options.get(CONF_SYSLOG_TLS)
        errors: dict[str, str] = {}
        if user_input is None:
            shown = stored[ADDRESS] if stored else await self.hass.async_add_executor_job(
                own_ipv4, host, self.config_entry.data[CONF_PORT]
            )
        else:
            shown = user_input["address"].strip()
            try:
                address = str(ipaddress.IPv4Address(shown))
            except ValueError:
                errors["address"] = "syslog_tls_address"
            else:
                wanted = user_input[CERTIFICATE_FROM]
                keeps = wanted == CERTIFICATE_KEPT and own_for(stored, address)
                if wanted != CERTIFICATE_MADE and not keeps:
                    self._certificate_address = address
                    return await self.async_step_own_certificate()
                if not keeps and not usable_for(stored, address):
                    stored = await self.hass.async_add_executor_job(make_certificate, address)
                assert stored is not None
                errors = await self._async_test_tls(stored)
                if not errors:
                    self._syslog[CONF_SYSLOG_TLS] = stored
                    return await self.async_step_syslog_ca()
        return self.async_show_form(
            step_id="syslog_tls",
            data_schema=self.add_suggested_values_to_schema(vol.Schema({
                vol.Required("address", default=shown or ""): str,
                **certificate_field(stored or {}),
            }), user_input),
            errors=errors,
        )

    async def _async_test_tls(self, certificate: Mapping[str, Any]) -> dict[str, str]:
        """Open the port with it. Its fields are on an earlier page, so an
        error is one of the page."""
        host = str(self.config_entry.data[CONF_HOST])
        found = await async_test_port(
            self.hass, self.config_entry, self._syslog[CONF_SYSLOG_PORT],
            self._syslog[CONF_SYSLOG_SOURCE] or await async_source(self.hass, host),
            certificate,
        )
        return {"base": error for error in found.values()}

    async def async_step_syslog_replace(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """New files for the user's own certificate, from the same CA: nothing
        changes on the firewall."""
        errors: dict[str, str] = {}
        stored = self._options[CONF_SYSLOG_TLS]
        if user_input is not None:
            try:
                own = await self._uploads.async_certificate(
                    self.hass, user_input, stored[ADDRESS]
                )
                if own[AUTHORITY] == stored[AUTHORITY]:
                    return await self._update({CONF_SYSLOG_TLS: own})
                # The firewall does not know it: that is "Set up".
                errors[FILE_AUTHORITY] = "own_certificate_new_authority"
            except OwnCertificateError as err:
                errors[err.field] = err.key
        return self._show_own_certificate("syslog_replace", stored[ADDRESS], errors, user_input)

    def _show_own_certificate(
        self, step_id: str, address: str, errors: dict[str, str],
        sent: Mapping[str, Any] | None,
    ) -> ConfigFlowResult:
        return self.async_show_form(
            step_id=step_id, data_schema=page_schema(sent or {}, errors), errors=errors,
            description_placeholders={"address": address},
        )

    async def async_step_own_certificate(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The files of a certificate the user has made."""
        errors: dict[str, str] = {}
        address = self._certificate_address
        if user_input is not None:
            try:
                own = await self._uploads.async_certificate(self.hass, user_input, address)
            except OwnCertificateError as err:
                errors[err.field] = err.key
            else:
                errors = await self._async_test_tls(own)
                if not errors:
                    self._syslog[CONF_SYSLOG_TLS] = own
                    return await self.async_step_syslog_ca_own()
        return self._show_own_certificate("own_certificate", address, errors, user_input)

    async def async_step_syslog_ca(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The CA to import on the firewall, and what to enter there."""
        if user_input is None and self._syslog[CONF_SYSLOG_TLS].get(OWN):
            return await self.async_step_syslog_ca_own()
        if user_input is not None:
            return await self._update(self._syslog)
        tls = self._syslog[CONF_SYSLOG_TLS]
        return self.async_show_form(
            step_id="syslog_ca", data_schema=vol.Schema({}),
            description_placeholders={
                "address": tls[ADDRESS], "port": str(self._syslog[CONF_SYSLOG_PORT]),
                "certificate": tls[AUTHORITY].strip(),
            },
        )

    async def async_step_syslog_ca_own(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The same with the user's own CA: they have the file."""
        if user_input is not None:
            return await self._update(self._syslog)
        return self.async_show_form(
            step_id="syslog_ca_own", data_schema=vol.Schema({}),
            description_placeholders={
                "address": self._syslog[CONF_SYSLOG_TLS][ADDRESS],
                "port": str(self._syslog[CONF_SYSLOG_PORT]),
            },
        )

    async def _update(self, changes: Mapping[str, Any]) -> ConfigFlowResult:
        """Keep the changes in the flow and return to the menu."""
        self._keep(changes)
        return await self.async_step_init()

    def _keep(self, changes: Mapping[str, Any]) -> None:
        """The changes with all other options; a page submitted as it was
        shown leaves nothing to save."""
        self._working = {**self._options, **changes}
        if not self._changed():
            self._working = dict(self._before)

    async def async_step_snmp_v2c(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The SNMPv2c community; tested when SNMP or the community changed."""
        options = self._options
        errors: dict[str, str] = {}
        if user_input is not None:
            settings = {CONF_SNMP_PROTOCOL: SNMP_V2C, **user_input}
            errors = await self._test_if_changed(settings)
            if not errors:
                return await self._save(settings)
        stored = options if options.get(CONF_SNMP_PROTOCOL, SNMP_V2C) == SNMP_V2C else {}
        return self.async_show_form(
            step_id="snmp_v2c",
            data_schema=self.add_suggested_values_to_schema(
                _snmp_v2c_schema(lambda key, default: stored.get(key, default)), user_input
            ),
            errors=errors,
        )

    async def async_step_snmp_v3(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The SNMPv3 user; empty passwords keep the stored ones."""
        options = self._options
        stored = options if options.get(CONF_SNMP_PROTOCOL) == SNMP_V3 else {}
        errors: dict[str, str] = {}
        if user_input is not None:
            settings, errors = _snmp_v3_settings(user_input, options)
            if not errors:
                errors = await self._test_if_changed(settings)
            if not errors:
                return await self._save(settings)
        return self.async_show_form(
            step_id="snmp_v3",
            data_schema=self.add_suggested_values_to_schema(
                _snmp_v3_schema(
                    lambda key, default: stored.get(key, default),
                    keys_stored=bool(stored.get(CONF_SNMP_V3_AUTH_KEY)),
                ),
                user_input,  # only what was typed; stored keys never go back out
            ),
            errors=errors,
        )

    async def _test_if_changed(self, settings: Mapping[str, Any]) -> dict[str, str]:
        """Test the SNMP settings unless they are the ones already in use
        (or already tested in this flow)."""
        options = self._options
        in_use = {CONF_SNMP_PROTOCOL: options.get(CONF_SNMP_PROTOCOL, SNMP_V2C)}
        in_use.update({k: options.get(k) for k in settings if k != CONF_SNMP_PROTOCOL})
        if options.get(CONF_SNMP_ENABLED) and dict(settings) == in_use:
            return {}
        return await async_test_snmp_connection(
            self.hass, self.config_entry.data[CONF_HOST], settings
        )

    async def _save(self, settings: Mapping[str, Any]) -> ConfigFlowResult:
        """SNMP on with these credentials; the other version's are dropped."""
        options = _with_snmp_settings(self._options, settings)
        self._working = {**options, CONF_SNMP_ENABLED: True}
        return await self.async_step_init()


#: Name proposed for the block rule the integration creates.
PARENTAL_RULE_NAME = "Home Assistant parental control"


def _normal_mac(text: str) -> str | None:
    """A MAC address as SFOS stores it (uppercase with colons, #49), or None."""
    digits = "".join(ch for ch in text if ch not in ":-. ").upper()
    if len(digits) != 12 or any(ch not in "0123456789ABCDEF" for ch in digits):
        return None
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


async def _async_create_error(
    hass: HomeAssistant, entry: ConfigEntry, err: SophosError, placeholders: dict[str, str]
) -> str:
    """Error key for an object the firewall refused to create; fills its placeholders."""
    if isinstance(err, SophosWriteError) and err.area is not None:
        key, placeholders["area"] = await async_not_allowed(
            hass, entry, "parental_create_not_allowed", err.area
        )
        return key
    placeholders["error"] = str(err)
    return "parental_create_failed"


def _split_macs(text: str) -> list[str]:
    """Addresses typed into one field, separated by commas, semicolons or spaces."""
    return [part for part in text.replace(";", ",").replace(" ", ",").split(",") if part]


def _known_macs(hass: HomeAssistant, entry: ConfigEntry) -> dict[str, str]:
    """MAC address (as SFOS stores it) to a label for the device that has it.

    "Name (MAC address)", with the name another integration gave the device
    before that of our own MAC host device, as in mac_hosts._device_names.
    If the address is a MAC host on the firewall under another name, that
    name follows: "Name (MAC host name, MAC address)". Since HA 2026.8 the
    two are separate devices, and only the first one found was listed, so a
    device could be missing under the name the user looks for (#150).
    """
    names: dict[str, tuple[bool, str]] = {}  # MAC -> (is own device, name)
    hosts: dict[str, str] = {}
    for device in all_devices(hass):
        if not (name := device.name_by_user or device.name):
            continue
        host = mac_host_name(entry, device)
        for kind, value in device.connections:
            if kind != dr.CONNECTION_NETWORK_MAC or (mac := _normal_mac(value)) is None:
                continue
            if host is not None:
                hosts.setdefault(mac, host)
            if mac not in names or (names[mac][0] and host is None):
                names[mac] = (host is not None, name)
    known: dict[str, str] = {}
    for mac, (_, name) in names.items():
        host = hosts.get(mac)
        other = f"{host}, " if host and host.casefold() != name.casefold() else ""
        known[mac] = f"{name} ({other}{mac})"
    return known
