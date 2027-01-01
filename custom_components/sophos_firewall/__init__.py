"""Sophos Firewall integration for Home Assistant.

Setup
-----
1. The XML API client uses a dedicated aiohttp session that never reuses a
   connection (see session.py), closed on a failed or cancelled setup and
   when Home Assistant stops. On unload it closes once a write still running
   is done: the entry's request slot outlives a reload, and the reloaded
   client waits for it, so the firewall still gets one request at a time
   (#143).
2. Setup waits for one XML request only — the admin settings: it proves
   connectivity, credentials and API access and yields the hostname the
   entity IDs of a new install are built from. On failure setup is retried
   (ConfigEntryNotReady), or the reauth flow starts on rejected credentials
   (ConfigEntryAuthFailed). The firewall answers one request after another,
   ~5 s each; waiting for all of them took 34 s on a real firewall. The
   other endpoints are fetched in the background right after.
3. SNMP is optional. Its coordinator refreshes in the background, so an
   unreachable SNMP agent neither delays nor blocks setup; SNMP entities
   report unavailable until the agent answers.
4. The device registry entry is created before the platforms, and kept up to
   date from both coordinators (hostname, model, firmware, serial).
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import aiohttp
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import (
    CONF_HOST,
    CONF_PASSWORD,
    CONF_PORT,
    CONF_USERNAME,
    EVENT_HOMEASSISTANT_CLOSE,
)
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryNotReady
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.typing import ConfigType
from homeassistant.util.hass_dict import HassKey

from .const import (
    CONF_ACCOUNT,
    CONF_FIREWALL_NAME,
    CONF_CERTIFICATE_SHA256,
    CONF_SETUP_SECRETS,
    CONF_SNMP_ENABLED,
    CONF_VERIFY_SSL,
    CONFIG_ENTRY_VERSION,
    DEFAULT_PORT,
    DOMAIN,
    EP_ADMIN,
    XML_SESSION_CLOSE_WAIT,
    MANUFACTURER,
    OBSOLETE_KEYS,
    PLATFORMS,
)
from . import certificate
from . import session as xml_session
from .connection_check import async_forget, async_watch_version
from .coordinator import SophosSnmpCoordinator, SophosXmlCoordinator
from .issues import (
    ISSUE_CERTIFICATE_PINNED,
    ISSUE_FULL_ADMIN,
    ISSUE_SNMP_UNREACHABLE,
    async_clear_all_issues,
    async_clear_issue,
    async_raise_issue,
    async_restore_issue,
)
from .licenses import async_check_licenses
from .mac_hosts import device_removable
from .request_slot import SLOTS, request_slot
from .services import async_setup_services
from .snmp_client import SNMPClient as SNMPClient  # re-exported for tests
from .snmp_client import snmp_client_from_options
from .rights import own_account
from .setup_journal import (
    async_forget_entry,
    LEFT_OLD,
    account_objects,
    async_raise_leftovers,
    async_report_left,
)
from .sophos_client import SophosClient, SophosConnectionError, SophosError, url_host
from .netflow_receiver import NetflowReceiver, async_start_netflow
from .syslog_receiver import SyslogReceiver, async_start_syslog
from .unfinished import Switches, async_removed, async_unloaded

if TYPE_CHECKING:
    from .switch import (
        InternetAccessWriter,
        SophosInternetAccessSwitch,
        SophosPortForwardSwitch,
    )

_LOGGER = logging.getLogger(__name__)

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

#: Entries whose state is watched to clear their repair issues when disabled.
_WATCHED: HassKey[set[str]] = HassKey(f"{DOMAIN}_watched_entries")


@dataclass(slots=True)
class SophosRuntimeData:
    """Objects owned by one config entry."""

    xml: SophosXmlCoordinator
    snmp: SophosSnmpCoordinator | None
    #: data and options the entry was set up with (see _async_update_listener)
    settings: tuple[dict[str, Any], dict[str, Any]] | None = None
    device_snapshot: tuple[object, ...] | None = None
    #: "Internet access" switches by MAC host name, for the pause button,
    #: the select and the set_internet_access action (R19)
    internet_access: dict[str, SophosInternetAccessSwitch] = field(default_factory=dict)
    #: receives the firewall's syslog, if switched on and the port is free (#125)
    syslog: SyslogReceiver | None = None
    #: the same for its NetFlow
    netflow: NetflowReceiver | None = None
    #: port-forward switches by server, for their select, the "Closes at"
    #: sensor and the set_port_forward action (#67)
    port_forwards: dict[str, SophosPortForwardSwitch] = field(default_factory=dict)
    #: the writer the "Internet access" switches share, by block rule (#268)
    access_writers: dict[str, InternetAccessWriter] = field(default_factory=dict)


type SophosConfigEntry = ConfigEntry[SophosRuntimeData]


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Register the integration's actions (block/unblock site or device)."""
    async_setup_services(hass)
    await async_raise_leftovers(hass)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: SophosConfigEntry) -> bool:
    """Set up Sophos Firewall from a config entry."""
    started = time.monotonic()
    _async_clear_issues_when_disabled(hass, entry)
    if secrets := entry.data.get(CONF_SETUP_SECRETS):
        hass.config_entries.async_update_entry(
            entry, data={k: v for k, v in entry.data.items() if k != CONF_SETUP_SECRETS},
            options={**entry.options, **secrets},
        )
    host: str = entry.data[CONF_HOST]
    await _async_pin_first_certificate(hass, entry)
    session = xml_session.create_xml_session(
        entry.data.get(CONF_VERIFY_SSL, False),
        fingerprint=entry.data.get(CONF_CERTIFICATE_SHA256),
    )
    slot = request_slot(hass, entry)

    @callback
    def _close_session_when_free() -> None:
        hass.async_create_background_task(
            _async_close_when_free(session, slot, host), f"{DOMAIN} close session {host}"
        )

    entry.async_on_unload(_close_session_when_free)

    async def _close_session(_: Event) -> None:
        # Stopping Home Assistant does not unload config entries.
        await session.close()

    entry.async_on_unload(hass.bus.async_listen(EVENT_HOMEASSISTANT_CLOSE, _close_session))
    client = SophosClient(
        session,
        host=host,
        port=entry.data.get(CONF_PORT, DEFAULT_PORT),
        username=entry.data[CONF_USERNAME],
        password=entry.data[CONF_PASSWORD],
        slot=slot,
    )
    _migrate_unique_ids(hass, entry)
    _remove_backup_button(hass, entry)
    xml = SophosXmlCoordinator(hass, entry, client)
    try:
        await xml.async_first_refresh_of(EP_ADMIN)
    except BaseException:  # also a setup cancelled because Home Assistant stops
        await session.close()  # setup is retried with a new session
        raise
    xml_done = time.monotonic()

    snmp: SophosSnmpCoordinator | None = None
    if entry.options.get(CONF_SNMP_ENABLED, False):
        snmp_client = snmp_client_from_options(host, entry.options)
        try:
            await snmp_client.preload(hass)
        except Exception:  # SNMP is optional — never let it break setup
            _LOGGER.exception("SNMP could not be initialised for %s; continuing without SNMP", host)
        else:
            # The engine's UDP transport and timer must go with the entry,
            # also when a later setup step fails.
            entry.async_on_unload(snmp_client.close)
            snmp = SophosSnmpCoordinator(hass, entry, snmp_client)
    snmp_done = time.monotonic()

    if snmp is None:  # SNMP switched off (or not usable): its issues no longer apply
        async_clear_issue(hass, entry, ISSUE_SNMP_UNREACHABLE)
        async_check_licenses(hass, entry, None)
    entry.runtime_data = SophosRuntimeData(xml=xml, snmp=snmp, settings=_settings(entry))
    entry.runtime_data.syslog = await async_start_syslog(hass, entry)
    entry.runtime_data.netflow = await async_start_netflow(hass, entry)

    # Before the first refreshes: they tell the version.
    await async_watch_version(hass, entry)
    _async_update_device(hass, entry)
    entry.async_on_unload(xml.async_add_listener(lambda: _async_update_device(hass, entry)))
    entry.async_create_background_task(
        hass, _async_first_reads(hass, entry, xml), f"{DOMAIN} XML initial refresh {host}"
    )
    if snmp is not None:
        entry.async_on_unload(
            snmp.async_add_listener(lambda: _async_update_device(hass, entry))
        )
        entry.async_on_unload(
            snmp.async_add_listener(lambda: async_check_licenses(hass, entry, snmp))
        )
        entry.async_create_background_task(
            hass, snmp.async_refresh(), f"{DOMAIN} SNMP first refresh {host}"
        )

    entry.async_on_unload(entry.add_update_listener(_async_update_listener))
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    # Its switches and their timers run again.
    await async_forget_entry(hass, entry.entry_id)
    done = time.monotonic()
    _LOGGER.debug(
        "Setup of %s took %.2f s: XML admin settings %.2f s, SNMP preload %.2f s, "
        "platforms %.2f s",
        host, done - started, xml_done - started, snmp_done - xml_done, done - snmp_done,
    )
    return True


async def _async_first_reads(
    hass: HomeAssistant, entry: SophosConfigEntry, xml: SophosXmlCoordinator
) -> None:
    """Fill the entities, then look whether the login may do far too much.

    A full administrator's password in Home Assistant opens the whole
    firewall. The notice says how to get an account with only the needed
    rights (#233). Once ignored, it stays ignored. A profile made by hand that
    may read the accounts gets it too, so it doesn't speak of an administrator.

    The way it points to was tried on real firewalls: created on 22.0.3, and
    created, changed and removed on 22.0.1 MR-1 (#249).
    """
    await xml.async_refresh()
    if xml.stopped:
        return  # unloaded meanwhile: the coordinator ends a cancelled refresh normally
    full_admin = False
    if own_account(entry) is None:
        try:
            full_admin = await xml.async_ask(xml.client.may_read_accounts())
        except SophosError as err:
            _LOGGER.debug("Could not check the rights of the login: %s", err)
            return
    if full_admin:
        async_raise_issue(hass, entry, ISSUE_FULL_ADMIN)
    else:
        async_clear_issue(hass, entry, ISSUE_FULL_ADMIN)


CONNECTION_KEYS = frozenset({CONF_HOST, CONF_PORT, CONF_USERNAME, CONF_PASSWORD, CONF_VERIFY_SSL})
_V1_UNIQUE_ID = re.compile(r"^(?P<host>[^_]+)_(?P<port>\d+)_(?P<suffix>.+)$")


async def async_migrate_entry(hass: HomeAssistant, entry: SophosConfigEntry) -> bool:
    """Migrate a config entry from v1.0.x (version 1) to version 2.

    1. Entity unique_ids "{host}_{port}_{suffix}" → "{entry_id}_{suffix}".
       The entity registry entry is updated in place, so entity_ids, names,
       areas, disabled flags and the recorder history are kept. Leftovers
       from an earlier address (the old reconfigure flow orphaned them) are
       migrated too if their slot is free — restoring their customisations —
       and removed otherwise.
    2. Everything except the connection settings moves to entry.options.
    3. Settings without effect are dropped (SNMP version, zones, …).
    """
    if entry.version > CONFIG_ENTRY_VERSION:
        # Newer HA versions refuse downgrades before calling this; 2025.x does not.
        _LOGGER.error(
            "Config entry version %s is newer than this integration supports (%s) — "
            "downgrading is not possible",
            entry.version, CONFIG_ENTRY_VERSION,
        )
        return False
    if entry.version == 1:
        _migrate_unique_ids(hass, entry)
        options: dict[str, Any] = {
            key: value
            for key, value in {**entry.data, **entry.options}.items()
            if key not in CONNECTION_KEYS and key not in OBSOLETE_KEYS
        }
        data = {key: value for key, value in entry.data.items() if key in CONNECTION_KEYS}
        # v1.0.x reconfigure never updated the entry unique_id, so it can still
        # name an old address. Derive it from the current one unless another
        # entry already uses that.
        unique_id = f"{data[CONF_HOST]}:{data.get(CONF_PORT, DEFAULT_PORT)}"
        taken = hass.config_entries.async_entry_for_domain_unique_id(DOMAIN, unique_id)
        if taken is not None and taken.entry_id != entry.entry_id:
            unique_id = entry.unique_id or unique_id
        hass.config_entries.async_update_entry(
            entry,
            data=data,
            options=options,
            unique_id=unique_id,
            version=2,
            minor_version=1,
        )
        _LOGGER.info("Migrated %s to config entry version 2", entry.title)
    return True


@callback
def _remove_backup_button(hass: HomeAssistant, entry: SophosConfigEntry) -> None:
    """Remove the "Trigger backup" button of v1.0.x/v1.1.0.

    It wrote the backup schedule back with only mode and frequency: no
    source shows that this starts a backup, the documented mandatory fields
    (e-mail address, time) were missing, and without a readable schedule it
    wrote frequency "Never". The XML API documents no way to start a backup
    now, so the button is gone instead of left "unavailable".
    """
    registry = er.async_get(hass)
    # Runs after _migrate_unique_ids, so the unique_id has its v2 form.
    if entity_id := registry.async_get_entity_id(
        "button", DOMAIN, f"{entry.entry_id}_button_backup"
    ):
        _LOGGER.info("Removing %s (backup trigger no longer offered)", entity_id)
        registry.async_remove(entity_id)


def _migrate_unique_ids(hass: HomeAssistant, entry: SophosConfigEntry) -> None:
    """Convert host-based entity unique_ids of this entry (idempotent).

    Also run on every setup: Home Assistant saves the config entry within a
    second but the entity registry only minutes later during startup, so a
    hard stop in between leaves a version-2 entry with old unique_ids.
    """
    registry = er.async_get(hass)
    current = f"{entry.data.get(CONF_HOST)}_{entry.data.get(CONF_PORT, DEFAULT_PORT)}_"
    new_prefix = f"{entry.entry_id}_"
    plan: list[tuple[bool, er.RegistryEntry, str]] = []
    for reg_entry in er.async_entries_for_config_entry(registry, entry.entry_id):
        uid = reg_entry.unique_id
        if uid.startswith(new_prefix):
            continue
        if uid.startswith(current):
            plan.append((True, reg_entry, new_prefix + uid[len(current):]))
        elif match := _V1_UNIQUE_ID.match(uid):
            plan.append((False, reg_entry, new_prefix + match["suffix"]))
        else:
            # A leftover in no known format (e.g. an old host containing "_"):
            # it can never be provided again.
            _LOGGER.debug("Removing unrecognised leftover %s (%s)", reg_entry.entity_id, uid)
            registry.async_remove(reg_entry.entity_id)
    # Entities of the current address first: they win if an orphan collides.
    for is_current, reg_entry, new_uid in sorted(plan, key=lambda item: not item[0]):
        if registry.async_get_entity_id(reg_entry.domain, DOMAIN, new_uid):
            _LOGGER.debug("Removing duplicate %s (%s)", reg_entry.entity_id, reg_entry.unique_id)
            registry.async_remove(reg_entry.entity_id)
            continue
        registry.async_update_entity(reg_entry.entity_id, new_unique_id=new_uid)
        if not is_current:
            _LOGGER.info("Restored orphaned entity %s", reg_entry.entity_id)


async def async_unload_entry(hass: HomeAssistant, entry: SophosConfigEntry) -> bool:
    """Unload a config entry.

    Polling stops before the on-unload callbacks close the XML session and
    the SNMP engine, so no poll uses them closed (#133).
    """
    switches = Switches.of(entry)
    if not await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        return False
    runtime = entry.runtime_data
    await runtime.xml.async_stop_updates()
    if runtime.snmp is not None:
        await runtime.snmp.async_stop_updates()
    await async_unloaded(hass, switches)
    return True


async def async_remove_entry(hass: HomeAssistant, entry: SophosConfigEntry) -> None:
    """Delete the entry's repair issues and request slot when the entry is deleted.

    The slot is kept on every other unload, Reconfigure to another host
    included: that is usually the same firewall under another name (#143).
    """
    async_clear_all_issues(hass, entry)
    hass.data.get(_WATCHED, set()).discard(entry.entry_id)
    hass.data.get(SLOTS, {}).pop(entry.entry_id, None)
    await async_forget(hass, entry)
    await async_removed(hass, entry)
    if account := entry.data.get(CONF_ACCOUNT):
        await async_report_left(
            hass, entry.data[CONF_HOST], account_objects(account), LEFT_OLD
        )


async def _async_close_when_free(
    session: aiohttp.ClientSession, slot: asyncio.Semaphore, host: str
) -> None:
    """Close an unloaded entry's session once no write of it is running (#143).

    A switch or action write already sent runs to its end, read-back
    included, so its caller gets the real result: the firewall answers only
    after applying a change (#46). Polls were stopped before (#133), so only
    a write can hold the slot. Waits at most XML_SESSION_CLOSE_WAIT.
    """
    if session.closed:
        return
    try:
        async with asyncio.timeout(XML_SESSION_CLOSE_WAIT):
            await slot.acquire()
    except asyncio.CancelledError:
        # Home Assistant stops while the old write still runs: its close
        # listener went with the unload, so close here, or aiohttp warns
        # "Unclosed client session" (#195 review).
        await session.close()
        raise
    except TimeoutError:
        _LOGGER.info(
            "%s: a write was still running %d s after the entry was unloaded; "
            "closing its connection. The next read shows whether it arrived",
            host, XML_SESSION_CLOSE_WAIT,
        )
        await session.close()
        return
    try:
        await session.close()
    finally:
        slot.release()


async def _async_pin_first_certificate(hass: HomeAssistant, entry: SophosConfigEntry) -> None:
    """Pin the certificate of an entry set up before pinning existed (#151).

    Trust on first use: without verification, an entry from before 1.5.0
    accepted any certificate. Its first setup with this version stores the
    certificate the firewall presents now, and a one-time notice shows the
    fingerprint so the user can compare it with the firewall (agreed in #151).
    Runs before the update listener is added, so storing the pin does not
    reload the entry.
    """
    command = certificate.compare_command(
        entry.data[CONF_HOST], entry.data.get(CONF_PORT, DEFAULT_PORT)
    )
    if pinned := entry.data.get(CONF_CERTIFICATE_SHA256):
        async_restore_issue(
            hass, entry, ISSUE_CERTIFICATE_PINNED,
            fingerprint=certificate.format_fingerprint(pinned), command=command,
        )
        return
    if entry.data.get(CONF_VERIFY_SSL, False):
        return
    host = entry.data[CONF_HOST]
    try:
        fingerprint = await certificate.async_read_fingerprint(
            host, entry.data.get(CONF_PORT, DEFAULT_PORT)
        )
    except SophosConnectionError as exc:
        raise ConfigEntryNotReady(str(exc)) from exc
    hass.config_entries.async_update_entry(
        entry, data={**entry.data, CONF_CERTIFICATE_SHA256: fingerprint}
    )
    # Without the value: diagnostics redact it, and the notice shows it (#170).
    _LOGGER.info("Pinned the certificate of %s", host)
    async_raise_issue(
        hass, entry, ISSUE_CERTIFICATE_PINNED,
        fingerprint=certificate.format_fingerprint(fingerprint), command=command,
    )


@callback
def _async_clear_issues_when_disabled(hass: HomeAssistant, entry: SophosConfigEntry) -> None:
    """Delete the entry's repair issues once the user disables the entry.

    A disabled entry no longer retries, so "the integration keeps retrying"
    would stay wrong until the entry is deleted. Watched through the entry's
    state: when disabled while waiting for a retry (setup failed — the usual
    case of "API access denied"), Home Assistant does not call
    async_unload_entry. Registered once per entry: state callbacks survive
    reloads and failed setups.
    """
    watched = hass.data.setdefault(_WATCHED, set())
    if entry.entry_id in watched:
        return
    watched.add(entry.entry_id)

    @callback
    def _state_changed() -> None:
        if entry.disabled_by is not None:
            # Whether the user saw the certificate stays open: without this
            # notice it counts as confirmed (config_flow.py).
            async_clear_all_issues(hass, entry, keep=(ISSUE_CERTIFICATE_PINNED,))

    entry.async_on_state_change(_state_changed)


def _settings(entry: SophosConfigEntry) -> tuple[dict[str, Any], dict[str, Any]]:
    return dict(entry.data), dict(entry.options)


async def _async_update_listener(hass: HomeAssistant, entry: SophosConfigEntry) -> None:
    """Reload the entry when its data or options changed.

    The only reload path while the entry is loaded: the options flow, and the
    reauth and reconfigure flows (config_flow.py), just update the entry.
    Renaming the entry changes neither and does not reload it.
    """
    if _settings(entry) != entry.runtime_data.settings:
        await hass.config_entries.async_reload(entry.entry_id)


@callback
async def async_remove_config_entry_device(
    hass: HomeAssistant, entry: SophosConfigEntry, device: dr.DeviceEntry
) -> bool:
    """Allow deleting a MAC host's device once the host is gone from the firewall."""
    return device_removable(entry, entry.runtime_data.xml, device)


def _async_update_device(hass: HomeAssistant, entry: SophosConfigEntry) -> None:
    """Create or update the firewall's device registry entry.

    Only values that are actually known are written, so a not-yet-answering
    SNMP agent never blanks out a model or firmware version learned earlier,
    and a failed hostname fetch never renames the device to its IP address.
    """
    runtime = entry.runtime_data
    admin = runtime.xml.data.admin if runtime.xml.data else None
    device = runtime.snmp.data.device if runtime.snmp and runtime.snmp.data else None

    host = entry.data[CONF_HOST]
    port = entry.data.get(CONF_PORT, DEFAULT_PORT)
    registry = dr.async_get(hass)
    details: dict[str, str] = {}
    if name := (admin.hostname if admin else None) or (device.name if device else None):
        details["name"] = name
    elif not dr.async_entries_for_config_entry(registry, entry.entry_id):
        # Brand-new device and no hostname known yet: the one the setup read,
        # or the address.
        details["name"] = entry.data.get(CONF_FIREWALL_NAME) or host
    if device is not None:
        for key, value in (
            ("model", device.model),
            ("sw_version", device.firmware),
            ("serial_number", device.serial),
        ):
            if value:
                details[key] = value

    snapshot = (host, port, *sorted(details.items()))
    if snapshot == runtime.device_snapshot:
        return
    runtime.device_snapshot = snapshot
    registry.async_get_or_create(
        config_entry_id=entry.entry_id,
        identifiers={(DOMAIN, entry.entry_id)},
        manufacturer=MANUFACTURER,
        configuration_url=f"https://{url_host(host)}:{port}",
        **details,  # type: ignore[arg-type]
    )
