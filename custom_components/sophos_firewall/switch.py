"""Switch platform for the Sophos Firewall integration.

Switches exist only with write access enabled. A tap shows the target state
at once, marked pending (hourglass icon, ``pending`` attribute), while the
service call waits for the confirmed write (#94); on failure the switch flips
back. After the write the new state is kept until the written endpoint has
actually been re-read from the firewall.
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.const import EntityCategory
from homeassistant.core import CALLBACK_TYPE, Context, HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.event import async_track_point_in_utc_time
from homeassistant.helpers.restore_state import RestoredExtraData, RestoreEntity
from homeassistant.util import dt as dt_util

from . import SophosConfigEntry
from .const import (
    CONF_PROTECTED_FORWARDS,
    CONF_WRITE_ACCESS,
    DOMAIN,
    EP_FIREWALL_RULES,
    EP_MAC_HOSTS,
    EP_NAT_RULES,
    EP_TUNNELS,
    EP_WEB_FILTER,
    EP_WIRELESS,
    VPN_ACTIVATED,
)
from .changes import (
    KIND_FIREWALL_RULE,
    KIND_INTERNET_ACCESS,
    KIND_IPSEC_CONNECTION,
    KIND_PORT_FORWARD,
    KIND_WEB_FILTER,
    KIND_WIRELESS_NETWORK,
    async_fire_change,
)
from .coordinator import SophosCoordinator, SophosSnmpCoordinator, SophosXmlCoordinator
from .entity import (
    DynamicFamily,
    SophosEntity,
    async_remove_stale_entities,
    async_require_admin,
    async_setup_dynamic_entities,
    build_unique_id,
)
from .mac_hosts import mac_host_device_info, rule_members
from .nat import (
    ForwardedServer,
    forwarded_servers,
    forwards_to_bring_along,
    port_forward_signal,
    write_order,
)
from .port_forwards import (
    async_check_overdue,
    async_watch_overdue,
    forward_items,
    port_forwards_device_info,
)
from .models import (
    FirewallRule,
    MacHost,
    NatRule,
    SnmpData,
    VpnTunnel,
    WebFilterPolicy,
    WirelessNetwork,
    XmlData,
)
from .parental import (
    async_check_rule,
    internet_access_signal,
    parental_devices,
    parental_items,
    parental_rule,
)
from .rights import WriteFunction, async_not_allowed, may_change
from .sophos_client import (
    NO_PRIVILEGE_CODE,
    SophosAPIError,
    SophosAuthError,
    SophosClient,
    SophosError,
    SophosPermissionError,
    SophosWriteError,
)

# No limit here: SophosClient sends one request at a time anyway (its request
# slot). With 1, Home Assistant held a second tap back until the first write
# was confirmed, 10-60 s later, so the switch could neither show the new
# target nor merge the two requests (#94).
PARALLEL_UPDATES = 0

_LOGGER = logging.getLogger(__name__)

#: Seconds from a retry of a failed end write to the next one. A design value:
#: short enough for a server that should be closed, long enough to leave the
#: firewall's one request at a time to the polls.
END_RETRY_INTERVAL = 300.0


#: Switches by the prefix of their unique_id, and what they need to change.
_FUNCTION_OF_FAMILY = {
    "switch_fwrule_":    WriteFunction.RULES,
    "switch_webfilter_": WriteFunction.WEB_FILTER,
    "switch_wlan_":      WriteFunction.WIRELESS,
    "switch_ipsec_":     WriteFunction.VPN,
    "internet_access_":  WriteFunction.RULES,
    "natsrv_":           WriteFunction.RULES,  # NAT rules: same area (#67)
}


async def async_setup_entry(
    hass: HomeAssistant,
    entry: SophosConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up switches — only when write access is enabled."""
    # Switches from a period with write access would otherwise linger as
    # unavailable entities. Configuration-driven, so remove_all is safe.
    for family, function in _FUNCTION_OF_FAMILY.items():
        if not may_change(entry, function):
            async_remove_stale_entities(hass, entry, "switch", family, (), remove_all=True)
    if not entry.options.get(CONF_WRITE_ACCESS, False):
        async_check_rule(hass, entry, entry.runtime_data.xml)  # clears its issues
        return

    runtime = entry.runtime_data
    _setup_parental_control(hass, entry, async_add_entities)
    entry.async_on_unload(async_watch_overdue(hass, entry))
    _remove_protected_switches(hass, entry)
    families: list[DynamicFamily[SophosXmlCoordinator, Any]] = [
        DynamicFamily("switch_fwrule_", EP_FIREWALL_RULES, _rule_items, SophosFirewallRuleSwitch),
        DynamicFamily("switch_webfilter_", EP_WEB_FILTER, _policy_items, SophosWebFilterSwitch),
        DynamicFamily("switch_wlan_", EP_WIRELESS, _wlan_items, SophosWirelessNetworkSwitch),
        DynamicFamily(
            "natsrv_", EP_NAT_RULES, forward_items(entry, "natsrv_"), SophosPortForwardSwitch,
        ),
    ]
    async_setup_dynamic_entities(
        hass, entry, runtime.xml, "switch", async_add_entities,
        [f for f in families if may_change(entry, _FUNCTION_OF_FAMILY[f.prefix])],
    )
    if (snmp := runtime.snmp) is None:
        # SNMP switched off: the IPsec switches have no state source left.
        async_remove_stale_entities(hass, entry, "switch", "switch_ipsec_", (), remove_all=True)
        return
    if not may_change(entry, WriteFunction.VPN):
        return
    client = runtime.xml.client
    # IPsec connections: state from the SNMP tunnel table, written through
    # the XML API (untested: no appliance with IPsec available).
    async_setup_dynamic_entities(
        hass, entry, snmp, "switch", async_add_entities,
        [
            DynamicFamily(
                "switch_ipsec_", EP_TUNNELS, _ipsec_items,
                lambda coordinator, tunnel: SophosIpsecSwitch(coordinator, tunnel, client),
                trust_empty=True,
            ),
        ],
    )


def _setup_parental_control(
    hass: HomeAssistant, entry: SophosConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    """The "Internet access" switches and the rule checks (R12, R9a, #175)."""
    xml = entry.runtime_data.xml
    rule = parental_rule(entry)
    if rule is None or not parental_devices(entry):
        async_remove_stale_entities(hass, entry, "switch", "internet_access_", (), remove_all=True)
    else:
        async_setup_dynamic_entities(
            hass, entry, xml, "switch", async_add_entities,
            [
                DynamicFamily(
                    "internet_access_", EP_MAC_HOSTS, parental_items(entry, "internet_access_"),
                    lambda coordinator, host: SophosInternetAccessSwitch(coordinator, host, rule),
                ),
            ],
        )
    async_check_rule(hass, entry, xml)
    entry.async_on_unload(xml.async_add_listener(lambda: async_check_rule(hass, entry, xml)))


def _rule_items(data: XmlData) -> dict[str, FirewallRule] | None:
    if data.firewall_rules is None:
        return None
    return {f"switch_fwrule_{name}": rule for name, rule in data.firewall_rules.items()}


def _policy_items(data: XmlData) -> dict[str, WebFilterPolicy] | None:
    if data.web_filter_policies is None:
        return None
    return {f"switch_webfilter_{n}": p for n, p in data.web_filter_policies.items()}


def _wlan_items(data: XmlData) -> dict[str, WirelessNetwork] | None:
    if data.wireless_networks is None:
        return None
    return {f"switch_wlan_{hw}": net for hw, net in data.wireless_networks.items()}


def _remove_protected_switches(hass: HomeAssistant, entry: SophosConfigEntry) -> None:
    """Remove the switch of a server that was just protected (#67).

    Configuration-driven, so at once: the stale-entity cleanup waits for the
    next read of the NAT rules, and the switch would linger meanwhile.
    """
    registry = er.async_get(hass)
    for server in entry.options.get(CONF_PROTECTED_FORWARDS, ()):
        unique_id = build_unique_id(entry, ForwardedServer(server, ()).unique_suffix)
        if entity_id := registry.async_get_entity_id("switch", DOMAIN, unique_id):
            registry.async_remove(entity_id)


def _ipsec_items(data: SnmpData) -> dict[str, VpnTunnel] | None:
    if data.tunnels is None:
        return None
    return {f"switch_ipsec_{t.index}": t for t in data.tunnels.values() if t.name}


class _SophosWriteSwitch[CoordinatorT: SophosCoordinator[Any, Any]](
    SophosEntity[CoordinatorT], SwitchEntity
):
    """Common write/optimistic-state handling (#94).

    Requests queue up as waiters; one task per switch writes them. It takes
    the waiters only once it holds the client's request slot, so everything
    requested until the write is sent becomes one write of the last target,
    and a target the firewall already has is not written at all
    (``_update_field``). Each caller awaits the write that served it and gets
    its real result.
    """

    _attr_entity_category: EntityCategory | None = EntityCategory.CONFIG
    # The kind of change in the logbook event (R13).
    _change_kind: str
    # Messages for a write of several records that went through only in part
    # (off, on); None where a write is one record.
    _partial_keys: tuple[str, str] | None = None
    # Means something only while a write is pending.
    _unrecorded_attributes = frozenset({"pending"})

    def __init__(self, coordinator: CoordinatorT, suffix: str, endpoint: str) -> None:
        super().__init__(coordinator, suffix, endpoint)
        self._optimistic: bool | None = None
        self._written_at: float | None = None
        self._waiters: list[tuple[bool, asyncio.Future[None]]] = []
        # Who asked for each waiting write: the logbook names them (R13).
        self._callers: dict[asyncio.Future[None], Context | None] = {}
        self._writer: asyncio.Task[None] | None = None
        # True while the writer holds the request slot: its write may be sent.
        self._sending = False
        self._removed = False
        # The last target the firewall confirmed in this run: after a later
        # write fails, that is its state, not the poll from before the run.
        self._confirmed: bool | None = None

    @property
    def _client(self) -> SophosClient:
        raise NotImplementedError

    def _actual(self) -> bool | None:
        raise NotImplementedError

    async def _write(self, on: bool) -> bool:
        """Write ``on``; called with the client's request slot held.

        Returns whether something was written: False when the firewall
        already had ``on`` (the record is read inside the slot), so the
        logbook names nobody for a change that did not happen (#183 review).
        """
        raise NotImplementedError

    @property
    def is_on(self) -> bool | None:
        if self._optimistic is not None:
            return self._optimistic
        return self._actual()

    @property
    def _pending(self) -> bool:
        return self._writer is not None and not self._writer.done()

    @property
    def icon(self) -> str | None:
        # Only while pending; otherwise the icons from icons.json apply.
        return "mdi:timer-sand" if self._pending else super().icon

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"pending": self._pending}

    @callback
    def _handle_coordinator_update(self) -> None:
        """Drop the optimistic state once the endpoint was re-read after the write.

        ``_written_at`` stays unset while a write is pending, so a poll that
        was already running when the user tapped can't flip the switch back.
        """
        fetched = self.coordinator.fetched_at(self._endpoint or "")
        if self._written_at is not None and fetched is not None and fetched > self._written_at:
            self._optimistic = None
            self._written_at = None
        super()._handle_coordinator_update()

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self._set(True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self._set(False)

    async def _set(self, on: bool, *, show: bool = True) -> None:
        # HA sets the caller's context on the entity before calling turn_on/off.
        # Read once, before the await: another call could set it meanwhile.
        context = self._context
        await async_require_admin(self.hass, context, self.coordinator.config_entry)
        await self._await_write(on, self._enqueue(on, context, show=show))

    @callback
    def _enqueue(
        self, on: bool, context: Context | None, *, show: bool = True
    ) -> asyncio.Future[None]:
        """Queue a write of ``on``; the future gets the write's result.

        ``show``: the switch shows ``on`` at once, not only when it is
        confirmed. Pending it is either way.
        """
        done: asyncio.Future[None] = self.hass.loop.create_future()
        self._waiters.append((on, done))
        self._callers[done] = context
        if show:
            self._optimistic = on
            self._written_at = None
        self._start_writer()
        self.async_write_ha_state()
        return done

    @callback
    def _start_writer(self) -> None:
        """Start the switch's own writer, unless it runs already."""
        if not self._pending:
            self._writer = self.hass.async_create_background_task(
                self._write_queued(), f"sophos_firewall write {self.entity_id}"
            )

    async def _await_write(self, on: bool, done: asyncio.Future[None]) -> None:
        """Wait for the write that serves ``done``; a failure in the user's words."""
        try:
            await done
        except SophosError as exc:
            area = exc.area if isinstance(exc, SophosWriteError) else None
            if isinstance(exc, SophosPermissionError):
                # A switch reads the record it changes first. With the area on
                # "None" that read is refused; asking for read-only here would
                # only lead to the next refusal.
                area = exc.write_area
            key = "write_failed"
            if area is not None:
                key, area = await async_not_allowed(
                    self.hass, self.coordinator.config_entry, "write_not_allowed", area
                )
            if isinstance(exc, SophosAuthError):
                key = "login_rejected"
            placeholders = {"name": self._object_name, "error": str(exc), "area": area or ""}
            if self._partial_keys and (partial := exc.partial) is not None and partial.changed:
                # Say what state it is in, not only that it failed (#286 review).
                key = self._partial_keys[on]
                placeholders |= {
                    "done": str(len(partial.changed)),
                    "total": str(len(partial.changed) + len(partial.unchanged)),
                    "refused": ", ".join(partial.unchanged),
                }
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key=key,
                translation_placeholders=placeholders,
            ) from exc

    # A writer runs batches: everything requested until it holds the request
    # slot is one batch, written once. These are its steps for this switch;
    # the shared writer of the "Internet access" switches uses them too (#268).

    def _take_batch(self) -> list[tuple[bool, asyncio.Future[None]]]:
        """Everything requested until now; called with the request slot held."""
        batch, self._waiters = self._waiters, []
        self._sending = True
        return batch

    @callback
    def _batch_failed(self, batch: list[tuple[bool, asyncio.Future[None]]], exc: Exception) -> None:
        _settle(batch, exc)
        if not self._waiters:
            self._show_confirmed()  # flip back
        self._batch_done(batch)

    @callback
    def _batch_written(self, batch: list[tuple[bool, asyncio.Future[None]]], written: bool) -> None:
        self._confirmed = batch[-1][0]
        if written:
            self._fire_change(self._confirmed, self._callers.get(batch[-1][1]))
        _settle(batch, None)
        if not self._waiters:
            self._show_confirmed()
        self._batch_done(batch)

    @callback
    def _show_confirmed(self) -> None:
        """No request is waiting: show the confirmed write of this run, held
        until the re-read; else the poll's state."""
        self._optimistic = self._confirmed
        self._written_at = time.monotonic() if self._confirmed is not None else None

    @callback
    def _batch_done(self, batch: list[tuple[bool, asyncio.Future[None]]]) -> None:
        for _, done in batch:
            self._callers.pop(done, None)
        self._sending = False

    @callback
    def _run_finished(self) -> None:
        """No request is left: report back."""
        self._confirmed = None
        if self._removed:
            # Unloaded while writing: the write ran to its end and its callers
            # have the result. The reloaded entry reads the firewall itself.
            return
        self.async_write_ha_state()
        # Reported back now; the re-read follows in the background (#40).
        self.coordinator.async_schedule_refresh_endpoints(self._endpoint or "")

    @callback
    def _drop_waiting(self, batch: Sequence[tuple[bool, asyncio.Future[None]]] = ()) -> None:
        """Cancel requests not sent: no caller may wait forever."""
        for _, done in (*batch, *self._waiters):
            done.cancel()
            self._callers.pop(done, None)
        self._waiters = []

    async def _write_queued(self) -> None:
        """Write until no request is left, one write per batch of waiters."""
        batch: list[tuple[bool, asyncio.Future[None]]] = []
        try:
            while self._waiters:
                async with self._client.request_slot():
                    batch = self._take_batch()
                    try:
                        written = await self._write(batch[-1][0])
                    except Exception as exc:  # noqa: BLE001 -- every caller gets it
                        self._batch_failed(batch, exc)
                    else:
                        self._batch_written(batch, written)
                    batch = []
        except asyncio.CancelledError:
            # Unloaded while waiting for the slot (nothing was sent), or Home
            # Assistant stops.
            self._drop_waiting(batch)
            self._confirmed = None
            self._writer = None
            raise
        finally:
            self._sending = False
        self._writer = None
        self._run_finished()

    @callback
    def _fire_change(self, on: bool, context: Context | None) -> None:
        """Tell the logbook what the firewall confirmed, and who asked (R13)."""
        async_fire_change(
            self.hass, self.coordinator.config_entry, self._change_kind, self._object_name,
            context=context, state="on" if on else "off", entity_id=self.entity_id,
        )

    async def async_added_to_hass(self) -> None:
        # Changing the entity ID removes this object and adds it again.
        self._removed = False
        await super().async_added_to_hass()

    @callback
    def _leave(self) -> None:
        """The switch goes away, maybe only to come back under another
        entity ID. A tap still waiting is dropped, so its target must not
        stay: no poll clears it, and the switch would show a change that
        never went out (review before 1.6.0b1). While a write is on its
        way, its end settles that (``_batch_written``, ``_batch_failed``)."""
        self._removed = True
        if self._waiters and not self._sending:
            self._show_confirmed()
            self._confirmed = None

    async def async_will_remove_from_hass(self) -> None:
        self._leave()
        if self._writer is not None:
            if self._sending:
                # A write already sent is never called back: it runs to its
                # end, read-back included, on a session that stays open until
                # then (#143). Taps still waiting are dropped: not yet sent.
                self._drop_waiting()
            else:
                self._writer.cancel()
                # Ended before the switch is back under its new entity ID;
                # otherwise it would start as "pending".
                await asyncio.wait([self._writer])
        await super().async_will_remove_from_hass()

    @property
    def _object_name(self) -> str:
        raise NotImplementedError


def _settle(batch: list[tuple[bool, asyncio.Future[None]]], exc: Exception | None) -> None:
    """Give every caller of a batch the write's result (a caller may be gone)."""
    for _, done in batch:
        if done.done():
            continue
        if exc is None:
            done.set_result(None)
        else:
            done.set_exception(exc)


class SophosFirewallRuleSwitch(_SophosWriteSwitch[SophosXmlCoordinator]):
    """Enable/disable a firewall rule."""

    _attr_translation_key = "firewall_rule"
    # MAC addresses of unknown devices; the sources are history enough (R67).
    # Built on the base class's set, so a new one there is left out here too
    # (#189 review).
    _unrecorded_attributes = _SophosWriteSwitch._unrecorded_attributes | {"members"}
    _change_kind = KIND_FIREWALL_RULE

    def __init__(self, coordinator: SophosXmlCoordinator, rule: FirewallRule) -> None:
        super().__init__(coordinator, f"switch_fwrule_{rule.name}", EP_FIREWALL_RULES)
        self._name = rule.name
        self._attr_translation_placeholders = {"name": rule.name}

    @property
    def _object_name(self) -> str:
        return self._name

    def _actual(self) -> bool | None:
        rule = (self.coordinator.data.firewall_rules or {}).get(self._name)
        return rule.enabled if rule else None

    @property
    def _client(self) -> SophosClient:
        return self.coordinator.client

    async def _write(self, on: bool) -> bool:
        return await self._client.set_firewall_rule_status(self._name, on, slot_held=True)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        attrs = super().extra_state_attributes
        rule = (self.coordinator.data.firewall_rules or {}).get(self._name)
        if rule is not None:
            attrs["sources"] = list(rule.source_networks)
            attrs["members"] = rule_members(self.hass, self.coordinator, rule.source_networks)
        return attrs


class SophosWebFilterSwitch(_SophosWriteSwitch[SophosXmlCoordinator]):
    """Toggle a web filter policy's DefaultAction (on = Allow)."""

    _attr_translation_key = "web_filter_policy"
    _change_kind = KIND_WEB_FILTER

    def __init__(self, coordinator: SophosXmlCoordinator, policy: WebFilterPolicy) -> None:
        super().__init__(coordinator, f"switch_webfilter_{policy.name}", EP_WEB_FILTER)
        self._name = policy.name
        self._attr_translation_placeholders = {"name": policy.name}

    @property
    def _object_name(self) -> str:
        return self._name

    def _actual(self) -> bool | None:
        policy = (self.coordinator.data.web_filter_policies or {}).get(self._name)
        return policy.allows if policy else None

    @property
    def _client(self) -> SophosClient:
        return self.coordinator.client

    async def _write(self, on: bool) -> bool:
        return await self._client.set_web_filter_default_action(self._name, on, slot_held=True)


class SophosWirelessNetworkSwitch(_SophosWriteSwitch[SophosXmlCoordinator]):
    """Switch a wireless network on or off (untested: no appliance with APs).

    Written with <WirelessNetworkStatus> and the network's HardwareName.
    """

    _attr_translation_key = "wireless_network"
    _change_kind = KIND_WIRELESS_NETWORK

    def __init__(self, coordinator: SophosXmlCoordinator, network: WirelessNetwork) -> None:
        super().__init__(coordinator, f"switch_wlan_{network.hardware_name}", EP_WIRELESS)
        self._hardware = network.hardware_name
        self._attr_translation_placeholders = {"name": network.name}

    def _network(self) -> WirelessNetwork | None:
        return (self.coordinator.data.wireless_networks or {}).get(self._hardware)

    @property
    def _object_name(self) -> str:
        network = self._network()
        return network.name if network else self._hardware

    def _actual(self) -> bool | None:
        network = self._network()
        return network.enabled if network else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        attrs = super().extra_state_attributes
        network = self._network()
        if network is not None:
            attrs |= {"ssid": network.ssid, "interface": self._hardware}
        return attrs

    @property
    def _client(self) -> SophosClient:
        return self.coordinator.client

    async def _write(self, on: bool) -> bool:
        # Sent without comparing first: there is no record to read inside
        # the slot (WirelessNetworkStatus is a write-only element).
        await self._client.set_wireless_network_status(self._hardware, on, slot_held=True)
        return True


class SophosIpsecSwitch(_SophosWriteSwitch[SophosSnmpCoordinator]):
    """Activate or deactivate an IPsec connection (untested: no IPsec available).

    State: sfosIPSecVpnActivated from the SNMP tunnel table. Write: XML
    <VPNIPSecConnection><Active|DeActive> with the connection name as SNMP
    reports it; that it equals the name in the XML API is not verified.
    """

    _attr_translation_key = "ipsec_connection"
    _change_kind = KIND_IPSEC_CONNECTION

    def __init__(
        self, coordinator: SophosSnmpCoordinator, tunnel: VpnTunnel, client: SophosClient
    ) -> None:
        super().__init__(coordinator, f"switch_ipsec_{tunnel.index}", EP_TUNNELS)
        self._index = tunnel.index
        self._xml_client = client
        self._attr_translation_placeholders = {"name": tunnel.name}

    @property
    def _client(self) -> SophosClient:
        # The state comes from SNMP; the write goes through the XML API.
        return self._xml_client

    def _tunnel(self) -> VpnTunnel | None:
        return (self.coordinator.data.tunnels or {}).get(self._index)

    @property
    def _object_name(self) -> str:
        # The name in the current row, not the one seen at creation: the
        # entity follows the SNMP row index, and rows may be renumbered.
        tunnel = self._tunnel()
        return tunnel.name if tunnel is not None and tunnel.name else f"#{self._index}"

    def _actual(self) -> bool | None:
        tunnel = self._tunnel()
        if tunnel is None or tunnel.activated is None:
            return None
        return tunnel.activated == VPN_ACTIVATED

    async def _write(self, on: bool) -> bool:
        tunnel = self._tunnel()
        if tunnel is None or not tunnel.name:
            raise SophosAPIError(f"IPsec connection #{self._index} is no longer reported")
        # Always sent: the state comes from SNMP, not from a record read in the slot.
        await self._client.set_ipsec_connection_active(tunnel.name, on, slot_held=True)
        return True



class _TimedSwitch(_SophosWriteSwitch[SophosXmlCoordinator], RestoreEntity):
    """A switch whose change can be timed (R19, #192; port forwards #67).

    When the time is up the switch writes the opposite back. A poll that
    shows that state reached already ends the timer then (#299 review).
    The end time survives a restart (restore
    data); a tap on the switch cancels it.
    """

    #: The words for the log when the end write fails: (on, off).
    _revert_words = ("allow", "block")

    def __init__(self, coordinator: SophosXmlCoordinator, suffix: str, endpoint: str) -> None:
        super().__init__(coordinator, suffix, endpoint)
        self._timed: TimedAccess | None = None
        self._unsub_timer: CALLBACK_TYPE | None = None
        # Each change gets the next number. Only the latest may put a timer
        # back after its write failed, and what it puts back is the timer
        # of the latest confirmed write (#192 review, findings 1 and 2).
        self._generation = 0
        self._settled: TimedAccess | None = None
        self._settled_generation = 0
        # The change of the write that went out last, and its timer.
        self._sent: tuple[int, TimedAccess | None] = (0, None)
        # Changes that a later one in the same write replaced: never sent.
        self._replaced: set[asyncio.Future[None]] = set()
        # Whether this object was added before (another entity ID).
        self._known = False
        # The write when the time is up is running; a poll must not start
        # a second one (#192 review, findings 3 and 5).
        self._reverting = False
        self._revert_warned: TimedAccess | None = None
        self._revert_error: Exception | None = None
        # No retry of a failed end write before this (time.monotonic()).
        self._retry_at = 0.0
        # A timer kept after a write that failed but may have changed the
        # firewall: its end is written whatever the last poll said.
        self._unsure: TimedAccess | None = None

    @property
    def timed(self) -> TimedAccess | None:
        """The running timed change, if any (R19)."""
        return self._timed

    @property
    def end_owed(self) -> bool:
        """Whether the running timer still has something to undo: the switch
        doesn't show the state it reverts to (an unknown state may be either),
        or the timer was kept after a write that may have changed the
        firewall whatever the last poll said. A timer whose end state was
        reached elsewhere, e.g. closed on the firewall, owes nothing
        (#287 review, follow-up)."""
        timed = self._timed
        return timed is not None and (timed is self._unsure or self.is_on != timed.revert_to)

    @property
    def overdue(self) -> Exception | None:
        """Why the end is still owed although its time is up and the write was
        tried: the firewall's answer. None if it isn't."""
        failed = self._timed is not None and self._timed is self._revert_warned
        return self._revert_error if failed and self.end_owed else None

    @property
    def end_due(self) -> bool:
        """Whether the time is up and the end still owed, tried or not."""
        timed = self._timed
        return timed is not None and self.end_owed and timed.until <= dt_util.utcnow()

    @callback
    def _revert_failed(self) -> None:
        """The write at the end of the time failed."""

    def _extra_restore(self) -> dict[str, Any]:
        """More restore data of a subclass, next to the timer's."""
        return {}

    def _restore_extra(self, data: Mapping[str, Any]) -> None:
        """Take back what ``_extra_restore`` saved."""

    @property
    def extra_restore_state_data(self) -> RestoredExtraData:
        # A change still waiting for its write is dropped by a reload or a
        # restart: what counts then is the timer from before it (#320).
        timed = self._confirmed_timer()[1] if self._waiters else self._timed
        data = timed.as_dict() if timed else {}
        return RestoredExtraData({**data, **self._extra_restore()})

    def _confirmed_timer(self) -> tuple[int, TimedAccess | None]:
        """The change that is on the firewall, or on its way there, and its
        timer: what is left once the changes still waiting are dropped."""
        if self._sent[0] > self._settled_generation:
            return self._sent
        return self._settled_generation, self._settled

    def _take_batch(self) -> list[tuple[bool, asyncio.Future[None]]]:
        self._sent = (self._generation, self._timed)
        batch = super()._take_batch()
        self._replaced.update(done for _, done in batch[:-1])
        return batch

    @callback
    def _drop_waiting(self, batch: Sequence[tuple[bool, asyncio.Future[None]]] = ()) -> None:
        """The dropped changes never went out, so the timer that the first of
        them replaced runs on. Without it, "allowed for an hour" or a port
        forward open for an hour never ended (#320)."""
        waiting = bool(self._waiters)
        super()._drop_waiting(batch)
        if waiting:
            self._generation, timed = self._confirmed_timer()
            self._cancel_timer()
            if timed is not None:
                self._start_timer(timed)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()

        @callback
        def _stop() -> None:
            # Only the callback: the end time itself must stay, because
            # Home Assistant saves the restore data after these callbacks,
            # and a reload (saving an option) would lose it (#185 review).
            self._stop_timer()

        self.async_on_remove(_stop)
        if self._known:
            # The same object under another entity ID. It still has its timer,
            # and the restore data is kept under the old ID.
            if self._timed is not None:
                self._start_timer(self._timed)
            return
        self._known = True
        last = await self.async_get_last_extra_data()
        if last is None:
            return
        self._restore_extra(last.as_dict())
        if (timed := TimedAccess.from_dict(last.as_dict())) is not None:
            # Also when the time ran out while Home Assistant was down, or
            # its end write had not gone through: then the timer fires at
            # once and writes the end state.
            self._settled = timed
            self._start_timer(timed)

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self._change(True, None, self._context)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self._change(False, None, self._context)

    async def _change(
        self, allowed: bool, duration: timedelta | None, context: Context | None
    ) -> None:
        """A tap or a timed change; a new one replaces the running timer.

        The caller's rights are checked before the timer is touched: a
        refused call must not end a pause or an "allowed for a while"
        (#185 review). When the write fails, the switch flips back to the
        state of the latest confirmed write, so the timer of that write
        comes back with it. Only the latest change does this: an earlier
        one that fails later must not undo it (#192 review, findings 1
        and 2).
        """
        if context is not None:
            self.async_set_context(context)
        await async_require_admin(self.hass, self._context, self.coordinator.config_entry)
        await self._begin_change(allowed, duration)

    @callback
    def _begin_change(self, allowed: bool, duration: timedelta | None) -> Awaitable[None]:
        """Start a change at once, without a pause: the caller has checked
        the rights already. Returns what waits for its write."""
        self._generation += 1
        generation = self._generation
        mine: TimedAccess | None = None
        self._cancel_timer()
        if duration is not None:
            mine = TimedAccess(
                until=dt_util.utcnow() + duration, duration=duration, revert_to=not allowed,
            )
            self._start_timer(mine)
        done = self._enqueue(allowed, self._context)
        return self._finish_change(allowed, done, generation, mine)

    async def _finish_change(
        self, allowed: bool, done: asyncio.Future[None], generation: int, mine: TimedAccess | None
    ) -> None:
        try:
            await self._await_write(allowed, done)
        except HomeAssistantError as err:
            kept = (
                mine is not None and done not in self._replaced and self._may_have_changed(err)
            )
            if self._sent[0] == generation and not kept:
                self._sent = (self._settled_generation, self._settled)  # not on the firewall
            if kept and generation > self._settled_generation:
                # Part of it, or maybe all, is on the firewall: the timer
                # stays and ends it (#287 review). Also when a later tap
                # waits already: if that one fails, this timer runs on.
                self._settled, self._settled_generation = mine, generation
                self._unsure = mine
            if self._generation == generation:
                if not kept:
                    self._cancel_timer()
                    if self._settled is not None:
                        self._start_timer(self._settled)
                self.async_write_ha_state()
            raise
        finally:
            self._replaced.discard(done)
        if generation > self._settled_generation:
            self._settled, self._settled_generation = mine, generation

    def _may_have_changed(self, err: HomeAssistantError) -> bool:
        """Whether a failed timed change may have changed the firewall all
        the same: it went out, but its answer and the read-back never came
        (#323). Then its timer stays and ends it. A read-back that did come
        counts as it is."""
        cause = err.__cause__
        return isinstance(cause, SophosError) and cause.maybe_written and cause.partial is None

    @callback
    def _start_timer(self, timed: TimedAccess) -> None:
        self._cancel_timer()
        self._timed = timed
        if self._removed:
            return  # started again if the switch comes back (``async_added_to_hass``)
        self._unsub_timer = async_track_point_in_utc_time(self.hass, self._expired, timed.until)

    @callback
    def _stop_timer(self) -> None:
        if self._unsub_timer is not None:
            self._unsub_timer()
            self._unsub_timer = None

    @callback
    def _cancel_timer(self) -> None:
        self._stop_timer()
        self._timed = None

    @callback
    def _expired(self, _now: datetime) -> None:
        """The time is up: write the end state.

        The timer stays until that write is confirmed. If it fails, the
        next successful poll tries again, later ones not before
        ``END_RETRY_INTERVAL`` is over, a restart or reload at once (restore
        data), and ``until`` stays in the past meanwhile, so the dashboard
        shows that the change is still owed. This is the one write nobody
        watches (#192 review, findings 3 and 5).
        """
        self._unsub_timer = None
        timed = self._timed
        if timed is None or self._reverting:
            return
        if self.is_on == timed.revert_to and timed is not self._unsure:
            # Changed in between, on the firewall or by a write that this
            # timer did not see: nothing to undo.
            self._settle_end(timed)
            return
        self._reverting = True
        self.hass.async_create_background_task(
            self._revert(timed), f"sophos_firewall timer {self.entity_id}"
        )

    @callback
    def _settle_end(self, timed: TimedAccess) -> None:
        """The end state is reached: the timer is done, unless replaced."""
        if self._timed is timed:
            self._timed = None
        if self._settled is timed:
            self._settled = None
        if self._sent[1] is timed:
            self._sent = (self._sent[0], None)
        if self._unsure is timed:
            self._unsure = None
        self.async_write_ha_state()

    async def _revert(self, timed: TimedAccess) -> None:
        # No user: the time running out is the integration's own doing.
        self.async_set_context(Context())
        generation = self._generation
        again = self._revert_warned is timed
        try:
            # A retry doesn't show its target: refused again and again, the
            # switch would say "closed" each time although the server is open.
            await self._set(timed.revert_to, show=not again)
        except HomeAssistantError as err:
            # Warned once per timer; the retries log at debug.
            log = _LOGGER.debug if again else _LOGGER.warning
            self._revert_warned = timed
            # The first retry follows the re-read after this write, which is
            # enough for a passing fault. Every further write is followed by a
            # re-read too, so without a pause a lasting refusal (a missing
            # right) was tried again every 10 s, for good.
            self._retry_at = time.monotonic() + END_RETRY_INTERVAL if again else 0.0
            self._revert_error = err.__cause__ if isinstance(err.__cause__, SophosError) else err
            log(
                "Could not %s %s when its time ran out, will keep trying: %s",
                self._revert_words[0] if timed.revert_to else self._revert_words[1],
                self._object_name, err,
            )
            self._revert_failed()
        else:
            if self._generation == generation:
                self._settle_end(timed)
        finally:
            self._reverting = False

    @callback
    def _handle_coordinator_update(self) -> None:
        super()._handle_coordinator_update()
        timed = self._timed
        if (
            timed is not None and timed is self._settled and not self._reverting
            and not self._pending and self._optimistic is None
            and self.coordinator.last_update_success and not self.end_owed
        ):
            # The poll shows the end state reached elsewhere, e.g. closed on
            # the firewall: the timer is done now, not when its time is up.
            # Kept, it would stay in the restore data and could close a server
            # opened again on purpose later (#299 review). Only a confirmed
            # timer (``_settled``): one whose write is still on its way must
            # not end on a poll from before it.
            self._stop_timer()
            self._settle_end(timed)
            return
        if (
            timed is not None and self._unsub_timer is None and not self._reverting
            and self.coordinator.last_update_success and time.monotonic() >= self._retry_at
        ):
            # An end write that failed: try again now that the firewall answers.
            self._expired(dt_util.utcnow())


class SophosInternetAccessSwitch(_TimedSwitch):
    """"Internet access" of a MAC host or MAC list (R12, #175); on = allowed.

    Off while the object is a source of the parental-control rule. A tap
    blocks or allows it in that rule, which the integration enables and
    disables with it (``SophosClient.set_internet_access``). On the device
    of the MAC host or list, not a config entity: it is for dashboards,
    Assist and the watch.

    A change can be timed (R19): the pause button, the select and the
    ``set_internet_access`` action set it for a while (``_TimedSwitch``).
    """

    _attr_translation_key = "internet_access"
    _attr_entity_category = None
    # MAC addresses of unknown devices, as on the rule switch (R67).
    _unrecorded_attributes = _SophosWriteSwitch._unrecorded_attributes | {"members"}
    _change_kind = KIND_INTERNET_ACCESS

    def __init__(self, coordinator: SophosXmlCoordinator, host: MacHost, rule: str) -> None:
        super().__init__(coordinator, f"internet_access_{host.name}", EP_FIREWALL_RULES)
        self._name = host.name
        self._is_list = host.is_list
        self._rule = rule
        self._attr_device_info = mac_host_device_info(
            coordinator.hass, coordinator.config_entry, host
        )

    @property
    def suggested_object_id(self) -> str:
        """The device name (the host) is prepended by Home Assistant."""
        return "internet_access"

    @property
    def _object_name(self) -> str:
        return self._name

    def _actual(self) -> bool | None:
        rule = (self.coordinator.data.firewall_rules or {}).get(self._rule)
        return None if rule is None else self._name not in rule.source_networks

    @property
    def _client(self) -> SophosClient:
        return self.coordinator.client

    @property
    def access_writer(self) -> InternetAccessWriter:
        """The writer this switch shares with the others of its rule (#268)."""
        writers: dict[str, InternetAccessWriter] = (
            self.coordinator.config_entry.runtime_data.access_writers
        )
        if (writer := writers.get(self._rule)) is None:
            writer = writers[self._rule] = InternetAccessWriter(
                self.hass, self._client, self._rule
            )
        return writer

    @property
    def _pending(self) -> bool:
        return self._sending or bool(self._waiters)

    @callback
    def _start_writer(self) -> None:
        self.access_writer.add(self)

    async def async_will_remove_from_hass(self) -> None:
        # Only this switch's waiting change goes; the shared write and the
        # other children's changes stay (#268 review, point 3). A change
        # already sent runs to its end (#143).
        self._leave()
        self._drop_waiting()
        self.access_writer.discard(self)
        await super().async_will_remove_from_hass()

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        attrs = super().extra_state_attributes
        attrs["until"] = self._timed.until if self._timed else None
        if self._is_list:  # who a tap blocks (#150)
            attrs["members"] = rule_members(self.hass, self.coordinator, (self._name,))
        return attrs

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        switches = self.coordinator.config_entry.runtime_data.internet_access
        switches[self._name] = self

        @callback
        def _forget() -> None:
            if switches.get(self._name) is self:
                del switches[self._name]

        self.async_on_remove(_forget)
        # The select of this child may have been added first (R19).
        async_dispatcher_send(self.hass, internet_access_signal(self.coordinator.config_entry, self._name))

    async def async_set_access(
        self, allowed: bool, duration: timedelta | None, context: Context | None
    ) -> None:
        """Allow or block, for ``duration`` if given (button, select, action).

        ``context`` is the caller's: the admin check and the logbook use it.
        """
        await self._change(allowed, duration, context)

    @callback
    def async_begin_access(
        self, allowed: bool, duration: timedelta | None, context: Context | None
    ) -> Awaitable[None]:
        """``async_set_access`` for a caller that checked the rights and
        starts several children at once: their changes are queued before
        the shared writer runs (``InternetAccessWriter.held``), so they meet
        in one write (#268 review, point 1)."""
        if context is not None:
            self.async_set_context(context)
        return self._begin_change(allowed, duration)


class InternetAccessWriter:
    """One writer per block rule for the "Internet access" switches (#268).

    Every child is a source of the same rule, so each change rewrites the
    same record. Instead of one write per child, one after another, the
    writer takes everything waiting once it holds the request slot: the
    last target of each child, all in one ``set_internet_access_of``. Each
    switch keeps its own part (#94): it shows the target at once, marked
    pending, gets its own result and logbook entry, and flips back on
    failure. A change on a free slot goes out at once, without waiting for
    others (#268 review, point 2); only what waits for the slot is joined.
    """

    def __init__(self, hass: HomeAssistant, client: SophosClient, rule: str) -> None:
        self._hass = hass
        self._client = client
        self._rule = rule
        # Switches with a change waiting, in the order they asked.
        self._queue: list[SophosInternetAccessSwitch] = []
        self._task: asyncio.Task[None] | None = None
        self._held = 0

    @callback
    def add(self, switch: SophosInternetAccessSwitch) -> None:
        if switch not in self._queue:
            self._queue.append(switch)
        self._start()

    @callback
    def discard(self, switch: SophosInternetAccessSwitch) -> None:
        """A switch goes away: its waiting change is dropped, nothing else."""
        if switch in self._queue:
            self._queue.remove(switch)

    @contextmanager
    def held(self) -> Iterator[None]:
        """Start no write until the block ends: changes queued meanwhile
        go out together."""
        self._held += 1
        try:
            yield
        finally:
            self._held -= 1
            self._start()

    @callback
    def _start(self) -> None:
        if self._held or not self._queue or (self._task is not None and not self._task.done()):
            return
        self._task = self._hass.async_create_background_task(
            self._write_queued(), f"sophos_firewall write {self._rule}"
        )

    async def _write_queued(self) -> None:
        batches: dict[SophosInternetAccessSwitch, list[tuple[bool, asyncio.Future[None]]]] = {}
        try:
            while self._queue:
                async with self._client.request_slot():
                    if not self._queue:
                        # Every switch waiting went away meanwhile: no read
                        # for nobody (#306 review, point 3).
                        break
                    switches, self._queue = self._queue, []
                    # A switch is queued only with a change waiting, and
                    # leaves the queue when it goes away (``discard``).
                    batches = {switch: switch._take_batch() for switch in switches}
                    await self._write(batches)
                    for switch in batches:
                        if not switch._waiters:
                            switch._run_finished()
                    batches = {}
        except asyncio.CancelledError:
            # Home Assistant stops: no caller may wait forever.
            for switch, batch in batches.items():
                switch._drop_waiting(batch)
            for switch in self._queue:
                switch._drop_waiting()
            self._queue = []
            raise
        finally:
            for switch in batches:
                switch._sending = False

    async def _write(
        self, batches: dict[SophosInternetAccessSwitch, list[tuple[bool, asyncio.Future[None]]]]
    ) -> None:
        """One write for every batch, with the request slot held; each switch
        gets its own result."""
        targets = {switch._name: batch[-1][0] for switch, batch in batches.items()}
        try:
            changed = await self._client.set_internet_access_of(self._rule, targets, slot_held=True)
        except Exception as exc:  # noqa: BLE001 -- every caller gets it
            already = exc.already if isinstance(exc, SophosError) else ()
            concerned = {}
            for switch, batch in batches.items():
                if switch._name in already:
                    # At its target before the write: nothing was written
                    # for this child, so it succeeds and keeps its timer.
                    # Failed with the others, one allowed "for an hour"
                    # stayed allowed for good (review before 1.6.0b1).
                    switch._batch_written(batch, False)
                else:
                    concerned[switch] = batch
            if len(concerned) > 1 and _refused(exc):
                # One child the firewall refuses, e.g. a MAC host deleted on
                # the firewall while its switch is still here, must not hold
                # back the others (#306 review, point 1): each once on its
                # own, still in this slot, so only the refused one fails.
                for switch, batch in concerned.items():
                    await self._write({switch: batch})
                return
            partial = exc.partial if isinstance(exc, SophosError) else None
            for switch, batch in concerned.items():
                if partial is not None and switch._name in partial.changed:
                    # The read-back showed this child at its target.
                    switch._batch_written(batch, True)
                else:
                    switch._batch_failed(batch, exc)
        else:
            for switch, batch in batches.items():
                switch._batch_written(batch, switch._name in changed)


def _refused(exc: Exception) -> bool:
    """The firewall answered the write with a refusal that may concern one
    record in it, so writing each child alone can succeed.

    Not a timeout: a timed-out write is read back, never sent again. Not a
    rejected login, and not code 599, a missing right ("Not having privilege
    to add/modify configuration.", SFOS 22.0.3, #151): they would fail for
    every child. Not "confirmed but not applied", nor a failure after which
    the read-back found something changed (``partial``): the firewall took
    that write. How SFOS answers a source network that no longer exists is
    not known yet (#306 review); this takes any other refusal.
    """
    return (
        isinstance(exc, SophosWriteError)
        and exc.code not in (NO_PRIVILEGE_CODE, "not_applied")
        and exc.partial is None
    )


class SophosPortForwardSwitch(_TimedSwitch):
    """The port forwards to one server (#67, step 2); on = open.

    Open while at least one forward or loopback rule translates to the
    server (nat.py). Off disables all of them, the forwards first; a
    forward alone left the server reachable, through its loopback rule
    (test from outside, #67). On enables what Home Assistant disabled; if
    it disabled nothing, or a poll shows one of those rules changed on the
    firewall since, every forward and loopback rule to the server (agreed
    in #67). A disabled forward comes along with the loopback rules being
    enabled if it opens nothing they don't (``forwards_to_bring_along``).
    Reflexive rules stay as they are.

    Opening can be timed (the select, the set_port_forward action): the
    switch closes the server again when the time is up (``_TimedSwitch``).
    What Home Assistant disabled survives a restart, like the end time.
    """

    _attr_translation_key = "port_forward"
    _change_kind = KIND_PORT_FORWARD
    _partial_keys = ("port_forward_partly_closed", "port_forward_partly_opened")
    _revert_words = ("open", "close")
    _unrecorded_attributes = _TimedSwitch._unrecorded_attributes | {"rules"}

    def __init__(self, coordinator: SophosXmlCoordinator, server: ForwardedServer) -> None:
        super().__init__(coordinator, server.unique_suffix, EP_NAT_RULES)
        self._server = server.server
        self._suffix = server.unique_suffix
        self._attr_translation_placeholders = {"name": server.server}
        self._attr_device_info = port_forwards_device_info(
            coordinator.hass, coordinator.config_entry
        )
        # The rules Home Assistant disabled last, to enable exactly those.
        self._closed: tuple[str, ...] = ()

    @property
    def suggested_object_id(self) -> str:
        """The device name ("Port forwards") is prepended by Home Assistant."""
        return self._server

    @property
    def _object_name(self) -> str:
        return self._server

    @property
    def _client(self) -> SophosClient:
        return self.coordinator.client

    def _item(self) -> ForwardedServer | None:
        return forwarded_servers((self.coordinator.data.nat_rules or {}).values()).get(self._suffix)

    @property
    def rules_to_close(self) -> list[str]:
        """The rules that keep the server open, by the last poll: none right
        after an opening, then all of them."""
        rules = item.rules if (item := self._item()) else ()
        return [r.name for r in rules if r.enabled] or [r.name for r in rules]

    def _actual(self) -> bool | None:
        item = self._item()
        return item.is_open if item else None

    async def _write(self, on: bool) -> bool:
        server, closed = self._server, frozenset(self._closed)

        def pick(rules: Mapping[str, NatRule]) -> list[str]:
            """The rules to write, from the read inside the request slot, so
            a rule that points elsewhere by now, or is new or gone, is seen
            (review of #286)."""
            item = next(
                (s for s in forwarded_servers(rules.values()).values() if s.server == server), None
            )
            if item is None:
                return []  # nothing translates to the server any more
            if not on:
                return write_order(item.rules, opening=False)
            chosen = [rule for rule in item.rules if rule.name in closed]
            if not chosen:
                if item.is_open:
                    # Open already and nothing remembered: a rule that is
                    # off stays off; it may be off on purpose (review of #286).
                    return []
                chosen = list(item.rules)
            # A loopback rule alone opens the server too, with the client's
            # address hidden: its forward comes along if it opens nothing
            # more (XGS test and johnnyh1975, #67).
            chosen += forwards_to_bring_along(item.rules, chosen)
            return write_order(chosen, opening=True)

        try:
            written = await self._client.set_nat_rules_status(pick, on, slot_held=True)
        except SophosError as err:
            if err.partial is not None:
                self._track(on, err.partial.changed)
            raise
        self._track(on, written)
        return bool(written)

    def _may_have_changed(self, err: HomeAssistantError) -> bool:
        """An opening that only some rules took may have left the server
        open, too: its timer must close it (#287 review)."""
        partial = getattr(err.__cause__, "partial", None)
        return bool(partial.changed) if partial is not None else super()._may_have_changed(err)

    def _track(self, on: bool, changed: Sequence[str]) -> None:
        """Keep what Home Assistant closed in step with what really changed,
        also when only part of a write went through (review of #286):
        closing adds the rules it disabled, opening takes out those it
        enabled."""
        if on:
            self._closed = tuple(name for name in self._closed if name not in changed)
        else:
            self._closed = tuple(dict.fromkeys((*self._closed, *changed)))

    async def async_set_open(
        self, on: bool, duration: timedelta | None, context: Context | None
    ) -> None:
        """Open or close, and when opening optionally only for ``duration``
        (select, set_port_forward action). ``context`` is the caller's."""
        await self._change(on, duration, context)

    @callback
    def _revert_failed(self) -> None:
        """Nobody watches this write, and the server is still open."""
        async_check_overdue(self.hass, self.coordinator.config_entry)

    @callback
    def _settle_end(self, timed: TimedAccess) -> None:
        super()._settle_end(timed)
        async_check_overdue(self.hass, self.coordinator.config_entry)

    @callback
    def _handle_coordinator_update(self) -> None:
        super()._handle_coordinator_update()
        if self._closed and not self._pending and self._written_at is None:
            # Re-read since the write: a remembered rule that is gone, enabled
            # or points elsewhere by now was not closed by Home Assistant any
            # more (johnnyh1975, #67). The others still were.
            rules = {rule.name: rule for rule in (self._item() or ForwardedServer("", ())).rules}
            still = tuple(
                name for name in self._closed if name in rules and not rules[name].enabled
            )
            if still != self._closed:
                self._closed = still
                self.async_write_ha_state()

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        attrs = super().extra_state_attributes
        if (item := self._item()) is not None:
            attrs["services"] = list(item.services)
            attrs["rules"] = [
                {"name": r.name, "kind": r.kind, "enabled": r.enabled} for r in item.rules
            ]
        attrs["closed_by_home_assistant"] = list(self._closed)
        attrs["until"] = self._timed.until if self._timed else None
        return attrs

    def _extra_restore(self) -> dict[str, Any]:
        return {"closed": list(self._closed)}

    def _restore_extra(self, data: Mapping[str, Any]) -> None:
        closed = data.get("closed")
        if isinstance(closed, list) and all(isinstance(name, str) for name in closed):
            self._closed = tuple(closed)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        switches = self.coordinator.config_entry.runtime_data.port_forwards
        switches[self._server] = self

        @callback
        def _forget() -> None:
            if switches.get(self._server) is self:
                del switches[self._server]

        self.async_on_remove(_forget)
        async_dispatcher_send(
            self.hass, port_forward_signal(self.coordinator.config_entry, self._server)
        )


@dataclass(frozen=True, slots=True)
class TimedAccess:
    """A timed change of an "Internet access" switch (R19)."""

    until: datetime
    duration: timedelta
    #: the state written when the time is up
    revert_to: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "until": self.until.isoformat(),
            "duration": self.duration.total_seconds(),
            "revert_to": self.revert_to,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TimedAccess | None:
        """The restored timer, or None if there was none (or it is unreadable)."""
        try:
            until = dt_util.parse_datetime(str(data["until"]))
            if until is None:
                return None
            return cls(
                until=until,
                duration=timedelta(seconds=float(data["duration"])),
                revert_to=bool(data["revert_to"]),
            )
        except (KeyError, TypeError, ValueError):
            return None
