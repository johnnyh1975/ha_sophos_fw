"""Binary sensor platform for the Sophos Firewall integration."""
from __future__ import annotations

from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import SophosConfigEntry
from .const import (
    CONF_SNMP_ENABLED,
    CONF_NETFLOW_ENABLED,
    CONF_SYSLOG_ENABLED,
    EP_FIREWALL_RULES,
    EP_HA,
    EP_HEALTH,
    EP_ACCESS_POINTS,
    EP_INTERFACES,
    EP_LINKS,
    EP_NAT_RULES,
    EP_TUNNELS,
    EP_WIRELESS,
    IF_OPER_UNKNOWN,
    IF_STATUS_UP,
    VPN_ACTIVATED,
    VPN_STATUS_ACTIVE,
    VPN_STATUS_PARTIALLY_ACTIVE,
)
from .coordinator import SophosSnmpCoordinator, SophosXmlCoordinator
from .entity import (
    DynamicFamily,
    SophosEntity,
    SophosSnmpEntity,
    SophosXmlEntity,
    async_add_static_entities,
    async_remove_entities,
    async_remove_stale_entities,
    async_setup_dynamic_entities,
)
from .mac_hosts import rule_members
from .nat import ExposedService, nat_items
from .port_forwards import port_forwards_device_info
from .models import (
    AccessPoint,
    FirewallRule,
    Interface,
    InterfaceLink,
    SnmpData,
    VpnTunnel,
    WirelessNetwork,
)
from .rights import WriteFunction, may_change
from .syslog_receiver import Receiver

PARALLEL_UPDATES = 0

SYSLOG_RECEPTION = "syslog_reception"
NETFLOW_RECEPTION = "netflow_reception"


async def async_setup_entry(
    hass: HomeAssistant,
    entry: SophosConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up binary sensors."""
    runtime = entry.runtime_data

    xml_families: list[DynamicFamily[SophosXmlCoordinator, Any]] = [
        DynamicFamily(
            "iface_", EP_INTERFACES,
            lambda d: _keyed("iface_", d.interfaces),
            lambda coordinator, iface: SophosInterfaceSensor(coordinator, iface, runtime.snmp),
        ),
        DynamicFamily(
            "natfwd_", EP_NAT_RULES, lambda d: nat_items(d.nat_rules), SophosPortForwardSensor,
        ),
    ]
    # What Home Assistant may change is a switch instead; drop the read-only
    # sensors left over from before (configuration-driven, so removing the
    # whole family is safe).
    if may_change(entry, WriteFunction.RULES):
        async_remove_stale_entities(hass, entry, "binary_sensor", "fwrule_", (), remove_all=True)
    else:
        xml_families.append(
            DynamicFamily(
                "fwrule_", EP_FIREWALL_RULES,
                lambda d: _keyed("fwrule_", d.firewall_rules), SophosFirewallRuleSensor,
            )
        )
    if may_change(entry, WriteFunction.WIRELESS):
        async_remove_stale_entities(hass, entry, "binary_sensor", "wlan_", (), remove_all=True)
    else:
        xml_families.append(
            DynamicFamily(
                "wlan_", EP_WIRELESS,
                lambda d: _keyed("wlan_", d.wireless_networks), SophosWirelessNetworkSensor,
            )
        )
    async_setup_dynamic_entities(
        hass, entry, runtime.xml, "binary_sensor", async_add_entities, xml_families
    )

    receivers: tuple[tuple[str, str, Receiver | None], ...] = (
        (CONF_SYSLOG_ENABLED, SYSLOG_RECEPTION, runtime.syslog),
        (CONF_NETFLOW_ENABLED, NETFLOW_RECEPTION, runtime.netflow),
    )
    for option, key, receiver in receivers:
        if not entry.options.get(option, False):
            async_remove_entities(hass, entry, "binary_sensor", [key])
        elif receiver is not None:
            async_add_entities([SophosReceptionSensor(runtime.xml, key, receiver)])

    if (snmp := runtime.snmp) is None:
        if not entry.options.get(CONF_SNMP_ENABLED, False):
            # SNMP switched off in the options (configuration-driven, see sensor.py)
            async_remove_entities(hass, entry, "binary_sensor", ["ha_enabled"])
            for prefix in ("vpn_", "psu_", "ap_"):
                async_remove_stale_entities(hass, entry, "binary_sensor", prefix, (), remove_all=True)
        return
    async_add_static_entities(
        hass, entry, "binary_sensor", async_add_entities, [SophosHAEnabledSensor(snmp)]
    )
    async_setup_dynamic_entities(
        hass, entry, snmp, "binary_sensor", async_add_entities,
        [
            # An empty tunnel table after a successful walk means "no IPsec
            # connections" — this also removes the policy-table leftovers of
            # v1.0.2 (#18) on firewalls without IPsec.
            DynamicFamily(
                "vpn_", EP_TUNNELS, _vpn_items, SophosVPNTunnelSensor, trust_empty=True
            ),
            # A failed PSU may drop out of the table — its entity must stay so
            # alerts can fire, hence no stale removal for hardware.
            DynamicFamily("psu_", EP_HEALTH, _psu_items, SophosPSUSensor, remove_stale=False),
            # Access points (untested): an empty table after a successful walk
            # is "no access points"; removal only after three such walks.
            DynamicFamily(
                "ap_", EP_ACCESS_POINTS,
                lambda d: _keyed("ap_", d.access_points), SophosAccessPointSensor,
                trust_empty=True, confirm_missing=True,
            ),
        ],
    )


def _keyed[T](prefix: str, items: dict[str, T] | None) -> dict[str, T] | None:
    return None if items is None else {f"{prefix}{name}": item for name, item in items.items()}


def _vpn_items(data: SnmpData) -> dict[str, VpnTunnel] | None:
    return None if data.tunnels is None else {f"vpn_{i}": t for i, t in data.tunnels.items()}


def _psu_items(data: SnmpData) -> dict[str, str] | None:
    if data.health is None:
        return None
    return {f"psu_{key}": key for key in data.health.psus}


# ── XML entities ──────────────────────────────────────────────────────────────


class SophosInterfaceSensor(SophosXmlEntity, BinarySensorEntity):
    """Network interface link: connected or not.

    The XML API's InterfaceStatus is the port's on/off switch, not its link
    (Sophos API docs: "To turn interfaces on or off"). With SNMP the state
    is IF-MIB ifOperStatus of the same device (matched by the XML Hardware
    name to ifName): connected only when the link is up. Without SNMP the
    on/off switch is all there is, and ``link_source`` says so.
    """

    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_translation_key = "interface_status"

    def __init__(
        self,
        coordinator: SophosXmlCoordinator,
        iface: Interface,
        snmp: SophosSnmpCoordinator | None = None,
    ) -> None:
        super().__init__(coordinator, f"iface_{iface.name}", EP_INTERFACES)
        self._name = iface.name
        self._snmp = snmp
        self._attr_translation_placeholders = {"name": iface.name}

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        if self._snmp is not None:
            self.async_on_remove(self._snmp.async_add_listener(self._handle_coordinator_update))

    def _iface(self) -> Interface | None:
        return (self.xml.interfaces or {}).get(self._name)

    def _source(self) -> tuple[str, InterfaceLink | None]:
        """Where the state comes from: ("snmp", link) or ("switch", None).

        SNMP when it is set up for links; if the agent does not answer, the
        link is unknown (None). If SNMP answers but has no row for this
        interface (ifName differs from the XML Hardware name), the on/off
        switch is used instead of staying unknown for good.
        """
        snmp = self._snmp
        if snmp is None or not snmp.endpoint_enabled(EP_LINKS):
            return "switch", None
        if snmp.data is None or not snmp.endpoint_available(EP_LINKS):
            return "snmp", None
        iface = self._iface()
        links = snmp.data.links or {}
        key = None if iface is None else (iface.hardware or iface.name)
        if key is None or key not in links:
            return "switch", None
        return "snmp", links[key]

    @property
    def is_on(self) -> bool | None:
        iface = self._iface()
        if iface is None:
            return None
        source, link = self._source()
        if source == "switch":
            return iface.is_up
        if iface.is_up is False:
            return False  # switched off: no link, whatever SNMP says
        if link is None or link.oper_status in (None, IF_OPER_UNKNOWN):
            return None
        return link.oper_status == IF_STATUS_UP

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        if (iface := self._iface()) is None:
            return {}
        source, link = self._source()
        return {
            "zone": iface.zone,
            "ipv4_assignment": iface.ipv4_assignment,
            "speed": iface.speed,
            "mtu": iface.mtu,
            "enabled": iface.is_up,
            "link_source": source,
            "oper_status": link.oper_status if link else None,
        }


class SophosFirewallRuleSensor(SophosXmlEntity, BinarySensorEntity):
    """Firewall rule enabled/disabled (read-only, used without write access)."""

    _attr_translation_key = "firewall_rule_status"
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    # One entity per rule — often dozens, rarely all of interest.
    _attr_entity_registry_enabled_default = False
    # MAC addresses of unknown devices; the sources are history enough (R67).
    _unrecorded_attributes = frozenset({"members"})

    def __init__(self, coordinator: SophosXmlCoordinator, rule: FirewallRule) -> None:
        super().__init__(coordinator, f"fwrule_{rule.name}", EP_FIREWALL_RULES)
        self._name = rule.name
        self._attr_translation_placeholders = {"name": rule.name}

    def _rule(self) -> FirewallRule | None:
        return (self.xml.firewall_rules or {}).get(self._name)

    @property
    def is_on(self) -> bool | None:
        rule = self._rule()
        return rule.enabled if rule else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        if (rule := self._rule()) is None:
            return {}
        return {
            "action": rule.action,
            "policy_type": rule.policy_type,
            "ip_family": rule.ip_family,
            "sources": list(rule.source_networks),
            "members": rule_members(self.hass, self.coordinator, rule.source_networks),
        }


class SophosPortForwardSensor(SophosXmlEntity, BinarySensorEntity):
    """Whether the NAT rules expose a service on a server (#67), read-only.

    On while at least one enabled forward or loopback rule translates the
    service to the server (see nat.py). On the "Port forwards" device.
    """

    _attr_translation_key = "port_forward"

    def __init__(self, coordinator: SophosXmlCoordinator, item: ExposedService) -> None:
        super().__init__(coordinator, item.unique_suffix, EP_NAT_RULES)
        self._suffix = item.unique_suffix
        self._server = item.server
        self._service = item.service
        self._attr_translation_placeholders = {"name": f"{item.server} · {item.service}"}
        self._attr_device_info = port_forwards_device_info(
            coordinator.hass, coordinator.config_entry
        )

    @property
    def suggested_object_id(self) -> str:
        """The device name ("Port forwards") is prepended by Home Assistant."""
        return f"{self._server} {self._service}"

    def _item(self) -> ExposedService | None:
        return (nat_items(self.xml.nat_rules) or {}).get(self._suffix)

    @property
    def is_on(self) -> bool | None:
        item = self._item()
        return item.is_open if item else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        if (item := self._item()) is None:
            return {}
        return {
            "server": item.server,
            "service": item.service,
            # Shown only: every rule of the capture said "Original" (#67).
            "translated_services": sorted(
                {r.translated_service for r in item.rules if r.translated_service}
            ),
            "inbound_interfaces": sorted({i for r in item.rules for i in r.inbound_interfaces}),
            "ip_family": sorted({r.ip_family for r in item.rules if r.ip_family}),
            "rules": [
                {"name": r.name, "kind": r.kind, "enabled": r.enabled} for r in item.rules
            ],
        }


# ── Syslog and NetFlow ────────────────────────────────────────────────────────


class SophosReceptionSensor(SophosEntity[SophosXmlCoordinator], BinarySensorEntity):
    """Whether what the firewall sends on its own arrives (#125)."""

    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator: SophosXmlCoordinator, key: str, receiver: Receiver) -> None:
        super().__init__(coordinator, key, None)
        self._attr_translation_key = key
        self._receiver = receiver

    @property
    def available(self) -> bool:
        """It arrives whether or not the XML API answers."""
        return True

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(self._receiver.async_on_reception(self.async_write_ha_state))

    @property
    def is_on(self) -> bool | None:
        return self._receiver.receiving


# ── SNMP entities ─────────────────────────────────────────────────────────────


class SophosVPNTunnelSensor(SophosSnmpEntity, BinarySensorEntity):
    """IPsec connection up/down.

    partially-active (some but not all SAs up) counts as on: traffic flows
    for at least part of the connection. The degradation stays visible — and
    alertable — via the ``partially_active`` attribute.
    """

    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_translation_key = "vpn_tunnel_status"

    def __init__(self, coordinator: SophosSnmpCoordinator, tunnel: VpnTunnel) -> None:
        super().__init__(coordinator, f"vpn_{tunnel.index}", EP_TUNNELS)
        self._index = tunnel.index
        self._attr_translation_placeholders = {"name": tunnel.name}

    def _tunnel(self) -> VpnTunnel | None:
        return (self.snmp.tunnels or {}).get(self._index)

    @property
    def is_on(self) -> bool | None:
        if (tunnel := self._tunnel()) is None or tunnel.conn_status is None:
            return None
        return tunnel.conn_status in (VPN_STATUS_ACTIVE, VPN_STATUS_PARTIALLY_ACTIVE)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        if (tunnel := self._tunnel()) is None:
            return {}
        return {
            "conn_status_code": tunnel.conn_status,
            "partially_active": tunnel.conn_status == VPN_STATUS_PARTIALLY_ACTIVE,
            "activated": tunnel.activated == VPN_ACTIVATED,
            "tunnels_configured": tunnel.tunnels_configured,
        }


class SophosHAEnabledSensor(SophosSnmpEntity, BinarySensorEntity):
    """High-availability cluster enabled."""

    _attr_translation_key = "ha_enabled"
    _attr_device_class = BinarySensorDeviceClass.RUNNING
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator: SophosSnmpCoordinator) -> None:
        super().__init__(coordinator, "ha_enabled", EP_HA)

    @property
    def is_on(self) -> bool | None:
        return self.snmp.ha.enabled if self.snmp.ha else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        ha = self.snmp.ha
        return {
            "current_state_code": ha.current_state if ha else None,
            "peer_state_code": ha.peer_state if ha else None,
        }


class SophosPSUSensor(SophosSnmpEntity, BinarySensorEntity):
    """Power supply unit up/down (hardware appliances only)."""

    _attr_device_class = BinarySensorDeviceClass.POWER
    _attr_translation_key = "psu_status"
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator: SophosSnmpCoordinator, psu_key: str) -> None:
        super().__init__(coordinator, f"psu_{psu_key}", EP_HEALTH)
        self._key = psu_key
        self._attr_translation_placeholders = {"psu": psu_key.replace("_", " ")}

    @property
    def is_on(self) -> bool | None:
        return self.snmp.health.psus.get(self._key) if self.snmp.health else None


class SophosWirelessNetworkSensor(SophosXmlEntity, BinarySensorEntity):
    """Wireless network on/off, read-only (without write access; untested)."""

    _attr_translation_key = "wireless_network"

    def __init__(self, coordinator: SophosXmlCoordinator, network: WirelessNetwork) -> None:
        super().__init__(coordinator, f"wlan_{network.hardware_name}", EP_WIRELESS)
        self._hardware = network.hardware_name
        self._attr_translation_placeholders = {"name": network.name}

    def _network(self) -> WirelessNetwork | None:
        return (self.xml.wireless_networks or {}).get(self._hardware)

    @property
    def is_on(self) -> bool | None:
        network = self._network()
        return network.enabled if network else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        network = self._network()
        return {} if network is None else {"ssid": network.ssid, "interface": self._hardware}


class SophosAccessPointSensor(SophosSnmpEntity, BinarySensorEntity):
    """Access point connected to the firewall (sfosDeviceAPStatus; untested)."""

    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_translation_key = "access_point"

    def __init__(self, coordinator: SophosSnmpCoordinator, ap: AccessPoint) -> None:
        super().__init__(coordinator, f"ap_{ap.name}", EP_ACCESS_POINTS)
        self._name = ap.name
        self._attr_translation_placeholders = {"name": ap.name}

    def _ap(self) -> AccessPoint | None:
        return (self.snmp.access_points or {}).get(self._name)

    @property
    def is_on(self) -> bool | None:
        ap = self._ap()
        return ap.connected if ap else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        ap = self._ap()
        if ap is None:
            return {}
        return {"model": ap.model, "ip_address": ap.ip_address, "clients": ap.clients}
