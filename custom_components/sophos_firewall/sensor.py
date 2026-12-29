"""Sensor platform for the Sophos Firewall integration."""
from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from aio_syslog_netflow import Event
from homeassistant.components.sensor import (
    RestoreSensor,
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import (
    PERCENTAGE,
    EntityCategory,
    UnitOfDataRate,
    UnitOfPower,
    UnitOfInformation,
    UnitOfTemperature,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.device_registry import format_mac
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.typing import StateType
from homeassistant.util import dt as dt_util

from . import SophosConfigEntry
from .const import (
    CONF_SNMP_ENABLED,
    CONF_SYSLOG_ENABLED,
    EP_BACKUP,
    EP_ACCESS_POINTS,
    EP_CPU,
    EP_DEVICE,
    EP_DHCP_SERVERS,
    EP_FIREWALL_RULES,
    EP_HA,
    EP_HEALTH,
    EP_INTERFACES,
    EP_LICENSES,
    EP_MAC_HOSTS,
    EP_NAT_RULES,
    EP_POE,
    EP_SERVICES,
    EP_STATS,
    EP_TRAFFIC,
    EP_WEB_FILTER,
    LICENSE_OIDS,
    LICENSE_OK_STATES,
    LICENSE_STATES,
    SERVICE_OIDS,
    SERVICE_RUNNING_STATE,
    SERVICE_STATES,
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
from .devices import entry_device
from .mac_hosts import (
    async_remove_stale_mac_host_devices,
    device_identifier,
    mac_host_device_info,
)
from .parental import blocked_by, lists_with, parental_devices, parental_rule
from .nat import ExposedService, nat_items
from .nat import ForwardedServer
from .port_forwards import (
    PortForwardFollower,
    async_remove_port_forwards_device,
    forward_items,
    port_forwards_device_info,
)
from .rights import WriteFunction, may_change
from .syslog_receiver import SyslogReceiver, source_address, valid_address
from .models import (
    AccessPoint,
    DhcpServer,
    InterfaceTraffic,
    License,
    MacHost,
    PoePort,
    SnmpData,
    XmlData,
)

_LOGGER = logging.getLogger(__name__)

PARALLEL_UPDATES = 0


# ── Descriptions ──────────────────────────────────────────────────────────────


@dataclass(frozen=True, kw_only=True)
class SophosXmlSensorDescription(SensorEntityDescription):
    """Sensor fed by the XML coordinator."""

    endpoint: str
    value_fn: Callable[[XmlData], StateType]


@dataclass(frozen=True, kw_only=True)
class SophosSnmpSensorDescription(SensorEntityDescription):
    """Sensor fed by the SNMP coordinator."""

    endpoint: str
    value_fn: Callable[[SnmpData], StateType]


def _stat(field: str) -> Callable[[SnmpData], StateType]:
    def _value(data: SnmpData) -> StateType:
        return getattr(data.stats, field) if data.stats else None

    return _value


_unknown_logged: set[tuple[str, str]] = set()


def _enum_state(key: str, value: str | None, options: list[str]) -> str | None:
    """Map a firewall value to an ENUM state ("Allow" → "allow").

    A value outside ``options`` becomes None (HA rejects it for ENUM sensors)
    and is logged once, so a new SFOS value can be reported and added.
    """
    if value is None:
        return None
    state = value.strip().lower()
    if state in options:
        return state
    if (key, value) not in _unknown_logged:
        _unknown_logged.add((key, value))
        _LOGGER.warning(
            "Unknown value %r for %s — please report it at "
            "https://github.com/johnnyh1975/ha_sophos_fw/issues",
            value, key,
        )
    return None


def _code_state(key: str, code: int | None, states: tuple[str, ...]) -> str | None:
    """Map an SNMP enumeration code to its ENUM state (unknown codes → None, logged once)."""
    if code is None:
        return None
    if 0 <= code < len(states):
        return states[code]
    return _enum_state(key, str(code), [])


# Both values seen on SFOS 22 (diagnostics of a real firewall).
WEB_FILTER_ACTIONS = ["allow", "deny"]
# Assumed from the SFOS web UI; the API documentation does not list them.
BACKUP_FREQUENCIES = ["never", "daily", "weekly", "monthly"]


def _default_web_filter_action(data: XmlData) -> StateType:
    """DefaultAction of the policy named '…default…', else of the first policy."""
    policies = list((data.web_filter_policies or {}).values())
    if not policies:
        return None
    policy = next((p for p in policies if "default" in p.name.lower()), policies[0])
    return _enum_state("web_filter_default_action", policy.default_action, WEB_FILTER_ACTIONS)


def _backup_frequency(data: XmlData) -> StateType:
    frequency = data.backup.frequency if data.backup else None
    return _enum_state("backup_frequency", frequency, BACKUP_FREQUENCIES)


XML_SENSORS: tuple[SophosXmlSensorDescription, ...] = (
    SophosXmlSensorDescription(
        key="web_filter_default_action",
        translation_key="web_filter_default_action",
        device_class=SensorDeviceClass.ENUM,
        options=WEB_FILTER_ACTIONS,
        endpoint=EP_WEB_FILTER,
        value_fn=_default_web_filter_action,
    ),
    SophosXmlSensorDescription(
        key="backup_frequency",
        translation_key="backup_frequency",
        device_class=SensorDeviceClass.ENUM,
        options=BACKUP_FREQUENCIES,
        entity_category=EntityCategory.DIAGNOSTIC,
        entity_registry_enabled_default=False,
        endpoint=EP_BACKUP,
        value_fn=_backup_frequency,
    ),
)

SNMP_SENSORS: tuple[SophosSnmpSensorDescription, ...] = (
    SophosSnmpSensorDescription(
        key="memory_percent", translation_key="memory_percent",
        native_unit_of_measurement=PERCENTAGE, state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
        endpoint=EP_STATS, value_fn=_stat("memory_percent"),
    ),
    SophosSnmpSensorDescription(
        key="disk_percent", translation_key="disk_percent",
        native_unit_of_measurement=PERCENTAGE, state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
        endpoint=EP_STATS, value_fn=_stat("disk_percent"),
    ),
    SophosSnmpSensorDescription(
        key="swap_percent", translation_key="swap_percent",
        entity_registry_enabled_default=False,
        native_unit_of_measurement=PERCENTAGE, state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
        endpoint=EP_STATS, value_fn=_stat("swap_percent"),
    ),
    SophosSnmpSensorDescription(
        key="http_hits", translation_key="http_hits",
        state_class=SensorStateClass.TOTAL_INCREASING,
        endpoint=EP_STATS, value_fn=_stat("http_hits"),
    ),
    SophosSnmpSensorDescription(
        key="smtp_hits", translation_key="smtp_hits",
        entity_registry_enabled_default=False,
        state_class=SensorStateClass.TOTAL_INCREASING,
        endpoint=EP_STATS, value_fn=_stat("smtp_hits"),
    ),
    SophosSnmpSensorDescription(
        key="ftp_hits", translation_key="ftp_hits",
        entity_registry_enabled_default=False,
        state_class=SensorStateClass.TOTAL_INCREASING,
        endpoint=EP_STATS, value_fn=_stat("ftp_hits"),
    ),
    SophosSnmpSensorDescription(
        key="imap_hits", translation_key="imap_hits",
        entity_registry_enabled_default=False,
        state_class=SensorStateClass.TOTAL_INCREASING,
        endpoint=EP_STATS, value_fn=_stat("imap_hits"),
    ),
    SophosSnmpSensorDescription(
        key="pop3_hits", translation_key="pop3_hits",
        entity_registry_enabled_default=False,
        state_class=SensorStateClass.TOTAL_INCREASING,
        endpoint=EP_STATS, value_fn=_stat("pop3_hits"),
    ),
    SophosSnmpSensorDescription(
        key="live_users", translation_key="live_users",
        state_class=SensorStateClass.MEASUREMENT,
        endpoint=EP_STATS, value_fn=_stat("live_users"),
    ),
)

# Created only once the appliance reports a value (never on virtual appliances).
HARDWARE_SENSORS: tuple[SophosSnmpSensorDescription, ...] = (
    SophosSnmpSensorDescription(
        key="cpu_temperature", translation_key="cpu_temperature",
        device_class=SensorDeviceClass.TEMPERATURE,
        native_unit_of_measurement=UnitOfTemperature.CELSIUS,
        state_class=SensorStateClass.MEASUREMENT, suggested_display_precision=1,
        entity_category=EntityCategory.DIAGNOSTIC,
        endpoint=EP_HEALTH,
        value_fn=lambda d: d.health.cpu_temperature_c if d.health else None,
    ),
    SophosSnmpSensorDescription(
        key="npu_temperature", translation_key="npu_temperature",
        device_class=SensorDeviceClass.TEMPERATURE,
        native_unit_of_measurement=UnitOfTemperature.CELSIUS,
        state_class=SensorStateClass.MEASUREMENT, suggested_display_precision=1,
        entity_category=EntityCategory.DIAGNOSTIC,
        endpoint=EP_HEALTH,
        value_fn=lambda d: d.health.npu_temperature_c if d.health else None,
    ),
)

# Created once the agent reports a value; removed once it confirmably reports
# none (e.g. "not available" for the web category version on SFOS 22).
VERSION_SENSORS: tuple[SophosSnmpSensorDescription, ...] = (
    SophosSnmpSensorDescription(
        key="ips_version", translation_key="ips_version",
        entity_category=EntityCategory.DIAGNOSTIC, entity_registry_enabled_default=False,
        endpoint=EP_DEVICE, value_fn=lambda d: d.device.ips_version if d.device else None,
    ),
    SophosSnmpSensorDescription(
        key="webcat_version", translation_key="webcat_version",
        entity_category=EntityCategory.DIAGNOSTIC, entity_registry_enabled_default=False,
        endpoint=EP_DEVICE, value_fn=lambda d: d.device.webcat_version if d.device else None,
    ),
)


@dataclass(frozen=True, kw_only=True)
class SophosTrafficSensorDescription(SensorEntityDescription):
    """One traffic value of an interface (IF-MIB)."""

    value_fn: Callable[[InterfaceTraffic], float | int | None]
    enabled_for_xml_interfaces: bool


TRAFFIC_SENSORS: tuple[SophosTrafficSensorDescription, ...] = (
    SophosTrafficSensorDescription(
        key="rx_rate", translation_key="traffic_rx_rate",
        device_class=SensorDeviceClass.DATA_RATE,
        native_unit_of_measurement=UnitOfDataRate.BITS_PER_SECOND,
        suggested_unit_of_measurement=UnitOfDataRate.MEGABITS_PER_SECOND,
        suggested_display_precision=2, state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda t: t.in_bps, enabled_for_xml_interfaces=True,
    ),
    SophosTrafficSensorDescription(
        key="tx_rate", translation_key="traffic_tx_rate",
        device_class=SensorDeviceClass.DATA_RATE,
        native_unit_of_measurement=UnitOfDataRate.BITS_PER_SECOND,
        suggested_unit_of_measurement=UnitOfDataRate.MEGABITS_PER_SECOND,
        suggested_display_precision=2, state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda t: t.out_bps, enabled_for_xml_interfaces=True,
    ),
    SophosTrafficSensorDescription(
        key="rx_bytes", translation_key="traffic_rx_bytes",
        device_class=SensorDeviceClass.DATA_SIZE,
        native_unit_of_measurement=UnitOfInformation.BYTES,
        suggested_unit_of_measurement=UnitOfInformation.GIGABYTES,
        suggested_display_precision=2, state_class=SensorStateClass.TOTAL_INCREASING,
        value_fn=lambda t: t.in_octets, enabled_for_xml_interfaces=False,
    ),
    SophosTrafficSensorDescription(
        key="tx_bytes", translation_key="traffic_tx_bytes",
        device_class=SensorDeviceClass.DATA_SIZE,
        native_unit_of_measurement=UnitOfInformation.BYTES,
        suggested_unit_of_measurement=UnitOfInformation.GIGABYTES,
        suggested_display_precision=2, state_class=SensorStateClass.TOTAL_INCREASING,
        value_fn=lambda t: t.out_octets, enabled_for_xml_interfaces=False,
    ),
)


# ── Setup ─────────────────────────────────────────────────────────────────────


async def async_setup_entry(
    hass: HomeAssistant,
    entry: SophosConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up sensors."""
    runtime = entry.runtime_data
    async_add_static_entities(
        hass, entry, "sensor", async_add_entities,
        [
            *(SophosXmlSensor(runtime.xml, desc) for desc in XML_SENSORS),
            SophosOpenPortForwardsSensor(runtime.xml),
        ],
    )
    if parental_rule(entry) is not None:
        async_add_static_entities(
            hass, entry, "sensor", async_add_entities, [SophosParentalBlockedSensor(runtime.xml)]
        )
    else:  # parental control off: no "Blocked" sensor
        async_remove_entities(hass, entry, "sensor", [PARENTAL_BLOCKED])
    if not entry.options.get(CONF_SYSLOG_ENABLED, False):
        async_remove_entities(hass, entry, "sensor", [LAST_FAILED_LOGIN])
    elif runtime.syslog is not None:
        async_add_entities([SophosLastFailedLoginSensor(runtime.xml, runtime.syslog)])
    async_setup_dynamic_entities(
        hass, entry, runtime.xml, "sensor", async_add_entities,
        [
            DynamicFamily("dhcp_leases_", EP_DHCP_SERVERS, _dhcp_items, SophosDHCPLeaseSensor),
            DynamicFamily("machost_", EP_MAC_HOSTS, _mac_host_items, SophosMacHostSensor),
            *(
                [DynamicFamily(
                    CLOSES_AT_PREFIX, EP_NAT_RULES, forward_items(entry, CLOSES_AT_PREFIX),
                    SophosPortForwardClosesAtSensor,
                )] if may_change(entry, WriteFunction.RULES) else []
            ),
        ],
    )
    if not may_change(entry, WriteFunction.RULES):
        async_remove_stale_entities(hass, entry, "sensor", CLOSES_AT_PREFIX, (), remove_all=True)
    xml = runtime.xml
    async_remove_port_forwards_device(hass, entry, xml)
    async_remove_stale_mac_host_devices(hass, entry, xml)
    entry.async_on_unload(
        xml.async_add_listener(lambda: async_remove_stale_mac_host_devices(hass, entry, xml))
    )

    if (snmp := runtime.snmp) is None:
        if not entry.options.get(CONF_SNMP_ENABLED, False):
            _async_remove_snmp_entities(hass, entry)
        return
    async_add_static_entities(
        hass, entry, "sensor", async_add_entities,
        [
            *(SophosSnmpSensor(snmp, desc) for desc in SNMP_SENSORS),
            SophosServicesSummarySensor(snmp),
            SophosLicensesSummarySensor(snmp),
            SophosUptimeSensor(snmp),
            SophosHAStateSensor(snmp),
            SophosHAPeerStateSensor(snmp),
            *(SophosServiceSensor(snmp, key, name) for key, name in SERVICE_OIDS.values()),
            *(SophosLicenseSensor(snmp, key, name) for key, name, _ in LICENSE_OIDS.values()),
        ],
    )

    def xml_interfaces() -> set[str] | None:
        """Interfaces the XML API lists; None while not known yet.

        Unknown only if the XML interface fetch has not succeeded yet. Then
        the traffic entities wait: enabled-by-default is decided once, when
        an entity is created, so PortA/PortB would stay disabled for good.
        With XML interface polling switched off there is nothing to wait for.
        """
        if not runtime.xml.endpoint_configured(EP_INTERFACES):
            return set()
        data = runtime.xml.data
        if data is None or data.interfaces is None:
            return None
        # SNMP reports the device name; the XML Name can be user-defined.
        return {iface.hardware or iface.name for iface in data.interfaces.values()}

    # CPU and interface traffic come from standard MIBs; entities appear for
    # what the agent reports. Traffic sensors of interfaces the XML API does
    # not list (VLANs, wireless networks, tunnels, …) are created disabled.
    async_setup_dynamic_entities(
        hass, entry, snmp, "sensor", async_add_entities,
        [
            DynamicFamily("sensor_cpu_usage", EP_CPU, _cpu_usage_items, SophosCpuUsageSensor),
            # Access points and PoE (untested): entities only for rows the
            # agent reports; removed after three walks without them.
            DynamicFamily(
                "ap_clients_", EP_ACCESS_POINTS,
                lambda d: None if d.access_points is None
                else {f"ap_clients_{n}": ap for n, ap in d.access_points.items()},
                SophosAccessPointClientsSensor, trust_empty=True, confirm_missing=True,
            ),
            DynamicFamily(
                "poe_", EP_POE,
                lambda d: None if d.poe is None else {f"poe_{n}": port for n, port in d.poe.items()},
                SophosPoeSensor, trust_empty=True, confirm_missing=True,
            ),
            DynamicFamily(
                "sensor_cpu_core_", EP_CPU, _cpu_core_items, SophosCpuCoreSensor,
                confirm_missing=True,
            ),
            *(
                DynamicFamily(
                    f"traffic_{desc.key}_", EP_TRAFFIC, _traffic_items(desc.key, xml_interfaces),
                    _traffic_factory(desc, xml_interfaces), confirm_missing=True,
                )
                for desc in TRAFFIC_SENSORS
            ),
        ],
    )
    # Hardware sensors appear once the appliance reports a value and never
    # disappear because a single reading is missing (a failed fan may drop
    # out of the table — its sensor must stay so alerts can fire).
    # Version sensors are removed once the agent reported no value for
    # EMPTY_CONFIRMATIONS successful fetches in a row: the value is a fixed
    # property of the firmware, not a transient reading.
    async_setup_dynamic_entities(
        hass, entry, snmp, "sensor", async_add_entities,
        [
            DynamicFamily("sensor_fan_", EP_HEALTH, _fan_items, SophosFanSensor, remove_stale=False),
            *(
                DynamicFamily(
                    f"sensor_{desc.key}", desc.endpoint, _present(desc), SophosSnmpSensor,
                    remove_stale=False,
                )
                for desc in HARDWARE_SENSORS
            ),
            *(
                DynamicFamily(
                    f"sensor_{desc.key}", desc.endpoint, _present(desc), SophosSnmpSensor,
                    trust_empty=True,
                )
                for desc in VERSION_SENSORS
            ),
        ],
    )


@callback
def _async_remove_snmp_entities(hass: HomeAssistant, entry: SophosConfigEntry) -> None:
    """Remove every SNMP sensor: SNMP was switched off in the options.

    Configuration-driven, like switching off a single source; without it the
    entities stayed "unavailable" for good. Not done when SNMP is on but
    could not be initialised — that is not the user's choice.
    """
    async_remove_entities(
        hass, entry, "sensor",
        [
            *(f"sensor_{desc.key}" for desc in (*SNMP_SENSORS, *HARDWARE_SENSORS, *VERSION_SENSORS)),
            "sensor_services_summary", "sensor_licenses_summary", "sensor_uptime",
            "ha_current_state", "ha_peer_state", "sensor_cpu_usage",
        ],
    )
    for prefix in (
        "service_", "license_", "sensor_cpu_core_", "traffic_", "sensor_fan_",
        "ap_clients_", "poe_",
    ):
        async_remove_stale_entities(hass, entry, "sensor", prefix, (), remove_all=True)


def _cpu_usage_items(data: SnmpData) -> dict[str, None] | None:
    if data.cpu is None:
        return None
    return {"sensor_cpu_usage": None} if data.cpu else {}


def _cpu_core_items(data: SnmpData) -> dict[str, str] | None:
    return None if data.cpu is None else {f"sensor_cpu_core_{core}": core for core in data.cpu}


def _traffic_items(
    key: str, xml_interfaces: Callable[[], set[str] | None]
) -> Callable[[SnmpData], dict[str, str] | None]:
    def _items(data: SnmpData) -> dict[str, str] | None:
        if data.traffic is None or xml_interfaces() is None:
            return None
        return {f"traffic_{key}_{name}": name for name in data.traffic}

    return _items


def _traffic_factory(
    desc: SophosTrafficSensorDescription, xml_interfaces: Callable[[], set[str] | None]
) -> Callable[[SophosSnmpCoordinator, str], SophosTrafficSensor]:
    def _factory(coordinator: SophosSnmpCoordinator, name: str) -> SophosTrafficSensor:
        enabled = desc.enabled_for_xml_interfaces and name in (xml_interfaces() or set())
        return SophosTrafficSensor(coordinator, desc, name, enabled_default=enabled)

    return _factory


def _dhcp_items(data: XmlData) -> dict[str, DhcpServer] | None:
    if data.dhcp_servers is None:
        return None
    return {f"dhcp_leases_{name}": server for name, server in data.dhcp_servers.items()}


def _mac_host_items(data: XmlData) -> dict[str, MacHost] | None:
    """MAC hosts with at least one address; one without gets no device."""
    if data.mac_hosts is None:
        return None
    return {f"machost_{name}": host for name, host in data.mac_hosts.items() if host.macs}


def _fan_items(data: SnmpData) -> dict[str, str] | None:
    return None if data.health is None else {f"sensor_{key}": key for key in data.health.fans}


def _present(
    desc: SophosSnmpSensorDescription,
) -> Callable[[SnmpData], dict[str, SophosSnmpSensorDescription]]:
    """Items callback: the sensor exists once its value was reported."""

    def _items(data: SnmpData) -> dict[str, SophosSnmpSensorDescription]:
        return {f"sensor_{desc.key}": desc} if desc.value_fn(data) is not None else {}

    return _items


# ── Description-based sensors ─────────────────────────────────────────────────


class SophosXmlSensor(SophosXmlEntity, SensorEntity):
    """Sensor described by a SophosXmlSensorDescription."""

    entity_description: SophosXmlSensorDescription

    def __init__(
        self, coordinator: SophosXmlCoordinator, description: SophosXmlSensorDescription
    ) -> None:
        super().__init__(coordinator, f"sensor_{description.key}", description.endpoint)
        self.entity_description = description

    @property
    def native_value(self) -> StateType:
        return self.entity_description.value_fn(self.xml)


class SophosSnmpSensor(SophosSnmpEntity, SensorEntity):
    """Sensor described by a SophosSnmpSensorDescription."""

    entity_description: SophosSnmpSensorDescription

    def __init__(
        self, coordinator: SophosSnmpCoordinator, description: SophosSnmpSensorDescription
    ) -> None:
        super().__init__(coordinator, f"sensor_{description.key}", description.endpoint)
        self.entity_description = description

    @property
    def native_value(self) -> StateType:
        return self.entity_description.value_fn(self.snmp)


# ── XML sensors ───────────────────────────────────────────────────────────────


class SophosDHCPLeaseSensor(SophosXmlEntity, SensorEntity):
    """DHCP server state ("on"/"off") with its static leases as attributes.

    The lease list is not recorded: it holds every MAC, IP and hostname, and
    HA stores no attributes at all for a state whose attributes exceed 16 KiB
    (about 170 leases).
    """

    _attr_translation_key = "dhcp_leases"
    _unrecorded_attributes = frozenset({"leases"})
    _attr_device_class = SensorDeviceClass.ENUM
    _attr_options = ["off", "on"]

    def __init__(self, coordinator: SophosXmlCoordinator, server: DhcpServer) -> None:
        super().__init__(coordinator, f"dhcp_leases_{server.name}", EP_DHCP_SERVERS)
        self._name = server.name
        self._attr_translation_placeholders = {"server": server.name}

    def _server(self) -> DhcpServer | None:
        return (self.xml.dhcp_servers or {}).get(self._name)

    @property
    def native_value(self) -> str | None:
        server = self._server()
        if server is None or server.running is None:
            return None
        return "on" if server.running else "off"

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        if (server := self._server()) is None:
            return {}
        return {
            "server_name": server.name,
            "interface": server.interface,
            "default_lease_time": server.default_lease_time,
            "max_lease_time": server.max_lease_time,
            "lease_count": len(server.static_leases),
            "leases": [dict(lease) for lease in server.static_leases],
        }


class SophosMacHostSensor(SophosXmlEntity, SensorEntity):
    """The address(es) of a MAC host object, on the host's own device.

    State: the MAC address of a single host, the number of addresses of a
    MAC list. See mac_hosts.py for the device. A single host also says which
    MAC lists it is in and, with parental control, what blocks it: its own
    switch, if it has one, can't show a block that comes from a list (#150).
    """

    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator: SophosXmlCoordinator, host: MacHost) -> None:
        super().__init__(coordinator, f"machost_{host.name}", EP_MAC_HOSTS)
        self._name = host.name
        self._is_list = host.is_list
        self._attr_translation_key = "mac_host_list" if host.is_list else "mac_host"
        self._attr_device_info = mac_host_device_info(
            coordinator.hass, coordinator.config_entry, host
        )

    @property
    def suggested_object_id(self) -> str:
        """The device name (the host) is prepended by Home Assistant."""
        return "mac_addresses" if self._is_list else "mac_address"

    def _host(self) -> MacHost | None:
        return (self.xml.mac_hosts or {}).get(self._name)

    @property
    def native_value(self) -> StateType:
        if (host := self._host()) is None or not host.macs:
            return None
        if self._is_list:
            return len(host.macs)
        return format_mac(host.macs[0])

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        if (host := self._host()) is None:
            return {}
        attrs: dict[str, Any] = {
            "sophos_name": host.name,
            "description": host.description,
            "mac_addresses": [format_mac(mac) for mac in host.macs],
        }
        if not host.is_list:
            attrs["mac_lists"] = lists_with(self.xml.mac_hosts or {}, host)
            if parental_rule(self.coordinator.config_entry):
                attrs["blocked_by"] = blocked_by(self.coordinator.config_entry, self.xml, host)
        return attrs


class SophosOpenPortForwardsSensor(SophosXmlEntity, SensorEntity):
    """How many servers and services the NAT rules expose now (#67).

    The list of them is in the attribute ``open``; see nat.py for what
    counts as open. On the "Port forwards" device.
    """

    _attr_translation_key = "open_port_forwards"
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: SophosXmlCoordinator) -> None:
        super().__init__(coordinator, "nat_open_forwards", EP_NAT_RULES)
        self._attr_device_info = port_forwards_device_info(
            coordinator.hass, coordinator.config_entry
        )

    @property
    def suggested_object_id(self) -> str:
        """The device name ("Port forwards") is prepended by Home Assistant."""
        return "open"

    def _open(self) -> list[ExposedService] | None:
        items = nat_items(self.xml.nat_rules)
        return None if items is None else [item for item in items.values() if item.is_open]

    @property
    def native_value(self) -> StateType:
        found = self._open()
        return None if found is None else len(found)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        found = self._open() or []
        return {"open": [f"{item.server} · {item.service}" for item in found]}


CLOSES_AT_PREFIX = "natcloses_"


class SophosPortForwardClosesAtSensor(PortForwardFollower, SensorEntity):
    """When the port forwards of a server close by themselves (#67).

    Empty while no timer runs. Next to the switch on a dashboard, it says
    that an opening is temporary, which the switch's attribute hides.
    """

    _attr_translation_key = "port_forward_closes_at"
    _attr_device_class = SensorDeviceClass.TIMESTAMP
    # Out of the way on the device page, where every server without a timer
    # would show "Unknown"; still there for a dashboard (#287 review).
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator: SophosXmlCoordinator, item: ForwardedServer) -> None:
        super().__init__(coordinator, CLOSES_AT_PREFIX, item)

    @property
    def suggested_object_id(self) -> str:
        """The device name ("Port forwards") is prepended by Home Assistant."""
        return f"{self._server} closes at"

    @property
    def native_value(self) -> datetime | None:
        switch = self._switch()
        if switch is None or not switch.is_on:
            # Closed on the firewall meanwhile: no time next to a closed
            # switch (#287 review). The timer then ends without a write.
            return None
        timed = switch.timed
        return timed.until if timed is not None and not timed.revert_to else None


PARENTAL_BLOCKED = "parental_blocked"


class SophosParentalBlockedSensor(SophosXmlEntity, SensorEntity):
    """How many of the parental-control devices are blocked now (R12).

    A device counts while it is in the block rule and the rule is on. The
    attribute ``blocked`` names them as their devices are called in Home
    Assistant, so a dashboard shows who is offline at a glance.
    """

    _attr_translation_key = PARENTAL_BLOCKED
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: SophosXmlCoordinator) -> None:
        super().__init__(coordinator, PARENTAL_BLOCKED, EP_FIREWALL_RULES)

    def _blocked(self) -> list[str] | None:
        entry = self.coordinator.config_entry
        name = parental_rule(entry)
        rule = (self.xml.firewall_rules or {}).get(name or "")
        if rule is None:
            return None
        if rule.enabled is False:
            return []
        devices = parental_devices(entry)
        blocked: list[str] = []
        for source in rule.source_networks:
            if source not in devices:
                continue
            device = entry_device(self.hass, entry, device_identifier(entry, source))
            blocked.append((device.name_by_user or device.name or source) if device else source)
        return blocked

    @property
    def native_value(self) -> StateType:
        blocked = self._blocked()
        return None if blocked is None else len(blocked)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"blocked": self._blocked() or []}


# ── SNMP sensors ──────────────────────────────────────────────────────────────


LAST_FAILED_LOGIN = "last_failed_admin_login"


class SophosLastFailedLoginSensor(SophosEntity[SophosXmlCoordinator], RestoreSensor):
    """The address of the last event "Failed admin sign-ins" (event.py).

    The event's own dialog shows the address only among its attributes.
    "Unknown" until the first event, and when the line may carry a made-up
    address: an older address would then look like the latest one.
    """

    _attr_translation_key = LAST_FAILED_LOGIN

    def __init__(self, coordinator: SophosXmlCoordinator, syslog: SyslogReceiver) -> None:
        super().__init__(coordinator, LAST_FAILED_LOGIN, None)
        self._syslog = syslog

    @property
    def available(self) -> bool:
        """Syslog arrives whether or not the XML API answers."""
        return True

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        if (last := await self.async_get_last_sensor_data()) is not None:
            self._attr_native_value = valid_address(last.native_value)
        self.async_on_remove(self._syslog.async_on_failed_logins(self._async_failed))

    @callback
    def _async_failed(self, event: Event) -> None:
        self._attr_native_value = source_address(event)
        self.async_write_ha_state()


class SophosFanSensor(SophosSnmpEntity, SensorEntity):
    """Speed of one fan (hardware appliances only)."""

    # "RPM" kept verbatim: changing the unit string would break existing statistics.
    _attr_native_unit_of_measurement = "RPM"
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_suggested_display_precision = 0
    _attr_translation_key = "fan_speed"
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_entity_registry_enabled_default = False

    def __init__(self, coordinator: SophosSnmpCoordinator, fan_key: str) -> None:
        super().__init__(coordinator, f"sensor_{fan_key}", EP_HEALTH)
        self._key = fan_key
        self._attr_translation_placeholders = {"fan": fan_key.replace("_", " ")}

    @property
    def native_value(self) -> int | None:
        return self.snmp.health.fans.get(self._key) if self.snmp.health else None


class SophosServicesSummarySensor(SophosSnmpEntity, SensorEntity):
    """Number of running services; all states as attributes.

    No unit: v1.0.x used "/ 21 running", which is not a unit (the total is
    the ``total`` attribute now).
    """

    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_translation_key = "services_summary"

    def __init__(self, coordinator: SophosSnmpCoordinator) -> None:
        super().__init__(coordinator, "sensor_services_summary", EP_SERVICES)

    @property
    def native_value(self) -> int | None:
        codes = [code for code in (self.snmp.services or {}).values() if code is not None]
        if not codes:  # no service reported a state: unknown, not "0 running"
            return None
        return sum(1 for code in codes if code == SERVICE_RUNNING_STATE)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        services = self.snmp.services or {}
        names = {key: friendly for key, friendly in SERVICE_OIDS.values()}
        running: list[str] = []
        stopped: list[str] = []
        details: dict[str, int | None] = {}
        for key, code in services.items():
            friendly = names.get(key, key)
            details[friendly] = code
            (running if code == SERVICE_RUNNING_STATE else stopped).append(friendly)
        return {
            "total": len(services),
            "running": sorted(running),
            "stopped": sorted(stopped),
            "details": details,
        }


def _parse_expiry(value: str) -> datetime | None:
    for fmt in ("%b %d %Y", "%b  %d %Y"):
        try:
            return datetime.strptime(value.strip(), fmt)
        except ValueError:
            continue
    return None


class SophosLicensesSummarySensor(SophosSnmpEntity, SensorEntity):
    """Number of valid subscriptions; details as attributes.

    No unit: v1.0.x used "/ 9 OK" (the total is the ``total`` attribute now).
    """

    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_translation_key = "licenses_summary"

    def __init__(self, coordinator: SophosSnmpCoordinator) -> None:
        super().__init__(coordinator, "sensor_licenses_summary", EP_LICENSES)

    @property
    def native_value(self) -> int | None:
        codes = [
            lic.status_code for lic in (self.snmp.licenses or {}).values()
            if lic.status_code is not None
        ]
        if not codes:  # no license reported a status: unknown, not "0 OK"
            return None
        return sum(1 for code in codes if code in LICENSE_OK_STATES)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        licenses = self.snmp.licenses or {}
        ok: list[str] = []
        problem: list[str] = []
        details: list[dict[str, Any]] = []
        expiries: list[tuple[datetime, str]] = []
        for lic in licenses.values():
            details.append(
                {"name": lic.name, "status_code": lic.status_code, "expiry": lic.expiry_date}
            )
            (ok if lic.status_code in LICENSE_OK_STATES else problem).append(lic.name)
            if lic.expiry_date and (parsed := _parse_expiry(lic.expiry_date)):
                expiries.append((parsed, lic.expiry_date))
        return {
            "total": len(licenses),
            "ok": sorted(ok),
            "problem": sorted(problem),
            "next_expiry": min(expiries)[1] if expiries else None,
            "details": sorted(details, key=lambda d: d["name"]),
        }


class SophosUptimeSensor(SophosSnmpEntity, SensorEntity):
    """Time of the last boot, derived from the reported uptime.

    v1.0.x showed the uptime as text ("75 d 6 h") plus a seconds attribute —
    a new state every 30 s, i.e. one recorder row per poll. The boot time only
    changes on a reboot. It is recomputed on every poll but only replaced when
    it moved by more than BOOT_TIME_TOLERANCE (poll timing and the agent's
    clock make it jitter by a second or two).
    """

    _attr_translation_key = "uptime"
    _attr_device_class = SensorDeviceClass.TIMESTAMP
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    BOOT_TIME_TOLERANCE = timedelta(seconds=60)

    def __init__(self, coordinator: SophosSnmpCoordinator) -> None:
        super().__init__(coordinator, "sensor_uptime", EP_STATS)
        self._boot_time: datetime | None = None

    def _reported_boot_time(self) -> datetime | None:
        stats = self.snmp.stats
        fetched = self.coordinator.fetched_at(EP_STATS)
        if stats is None or stats.uptime_seconds is None or fetched is None:
            return None
        # The uptime was valid when it was fetched, not now.
        age = time.monotonic() - fetched
        boot = dt_util.utcnow() - timedelta(seconds=age + stats.uptime_seconds)
        return boot.replace(microsecond=0)

    @property
    def native_value(self) -> datetime | None:
        reported = self._reported_boot_time()
        if reported is None:
            self._boot_time = None
        elif self._boot_time is None or abs(reported - self._boot_time) > self.BOOT_TIME_TOLERANCE:
            self._boot_time = reported
        return self._boot_time


# sfosXGHAStats HaState
_HA_STATE_MAP: dict[int, str] = {
    0: "not_applicable",
    1: "auxiliary",
    2: "standalone",
    3: "primary",
    4: "faulty",
    5: "ready",
}


class _SophosHAStateBase(SophosSnmpEntity, SensorEntity):
    _attr_device_class = SensorDeviceClass.ENUM
    _attr_options = list(_HA_STATE_MAP.values())
    _field: str

    def __init__(self, coordinator: SophosSnmpCoordinator) -> None:
        super().__init__(coordinator, self._attr_translation_key or "", EP_HA)

    def _code(self) -> int | None:
        return getattr(self.snmp.ha, self._field) if self.snmp.ha else None

    @property
    def native_value(self) -> str | None:
        code = self._code()
        return None if code is None else _HA_STATE_MAP.get(code)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"state_code": self._code()}


class SophosHAStateSensor(_SophosHAStateBase):
    """This node's role in the HA cluster."""

    _attr_translation_key = "ha_current_state"
    _field = "current_state"


class SophosHAPeerStateSensor(_SophosHAStateBase):
    """The peer node's role in the HA cluster."""

    _attr_translation_key = "ha_peer_state"
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_entity_registry_enabled_default = False
    _field = "peer_state"


# ── Standard-MIB sensors (CPU, interface traffic) ─────────────────────────────


class SophosCpuUsageSensor(SophosSnmpEntity, SensorEntity):
    """Average load of all cores (hrProcessorLoad: 1-minute average each)."""

    _attr_translation_key = "cpu_usage"
    _attr_native_unit_of_measurement = PERCENTAGE
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_suggested_display_precision = 0

    def __init__(self, coordinator: SophosSnmpCoordinator, _item: None = None) -> None:
        super().__init__(coordinator, "sensor_cpu_usage", EP_CPU)

    @property
    def native_value(self) -> float | None:
        loads = [load for load in (self.snmp.cpu or {}).values() if load is not None]
        return round(sum(loads) / len(loads), 1) if loads else None


class SophosCpuCoreSensor(SophosSnmpEntity, SensorEntity):
    """Load of one core."""

    _attr_translation_key = "cpu_core"
    _attr_native_unit_of_measurement = PERCENTAGE
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_suggested_display_precision = 0
    _attr_entity_registry_enabled_default = False

    def __init__(self, coordinator: SophosSnmpCoordinator, core: str) -> None:
        super().__init__(coordinator, f"sensor_cpu_core_{core}", EP_CPU)
        self._core = core
        self._attr_translation_placeholders = {"core": core}

    @property
    def native_value(self) -> int | None:
        return (self.snmp.cpu or {}).get(self._core)


class SophosTrafficSensor(SophosSnmpEntity, SensorEntity):
    """Receive/transmit rate or byte counter of one interface."""

    entity_description: SophosTrafficSensorDescription

    def __init__(
        self,
        coordinator: SophosSnmpCoordinator,
        description: SophosTrafficSensorDescription,
        interface: str,
        *,
        enabled_default: bool,
    ) -> None:
        super().__init__(coordinator, f"traffic_{description.key}_{interface}", EP_TRAFFIC)
        self.entity_description = description
        self._interface = interface
        self._attr_translation_placeholders = {"name": interface}
        self._attr_entity_registry_enabled_default = enabled_default

    @property
    def native_value(self) -> float | int | None:
        traffic = (self.snmp.traffic or {}).get(self._interface)
        return None if traffic is None else self.entity_description.value_fn(traffic)


# ── Per-service and per-license sensors (disabled by default) ─────────────────


class SophosServiceSensor(SophosSnmpEntity, SensorEntity):
    """State of one firewall service (ServiceStatsType)."""

    _attr_translation_key = "service"
    _attr_device_class = SensorDeviceClass.ENUM
    _attr_options = list(SERVICE_STATES)
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_entity_registry_enabled_default = False

    def __init__(self, coordinator: SophosSnmpCoordinator, key: str, name: str) -> None:
        super().__init__(coordinator, f"service_{key}", EP_SERVICES)
        self._key = key
        self._attr_translation_placeholders = {"name": name}

    def _code(self) -> int | None:
        return (self.snmp.services or {}).get(self._key)

    @property
    def native_value(self) -> str | None:
        return _code_state(f"service {self._key}", self._code(), SERVICE_STATES)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"state_code": self._code()}


class SophosLicenseSensor(SophosSnmpEntity, SensorEntity):
    """Subscription status of one license module; expiry as attribute."""

    _attr_translation_key = "license"
    _attr_device_class = SensorDeviceClass.ENUM
    _attr_options = list(LICENSE_STATES)
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_entity_registry_enabled_default = False

    def __init__(self, coordinator: SophosSnmpCoordinator, key: str, name: str) -> None:
        super().__init__(coordinator, f"license_{key}", EP_LICENSES)
        self._key = key
        self._attr_translation_placeholders = {"name": name}

    def _license(self) -> License | None:
        return (self.snmp.licenses or {}).get(self._key)

    @property
    def native_value(self) -> str | None:
        lic = self._license()
        return (
            None if lic is None
            else _code_state(f"license {self._key}", lic.status_code, LICENSE_STATES)
        )

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        lic = self._license()
        expiry = _parse_expiry(lic.expiry_date) if lic and lic.expiry_date else None
        return {
            "status_code": lic.status_code if lic else None,
            "expiry_date": expiry.date().isoformat() if expiry else None,
        }


class SophosAccessPointClientsSensor(SophosSnmpEntity, SensorEntity):
    """Clients connected to an access point (sfosDeviceAPClientCount; untested)."""

    _attr_translation_key = "access_point_clients"
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: SophosSnmpCoordinator, ap: AccessPoint) -> None:
        super().__init__(coordinator, f"ap_clients_{ap.name}", EP_ACCESS_POINTS)
        self._name = ap.name
        self._attr_translation_placeholders = {"name": ap.name}

    @property
    def native_value(self) -> int | None:
        ap = (self.snmp.access_points or {}).get(self._name)
        return ap.clients if ap else None


class SophosPoeSensor(SophosSnmpEntity, SensorEntity):
    """Power drawn on a PoE port (sfosPoEPowerUsage, mW → W; untested)."""

    _attr_translation_key = "poe_power"
    _attr_device_class = SensorDeviceClass.POWER
    _attr_native_unit_of_measurement = UnitOfPower.WATT
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_suggested_display_precision = 1

    def __init__(self, coordinator: SophosSnmpCoordinator, port: PoePort) -> None:
        super().__init__(coordinator, f"poe_{port.label}", EP_POE)
        self._label = port.label
        self._attr_translation_placeholders = {"port": port.label}

    def _port(self) -> PoePort | None:
        return (self.snmp.poe or {}).get(self._label)

    @property
    def native_value(self) -> float | None:
        port = self._port()
        return port.usage_w if port else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        port = self._port()
        return {} if port is None else {"enabled": port.enabled, "limit_w": port.limit_w}
