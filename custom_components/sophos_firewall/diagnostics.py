"""Diagnostics for the Sophos Firewall integration.

Credentials, the SNMP community and SNMPv3 user and keys, the firewall's
hostname (it often names the owner or household, #63), the appliance serial
number, all
DHCP lease details (MAC, IP, hostname), MAC host names and addresses
(only counts remain), wireless SSIDs (findable on public
Wi-Fi maps), access-point IP addresses, the names and servers of NAT
rules, and firewall rule names (#127) are redacted. For the static leases
only their number and field names are kept: without them a parser that
read every mapping as one empty lease (#29) looked like any redacted list.
"""
from __future__ import annotations

import time
from dataclasses import asdict
from typing import Any

from homeassistant.components.diagnostics import REDACTED, async_redact_data
from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_USERNAME
from homeassistant.core import HomeAssistant

from . import SophosConfigEntry
from .const import (
    CONF_ALLOWED_USERS,
    CONF_SNMP_COMMUNITY,
    CONF_SNMP_V3_AUTH_KEY,
    CONF_SNMP_V3_PRIV_KEY,
    CONF_SNMP_V3_USER,
)
from .coordinator import SophosCoordinator

TO_REDACT = {
    CONF_PASSWORD,
    CONF_USERNAME,
    CONF_SNMP_COMMUNITY,
    CONF_SNMP_V3_USER,
    CONF_SNMP_V3_AUTH_KEY,
    CONF_SNMP_V3_PRIV_KEY,
    CONF_HOST,
    "serial",
    "ssid",
    "ip_address",
    # NAT rules (#67): the translated destination is a host object, and the
    # wizard puts the server's address in its name.
    "translated_destination",
    # Home Assistant user IDs of the people allowed to switch (#104).
    CONF_ALLOWED_USERS,
    # PROTOTYPE: the firewall's syslog sender address.
    "syslog_source",
}


def _lease_shape(data: dict[str, Any]) -> None:
    """Replace each DHCP server's static leases by their count and field names."""
    for server in (data.get("dhcp_servers") or {}).values():
        leases = server.get("static_leases") or ()
        server["static_leases"] = {
            "count": len(leases),
            "fields": sorted({key for lease in leases for key in lease}),
        }


def _mac_host_shape(data: dict[str, Any]) -> None:
    """Replace the MAC hosts (names and addresses) by counts."""
    hosts = (data.get("mac_hosts") or {}).values()
    data["mac_hosts"] = {
        "count": len(hosts),
        "lists": sum(1 for host in hosts if host.get("is_list")),
        "without_address": sum(1 for host in hosts if not host.get("macs")),
    }


def _nat_rule_shape(data: dict[str, Any]) -> None:
    """Keep what a NAT bug report needs, without the rule names.

    The firewall's NAT wizard names a rule after its server ("DNAT to
    <address>-<server>", "Loopback_NAT#15_DNAT to <address>-<server>",
    capture in #67), so the names give away what translated_destination
    hides (#106 review). A list instead of a dict keyed by name; the
    server itself is redacted through TO_REDACT.

    Service names are replaced too: a user-made service is named after what
    runs behind it, often a product or a game (#106 review). Each name gets
    a placeholder that is stable within one diagnostics file (service_1,
    service_2 ...), so a report still shows which forward and loopback
    share a service, which is what the matching in nat.py depends on.
    "Original" (no translation) stays as it is.
    """
    numbers: dict[str, str] = {}

    def placeholder(name: str) -> str:
        return numbers.setdefault(name, f"service_{len(numbers) + 1}")

    shaped = []
    for rule in (data.get("nat_rules") or {}).values():
        translated = rule.get("translated_service")
        if translated is not None and translated.lower() != "original":
            translated = placeholder(translated)
        shaped.append({
            **rule,
            "name": REDACTED,
            "services": [placeholder(name) for name in rule.get("services") or ()],
            "translated_service": translated,
        })
    data["nat_rules"] = shaped


def _firewall_rule_shape(data: dict[str, Any]) -> None:
    """Replace firewall rule names by placeholders (#127).

    The NAT wizard also creates a firewall rule for each forward, named
    like the NAT rule after its server ("DNAT to <address>-<server>",
    field data in #127), so the names give away what _nat_rule_shape hides.
    Any name can, so all of them are replaced, not only the wizard's: rule_1,
    rule_2 ... in the firewall's order, as key and name. A report still
    tells the rules apart and shows their fields; #63's "keep names" stays
    true for everything else. This is R39 brought forward for firewall rules.
    """
    rules = (data.get("firewall_rules") or {}).values()
    data["firewall_rules"] = {
        f"rule_{number}": {**rule, "name": f"rule_{number}"}
        for number, rule in enumerate(rules, start=1)
    }


def _hostname_shape(data: dict[str, Any]) -> None:
    """Redact the firewall's hostname: XML admin settings and SNMP sysName.

    Blanked field by field: async_redact_data works by key, and "name"
    would also hit every rule, policy and interface name, which a bug
    report needs (#63).
    """
    for block, field in (("admin", "hostname"), ("device", "name")):
        if isinstance(data.get(block), dict) and data[block].get(field) is not None:
            data[block][field] = REDACTED


def _coordinator_diagnostics(coordinator: SophosCoordinator[Any, Any]) -> dict[str, Any]:
    now = time.monotonic()
    endpoints = {}
    for endpoint in coordinator.endpoints:
        fetched = coordinator.fetched_at(endpoint.key)
        endpoints[endpoint.key] = {
            "tier": endpoint.tier.value,
            "enabled": coordinator.endpoint_enabled(endpoint.key),
            "available": coordinator.endpoint_available(endpoint.key),
            "seconds_since_fetch": None if fetched is None else round(now - fetched, 1),
        }
    return {
        "last_update_success": coordinator.last_update_success,
        "last_exception": repr(coordinator.last_exception) if coordinator.last_exception else None,
        "update_interval": str(coordinator.update_interval),
        "endpoints": endpoints,
        "data": _data(coordinator),
    }


def _data(coordinator: SophosCoordinator[Any, Any]) -> dict[str, Any] | None:
    if coordinator.data is None:
        return None
    data: dict[str, Any] = asdict(coordinator.data)
    if "dhcp_servers" in data:
        _lease_shape(data)
    if data.get("mac_hosts") is not None:
        _mac_host_shape(data)
    if data.get("nat_rules") is not None:
        _nat_rule_shape(data)
    if data.get("firewall_rules") is not None:
        _firewall_rule_shape(data)
    _hostname_shape(data)
    return data


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: SophosConfigEntry
) -> dict[str, Any]:
    """Return diagnostics for a config entry."""
    runtime = entry.runtime_data
    snmp: dict[str, Any] | None = None
    if runtime.snmp is not None:
        snmp = {
            **_coordinator_diagnostics(runtime.snmp),
            "is_virtual": runtime.snmp.is_virtual,
        }
    return async_redact_data(
        {
            "entry": {
                "version": entry.version,
                "minor_version": entry.minor_version,
                "data": dict(entry.data),
                "options": dict(entry.options),
            },
            "xml": _coordinator_diagnostics(runtime.xml),
            "snmp": snmp,
            # PROTOTYPE: counters and health only (no addresses, no text).
            "syslog": runtime.syslog.diagnostics() if runtime.syslog else None,
        },
        TO_REDACT,
    )
