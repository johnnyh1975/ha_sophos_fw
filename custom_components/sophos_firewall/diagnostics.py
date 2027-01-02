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

import json
import re
import time
from dataclasses import asdict
from importlib import metadata
from typing import Any

import aio_syslog_netflow as asnf
from homeassistant.components.diagnostics import REDACTED, async_redact_data
from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_USERNAME
from homeassistant.core import HomeAssistant

from . import SophosConfigEntry
from .connection_check import last_check
from .const import (
    CONF_ACCOUNT_NAME,
    CONF_ACCOUNT_PROFILE,
    CONF_ACCOUNT_SNMP_HOST,
    CONF_ACCOUNT_SNMP_RULE,
    CONF_ACCOUNT_SNMP_USER,
    CONF_ACCOUNT_NETFLOW_SERVER,
    CONF_ACCOUNT_SYSLOG_CA,
    CONF_ACCOUNT_SYSLOG_SERVER,
    CONF_ALLOWED_USERS,
    CONF_CERTIFICATE_SHA256,
    CONF_FIREWALL_NAME,
    CONF_PARENTAL_DEVICES,
    CONF_PARENTAL_RULE,
    CONF_PROTECTED_FORWARDS,
    CONF_SETUP_SECRETS,
    CONF_SNMP_COMMUNITY,
    CONF_SNMP_V3_AUTH_KEY,
    CONF_SNMP_V3_PRIV_KEY,
    CONF_SNMP_V3_USER,
    CONF_NETFLOW_SOURCE,
    CONF_SYSLOG_SOURCE,
    CONF_SYSLOG_TLS,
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
    CONF_NETFLOW_SOURCE,
    CONF_SYSLOG_SOURCE,
    CONF_SYSLOG_TLS,  # a private key
    "serial",
    "ssid",
    "ip_address",
    # NAT rules (#67): the translated destination is a host object, and the
    # wizard puts the server's address in its name.
    "translated_destination",
    # Home Assistant user IDs of the people allowed to switch (#104).
    CONF_ALLOWED_USERS,
    # Identifies the device, like a serial (#151).
    CONF_CERTIFICATE_SHA256,
    # The account the setup created (#233): login names on the firewall, and
    # the firewall's own name. What it may change stays readable.
    CONF_ACCOUNT_NAME,
    CONF_ACCOUNT_PROFILE,
    CONF_ACCOUNT_SNMP_HOST,
    CONF_ACCOUNT_SNMP_RULE,
    CONF_ACCOUNT_SNMP_USER,
    CONF_ACCOUNT_NETFLOW_SERVER,
    CONF_ACCOUNT_SYSLOG_CA,
    CONF_ACCOUNT_SYSLOG_SERVER,
    CONF_FIREWALL_NAME,
    CONF_SETUP_SECRETS,
    # Parental control (R12): the children's names, and the rule's name,
    # which the firewall rules show only as placeholders (#127).
    CONF_PARENTAL_DEVICES,
    CONF_PARENTAL_RULE,
    # The protected servers (#67): host objects, which the wizard names
    # after the server's address, as translated_destination above.
    CONF_PROTECTED_FORWARDS,
}


LIBRARY = "aio-syslog-netflow"

# GitHub's archive of one commit: .../archive/<commit>.zip
_ARCHIVE_COMMIT = re.compile(r"/archive/([0-9a-f]{40})\.(?:zip|tar\.gz)$")


def _library() -> dict[str, str | None]:
    """Which syslog/NetFlow library runs, and where the installed one is from.

    Loaded and installed differ when another integration loaded the library
    before Home Assistant replaced it: the old code then runs until the next
    restart. ``loaded`` is the version the library read when it was imported,
    so two builds with the same version number can't be told apart here.

    ``direct_url.json`` exists only for a package that was not installed from
    an index (PEP 610). Only a commit is taken from it: the URL itself can be
    a path on the user's disk or carry a token.

    Reads files, so it runs in the executor.
    """
    found: dict[str, str | None] = {
        "loaded": asnf.__version__, "installed": None, "origin": None, "commit": None,
    }
    try:
        package = metadata.distribution(LIBRARY)
        found["installed"] = package.version
        direct = package.read_text("direct_url.json")
        if direct is None:
            found["origin"] = "package index"
            return found
        found["origin"] = "direct"
        source = json.loads(direct)
        commit = (source.get("vcs_info") or {}).get("commit_id")
        if commit is None and (match := _ARCHIVE_COMMIT.search(source.get("url") or "")):
            commit = match[1]
        # A commit id is hexadecimal; anything else is not passed on.
        if isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40,64}", commit):
            found["commit"] = commit
    except (metadata.PackageNotFoundError, OSError, ValueError, AttributeError, TypeError):
        pass  # a damaged install must not cost the user the whole report
    return found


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

    The original destination and source networks get placeholders the same
    way (network_1 ...): they are host objects that the wizard names after
    their address and server ("192.0.2.117-SERVER_A1" as a reflexive rule's
    source, capture in #67), and opening a server compares them (nat.py).
    """
    numbers: dict[str, str] = {}
    networks: dict[str, str] = {}

    def placeholder(name: str) -> str:
        return numbers.setdefault(name, f"service_{len(numbers) + 1}")

    def network(name: str) -> str:
        return networks.setdefault(name, f"network_{len(networks) + 1}")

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
            "destinations": [network(name) for name in rule.get("destinations") or ()],
            "sources": [network(name) for name in rule.get("sources") or ()],
        })
    data["nat_rules"] = shaped


def _source_kind(name: str, mac_hosts: dict[str, Any] | None) -> str:
    """What a rule's source network is, without its name (#175)."""
    if mac_hosts is None:
        return "unknown"  # MAC hosts not read (option off)
    host = mac_hosts.get(name)
    if host is None:
        return "other"  # an IP host, a group, a network ...
    return "mac_list" if host.get("is_list") else "mac_host"


def _firewall_rule_shape(data: dict[str, Any], mac_hosts: dict[str, Any] | None) -> None:
    """Replace firewall rule names by placeholders (#127).

    The NAT wizard also creates a firewall rule for each forward, named
    like the NAT rule after its server ("DNAT to <address>-<server>",
    field data in #127), so the names give away what _nat_rule_shape hides.
    Any name can, so all of them are replaced, not only the wizard's: rule_1,
    rule_2 ... in the firewall's order, as key and name. A report still
    tells the rules apart and shows their fields; #63's "keep names" stays
    true for everything else. This is R39 brought forward for firewall rules.

    For parental control (#175) a report also shows, from real firewalls,
    whether a Get returns Position and the rule a rule follows, and whether
    MAC hosts or MAC lists serve as sources: the source names become their
    kind (mac_host, mac_list, other), the rule followed becomes its
    placeholder, and the field paths stay (names only, no values).
    """
    rules = list((data.get("firewall_rules") or {}).values())
    placeholders = {rule["name"]: f"rule_{n}" for n, rule in enumerate(rules, start=1)}
    shaped = {}
    for number, rule in enumerate(rules, start=1):
        after = rule.get("after")
        shaped[f"rule_{number}"] = {
            **rule,
            "name": f"rule_{number}",
            "source_networks": [
                _source_kind(name, mac_hosts) for name in rule.get("source_networks") or ()
            ],
            "after": None if after is None else placeholders.get(after, REDACTED),
        }
    data["firewall_rules"] = shaped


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
    # HA's DataUpdateCoordinator sets last_exception on a failure and never
    # clears it on success, so after a recovery it shows an outage of unknown
    # age (field diagnostics 1.5.0b2: "xml_unreachable" beside
    # last_update_success true). Show it only while the error is current.
    current_error = None if coordinator.last_update_success else coordinator.last_exception
    return {
        "last_update_success": coordinator.last_update_success,
        "last_exception": repr(current_error) if current_error else None,
        "update_interval": str(coordinator.update_interval),
        "endpoints": endpoints,
        "data": _data(coordinator),
    }


def _data(coordinator: SophosCoordinator[Any, Any]) -> dict[str, Any] | None:
    if coordinator.data is None:
        return None
    data: dict[str, Any] = asdict(coordinator.data)
    # Read before _mac_host_shape replaces the MAC hosts by counts.
    mac_hosts = data.get("mac_hosts")
    if "dhcp_servers" in data:
        _lease_shape(data)
    if data.get("mac_hosts") is not None:
        _mac_host_shape(data)
    if data.get("nat_rules") is not None:
        _nat_rule_shape(data)
    if data.get("firewall_rules") is not None:
        _firewall_rule_shape(data, mac_hosts)
    _hostname_shape(data)
    return data


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: SophosConfigEntry
) -> dict[str, Any]:
    """Return diagnostics for a config entry."""
    runtime = entry.runtime_data
    check = last_check(hass, entry)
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
            "library": await hass.async_add_executor_job(_library),
            "syslog": None if runtime.syslog is None else runtime.syslog.diagnostics(),
            "netflow": None if runtime.netflow is None else runtime.netflow.diagnostics(),
            # The last *Check the connection*; not run here, it takes up to a
            # minute and would hold up the download.
            "connection_check": None if check is None else check.as_diagnostics(),
        },
        TO_REDACT,
    )
