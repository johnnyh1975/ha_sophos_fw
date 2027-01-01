"""Parental control: the integration's own block rule (R12, R9a, #175).

The admin prepares one firewall rule on the firewall (action Drop or
Reject, at the top, nothing else in it) and picks it in the options, with
the MAC hosts and MAC lists that get an "Internet access" switch. The
integration manages the rule's source networks and its status
(``SophosClient.set_internet_access``).

The checks here run after every poll and raise repair issues when blocking
can't work as the switches show it (R9a). They only read.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from datetime import timedelta
from typing import TYPE_CHECKING

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback

from .const import (
    CONF_PARENTAL_DEVICES,
    CONF_PARENTAL_PAUSE_MINUTES,
    CONF_PARENTAL_RULE,
    CONF_PARENTAL_SELECT,
    DEFAULT_PARENTAL_PAUSE_MINUTES,
    DOMAIN,
    EP_FIREWALL_RULES,
)
from .coordinator import SophosXmlCoordinator
from .issues import (
    ISSUE_PARENTAL_FOREIGN_SOURCE,
    ISSUE_PARENTAL_NOT_BLOCKING,
    ISSUE_PARENTAL_NOT_TOP,
    ISSUE_PARENTAL_RULE_MISSING,
    ISSUE_PARENTAL_RULE_OFF,
    ISSUE_PARENTAL_RULE_OPEN,
    PARENTAL_ISSUES,
    async_clear_issue,
    async_raise_issue,
)
from .models import FirewallRule, MacHost, XmlData
from .rights import WriteFunction, may_change

if TYPE_CHECKING:
    from .switch import SophosInternetAccessSwitch

#: Rule actions that block (Sophos API docs, firewall rule: Accept, Drop,
#: Reject; compared case-insensitively).
BLOCKING_ACTIONS = frozenset({"drop", "reject"})


def parental_rule(entry: ConfigEntry) -> str | None:
    """The name of the block rule picked in the options, if any.

    None without *Allow changes*: then nothing may write the rule, and its
    checks are off too.
    """
    if not may_change(entry, WriteFunction.RULES):
        return None
    rule = entry.options.get(CONF_PARENTAL_RULE)
    return rule or None


def parental_devices(entry: ConfigEntry) -> tuple[str, ...]:
    """The MAC hosts and MAC lists picked for a switch (empty without a rule)."""
    if parental_rule(entry) is None:
        return ()
    return tuple(entry.options.get(CONF_PARENTAL_DEVICES, ()))


def parental_pause(entry: ConfigEntry) -> timedelta:
    """How long the "Pause" button blocks (R19)."""
    minutes = entry.options.get(CONF_PARENTAL_PAUSE_MINUTES, DEFAULT_PARENTAL_PAUSE_MINUTES)
    return timedelta(minutes=int(minutes))


def parental_select(entry: ConfigEntry) -> bool:
    """Whether each child also gets the select with timed choices (R19)."""
    return bool(entry.options.get(CONF_PARENTAL_SELECT, False))


def parental_items(
    entry: ConfigEntry, prefix: str
) -> Callable[[XmlData], dict[str, MacHost] | None]:
    """The MAC hosts and lists that get parental-control entities, keyed for
    ``DynamicFamily`` (one per child and platform: switch, button, select).

    Only objects with addresses: an empty MAC list has nothing to block.
    """
    chosen = frozenset(parental_devices(entry))

    def items(data: XmlData) -> dict[str, MacHost] | None:
        if data.mac_hosts is None:
            return None
        return {
            f"{prefix}{name}": host
            for name, host in data.mac_hosts.items()
            if name in chosen and host.macs
        }

    return items


def internet_access_signal(entry: ConfigEntry, name: str) -> str:
    """Dispatcher signal: the "Internet access" switch of ``name`` was added."""
    return f"{DOMAIN}_internet_access_{entry.entry_id}_{name}"


def _mac(text: str) -> str:
    """A MAC address in one notation, for comparing (the firewall's may vary)."""
    return "".join(ch for ch in text.lower() if ch in "0123456789abcdef")


def overlaps(hosts: Mapping[str, MacHost], chosen: Iterable[str]) -> list[str]:
    """The chosen single MAC hosts whose address is also in a chosen MAC list.

    Such a device would have two switches that can disagree: its own shows
    "allowed" while the list blocks it (#175). The options refuse them.
    """
    picked = [hosts[name] for name in chosen if name in hosts]
    in_lists = {_mac(mac) for host in picked if host.is_list for mac in host.macs}
    return sorted(
        host.name for host in picked
        if not host.is_list and any(_mac(mac) in in_lists for mac in host.macs)
    )


def lists_with(hosts: Mapping[str, MacHost], host: MacHost) -> list[str]:
    """The MAC lists that contain the address of a single MAC host (#150)."""
    macs = {_mac(mac) for mac in host.macs}
    return sorted(
        other.name for other in hosts.values()
        if other.is_list and any(_mac(mac) in macs for mac in other.macs)
    )


def blocked_by(entry: ConfigEntry, data: XmlData, host: MacHost) -> list[str] | None:
    """The block rule's sources that cover this MAC host while the rule is on.

    Its own object, and every MAC list with its address. A source nobody
    picked in the options counts too: it blocks all the same. None while the
    rule or the MAC hosts are not known.
    """
    rule = (data.firewall_rules or {}).get(parental_rule(entry) or "")
    if rule is None or data.mac_hosts is None:
        return None
    if rule.enabled is False:
        return []
    covering = {host.name, *lists_with(data.mac_hosts, host)}
    return [source for source in rule.source_networks if source in covering]


@callback
def stranded(
    rules: Mapping[str, FirewallRule],
    old_rule: str | None,
    old_devices: Iterable[str],
    new_rule: str,
    new_devices: Iterable[str],
) -> list[str]:
    """Blocked children who would lose their switch with a new choice.

    Those in the old rule's sources while it is on, that the new choice no
    longer covers: another rule, no rule, or not chosen any more. They would
    stay offline with nothing in Home Assistant to let them back in (#185
    review), so the options refuse the change until they are allowed.
    """
    rule = rules.get(old_rule or "")
    if rule is None or rule.enabled is False:
        return []
    keep = set(new_devices) if new_rule == old_rule else set()
    return [
        name for name in rule.source_networks
        if name in set(old_devices) and name not in keep
    ]


@callback
def blocked_children(
    entry: ConfigEntry, switches: Mapping[str, SophosInternetAccessSwitch]
) -> list[str]:
    """Children who are offline now, by the block rule and their switch."""
    rules = entry.runtime_data.xml.data.firewall_rules or {}
    rule = rules.get(parental_rule(entry) or "")
    if rule is not None and rule.enabled is False:  # switched off it blocks nobody
        return []
    return sorted(name for name, switch in switches.items() if switch.is_on is False)


@callback
def children_in_the_way(entry: ConfigEntry) -> tuple[str, list[str]] | None:
    """(form error, names) of children who must not lose their switch now.

    For changes that take every switch: the right, Allow changes or a source
    goes. Somebody blocked would stay offline with nothing in Home Assistant
    to let them back in (#185 review), and somebody "allowed for a while"
    would never be blocked again (#192 review).
    """
    runtime = getattr(entry, "runtime_data", None)
    switches: dict[str, SophosInternetAccessSwitch] = (
        {} if runtime is None else runtime.internet_access
    )
    if switches and (blocked := blocked_children(entry, switches)):
        return "parental_still_blocked", blocked
    if timed := sorted(name for name, switch in switches.items() if switch.end_owed):
        return "parental_timer_running", timed
    return None


def async_check_rule(
    hass: HomeAssistant, entry: ConfigEntry, coordinator: SophosXmlCoordinator
) -> None:
    """Raise or clear the parental-control repair issues (R9a).

    Nothing changes while the rules could not be read: a failed poll is no
    reason to raise or clear anything.
    """
    rule_name = parental_rule(entry)
    if rule_name is None:
        for kind in PARENTAL_ISSUES:
            async_clear_issue(hass, entry, kind)
        return
    data = coordinator.data
    if (
        data is None
        or data.firewall_rules is None
        or not coordinator.endpoint_available(EP_FIREWALL_RULES)
    ):
        return
    rule = data.firewall_rules.get(rule_name)
    found: dict[str, dict[str, str]] = {}
    if rule is None:
        found[ISSUE_PARENTAL_RULE_MISSING] = {}
    else:
        found |= _rule_problems(rule, parental_devices(entry))
    for kind in PARENTAL_ISSUES:
        if kind in found:
            async_raise_issue(hass, entry, kind, rule=rule_name, **found[kind])
        else:
            async_clear_issue(hass, entry, kind)


def _rule_problems(rule: FirewallRule, devices: tuple[str, ...]) -> dict[str, dict[str, str]]:
    """What keeps the rule from blocking the way the switches show it."""
    found: dict[str, dict[str, str]] = {}
    blocked = [name for name in rule.source_networks if name in devices]
    if blocked and rule.enabled is False:
        found[ISSUE_PARENTAL_RULE_OFF] = {"devices": ", ".join(blocked)}
    # On without source networks: SFOS reads that as "Any" (field data SFOS
    # 22.0.3, #175), so it blocks every device of the source zone while all
    # switches show "allowed" (#185 review). The integration never writes
    # it that way; it can only be found like this.
    if rule.enabled is True and not rule.source_networks:
        found[ISSUE_PARENTAL_RULE_OPEN] = {}
    if rule.action is not None and rule.action.lower() not in BLOCKING_ACTIONS:
        found[ISSUE_PARENTAL_NOT_BLOCKING] = {"action": rule.action}
    # The first rule is sent as Position "Top", every other one as "After"
    # the rule before it (field data SFOS 22.0.3, all 18 rules, #175).
    if rule.position is not None and rule.position.lower() != "top":
        found[ISSUE_PARENTAL_NOT_TOP] = {"after": rule.after or ""}
    if foreign := [name for name in rule.source_networks if name not in devices]:
        found[ISSUE_PARENTAL_FOREIGN_SOURCE] = {"objects": ", ".join(foreign)}
    return found
