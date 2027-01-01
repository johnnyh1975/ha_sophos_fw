"""What only Home Assistant would have ended: open for a while, allowed for a
while, or blocked.

A change that takes the switches away asks for it first (``in_the_way``).
Home Assistant's own *Delete* and *Disable* can't be refused. What they leave
behind becomes a notice that names it, and comes back after a restart
(second independent review of 1.6.0).

A plain unload is none of this: after a reload or a restart the switches go
on with their timers from the restore data.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from homeassistant.const import CONF_HOST
from homeassistant.core import HomeAssistant
from homeassistant.util.hass_dict import HassKey

from .const import (
    DOMAIN,
    EP_FIREWALL_RULES,
    EP_MAC_HOSTS,
    EP_NAT_RULES,
    XML_TAG_FIREWALL_RULE,
    XML_TAG_NAT_RULE,
)
from .parental import blocked_children, children_in_the_way, parental_rule
from .port_forwards import timed_forwards
from .setup_journal import (
    LEFT_ALLOWED,
    LEFT_BLOCKED,
    LEFT_OPEN,
    Objects,
    async_report_left,
)

if TYPE_CHECKING:
    from homeassistant.config_entries import ConfigEntry

    from .switch import SophosInternetAccessSwitch, SophosPortForwardSwitch

#: By entry ID, from its last unload: what it left, by the text of the notice.
_LEFT: HassKey[dict[str, dict[str, Objects]]] = HassKey(f"{DOMAIN}_unfinished")


def in_the_way(entry: ConfigEntry) -> tuple[str, list[str]] | None:
    """(form error, names) of what has to be ended before every switch goes."""
    if names := timed_forwards(entry):
        return "port_forward_timer_running", names
    return children_in_the_way(entry)


@dataclass(frozen=True, slots=True)
class Switches:
    """The switches of an entry, kept while its platforms are unloaded.

    They are asked only afterwards: a tap that was still waiting is dropped
    with the unload, and the timer it had replaced counts again (#320).
    """

    entry: ConfigEntry
    forwards: dict[str, SophosPortForwardSwitch]
    children: dict[str, SophosInternetAccessSwitch]

    @classmethod
    def of(cls, entry: ConfigEntry) -> Switches:
        runtime = entry.runtime_data
        return cls(entry, dict(runtime.port_forwards), dict(runtime.internet_access))

    def left(self) -> dict[str, Objects]:
        """What nobody ends any more, by the text of the notice.

        Named as the rule to change on the firewall, with the server or the
        children in brackets.
        """
        rule = parental_rule(self.entry) or ""
        blocked = blocked_children(self.entry, self.children)
        allowed = sorted(name for name, switch in self.children.items() if switch.end_owed)
        # A paused child is blocked, and named only as that.
        allowed = [name for name in allowed if name not in blocked]
        found: dict[str, Objects] = {
            LEFT_OPEN: [
                (XML_TAG_NAT_RULE, f"{name} ({server})")
                for server, switch in sorted(self.forwards.items()) if switch.end_owed
                for name in switch.rules_to_close
            ],
            LEFT_BLOCKED: [(XML_TAG_FIREWALL_RULE, f"{rule} ({', '.join(blocked)})")]
            if blocked else [],
            LEFT_ALLOWED: [(XML_TAG_FIREWALL_RULE, f"{rule} ({', '.join(allowed)})")]
            if allowed else [],
        }
        return {text: objects for text, objects in found.items() if objects}


async def async_unloaded(hass: HomeAssistant, switches: Switches) -> None:
    """The entry was unloaded: say what stays if it was disabled, and keep it
    in case it is deleted now."""
    entry, xml = switches.entry, switches.entry.runtime_data.xml
    kept = hass.data.setdefault(_LEFT, {})
    # Unloaded again before everything was read: where the switches were not
    # back yet, what the unload before found still holds.
    unread = {
        LEFT_OPEN: xml.fetched_at(EP_NAT_RULES) is None,
        **dict.fromkeys((LEFT_BLOCKED, LEFT_ALLOWED), any(
            xml.fetched_at(key) is None for key in (EP_FIREWALL_RULES, EP_MAC_HOSTS)
        )),
    }
    left = switches.left() | {
        text: objects for text, objects in kept.get(entry.entry_id, {}).items() if unread[text]
    }
    kept[entry.entry_id] = left
    if entry.disabled_by is not None:
        await _async_report(hass, entry, left)


async def async_removed(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """The entry was deleted: raise the notices, unless disabling it did."""
    left = hass.data.get(_LEFT, {}).pop(entry.entry_id, {})
    if entry.disabled_by is None:
        await _async_report(hass, entry, left)


async def _async_report(
    hass: HomeAssistant, entry: ConfigEntry, left: dict[str, Objects]
) -> None:
    for text, objects in left.items():
        await async_report_left(hass, entry.data[CONF_HOST], objects, text, entry.entry_id)
