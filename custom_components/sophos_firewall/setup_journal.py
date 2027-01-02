"""What a setup may have left on the firewall, kept across a restart (#233).

Home Assistant cancels background work when it stops, and its repair notices
of this kind are not stored. So before the first change of a setup, and
before an old account is removed, the objects are written down here: types
and names, no passwords. The record goes when everything is stored in an
entry or taken back. What is still there at the next start becomes a notice,
at every start until the user ignores it.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, Final

from homeassistant.const import CONF_HOST
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.storage import Store
from homeassistant.util.hass_dict import HassKey
from homeassistant.util.ulid import ulid_now

from .const import (
    CONF_ACCOUNT,
    CONF_ACCOUNT_FUNCTIONS,
    CONF_ACCOUNT_NAME,
    CONF_ACCOUNT_NETFLOW_SERVER,
    CONF_ACCOUNT_PROFILE,
    CONF_ACCOUNT_SNMP_HOST,
    CONF_ACCOUNT_SNMP_RULE,
    CONF_ACCOUNT_SNMP_USER,
    CONF_ACCOUNT_SYSLOG_CA,
    CONF_ACCOUNT_SYSLOG_SERVER,
    CONF_SNMP_ENABLED,
    DOMAIN,
    XML_TAG_ACCESS_RULE,
    XML_TAG_ADMIN_PROFILE,
    XML_TAG_CA,
    XML_TAG_FIREWALL_RULE,
    XML_TAG_IP_HOST,
    XML_TAG_NAT_RULE,
    XML_TAG_NETFLOW,
    XML_TAG_SNMP_AGENT,
    XML_TAG_SNMP_USER,
    XML_TAG_SYSLOG_SERVER,
    XML_TAG_USER,
    XML_TAG_ZONE,
)
from .storage import async_save_or_log

#: Texts of the notices: from a setup that was given up, or from an account
#: that is no longer used.
LEFT_SETUP, LEFT_OLD = "setup_leftover", "account_leftover"
#: Not left but missing: NetFlow servers of the user's.
LOST_NETFLOW = "netflow_servers_lost"
#: Neither: a profile in use whose rights may not be the ones chosen, because
#: a change of them was cut off or could not be taken back.
RIGHTS_UNSURE = "rights_unsure"
#: Not objects of ours either: what a deleted or disabled entry would have
#: ended (unfinished.py).
LEFT_OPEN, LEFT_BLOCKED, LEFT_ALLOWED = "left_open", "left_blocked", "left_allowed"

#: (type, name) on the firewall.
Objects = list[tuple[str, str]]

#: Where the web admin console has it; the other types are named themselves.
#: "NetFlow" is the menu entry (seen on SFOS 22.0.1 MR-1, #269); the online
#: help calls the page "NetFlow configuration".
_WHERE: Final = {
    XML_TAG_SNMP_AGENT: "Administration > SNMP",
    XML_TAG_FIREWALL_RULE: "Rules and policies > Firewall rules: {name}",
    XML_TAG_NAT_RULE: "Rules and policies > NAT rules: {name}",
    # Only in records of 1.6.0b1, which opened the zone (#325).
    XML_TAG_ZONE: "Network > Zones: {name} (SNMP)",
    XML_TAG_ACCESS_RULE: "Administration > Device access: {name}",
    XML_TAG_IP_HOST: "Hosts and services > IP host: {name}",
    XML_TAG_SYSLOG_SERVER: "System services > Log settings: {name}",
    XML_TAG_NETFLOW: "Administration > NetFlow: {name}",
    XML_TAG_CA: "Certificates > Certificate authorities: {name}",
}


def account_objects(account: Mapping[str, Any]) -> Objects:
    """What the setup made for this account, in the order it can be removed:
    a profile in use stays on the firewall."""
    objects = [
        (XML_TAG_SYSLOG_SERVER, account.get(CONF_ACCOUNT_SYSLOG_SERVER)),
        (XML_TAG_CA, account.get(CONF_ACCOUNT_SYSLOG_CA)),  # used by the server
        (XML_TAG_NETFLOW, account.get(CONF_ACCOUNT_NETFLOW_SERVER)),
        (XML_TAG_SNMP_USER, account[CONF_ACCOUNT_SNMP_USER]),
        (XML_TAG_ACCESS_RULE, account.get(CONF_ACCOUNT_SNMP_RULE)),
        (XML_TAG_IP_HOST, account.get(CONF_ACCOUNT_SNMP_HOST)),  # used by the rule
        (XML_TAG_USER, account[CONF_ACCOUNT_NAME]),
        (XML_TAG_ADMIN_PROFILE, account[CONF_ACCOUNT_PROFILE]),
    ]
    return [(tag, name) for tag, name in objects if name]


class _Journal:
    def __init__(self, hass: HomeAssistant) -> None:
        self.hass = hass
        self.store: Store[dict[str, Any]] = Store(hass, 1, f"{DOMAIN}.setup", private=True)
        self.records: dict[str, Any] = {}
        #: Records of work that is still going on: no notice yet.
        self.active: set[str] = set()
        self.loaded = False

    async def load(self) -> None:
        if not self.loaded:
            stored = await self.store.async_load() or {}
            self.records = {**stored, **self.records}
            self.loaded = True

    async def save(self) -> None:
        await async_save_or_log(self.store, self.records)


_JOURNAL: HassKey[_Journal] = HassKey(f"{DOMAIN}_setup_journal")


def _journal(hass: HomeAssistant) -> _Journal:
    if _JOURNAL not in hass.data:
        hass.data[_JOURNAL] = _Journal(hass)
    return hass.data[_JOURNAL]


class JournalRecord:
    """The objects of one piece of work."""

    def __init__(
        self, hass: HomeAssistant, host: str, text: str,
        functions: Iterable[str] | None = None, entry_id: str | None = None,
    ) -> None:
        """``functions``: with RIGHTS_UNSURE, what the profile is to allow.
        ``entry_id``: the entry that makes the notice void once it runs again."""
        self._entry_id = entry_id
        self._functions = None if functions is None else sorted(functions)
        self._journal = _journal(hass)
        self._id = f"{text}_{ulid_now()}"
        self._host, self._text = host, text

    async def note(self, objects: Objects, *, required: bool = True) -> None:
        """These may be on the firewall from now on; none: forget the record.

        Raises WriteError if something new can't be written down: then it must
        not be created. ``required=False`` is for work that has to go on.
        """
        journal = self._journal
        await journal.load()
        journal.active.add(self._id)
        known = journal.records.get(self._id, {}).get("objects", [])
        if objects:
            journal.records[self._id] = {
                "host": self._host, "text": self._text, "objects": [list(o) for o in objects],
                **({} if self._functions is None else {"functions": self._functions}),
                **({} if self._entry_id is None else {"entry_id": self._entry_id}),
            }
        elif journal.records.pop(self._id, None) is None:
            return
        if required and any(list(item) not in known for item in objects):
            await journal.store.async_save(journal.records)
        else:
            await journal.save()

    async def finish(self, left: Objects) -> None:
        """The work is over; what stays becomes a notice."""
        await self.note(left, required=False)
        self._journal.active.discard(self._id)
        if left:
            _raise(self._journal.hass, self._id, self._host, self._text, left)


async def async_report_left(
    hass: HomeAssistant, host: str, left: Objects, text: str = LEFT_SETUP,
    entry_id: str | None = None,
) -> None:
    """A notice for objects that nobody takes care of any more, or none."""
    if left:
        await JournalRecord(hass, host, text, entry_id=entry_id).finish(left)


async def async_forget_entry(hass: HomeAssistant, entry_id: str) -> None:
    """Take back the notices that hold only while this entry doesn't run."""
    journal = _journal(hass)
    await journal.load()
    gone = [key for key, record in journal.records.items() if record.get("entry_id") == entry_id]
    for key in gone:
        del journal.records[key]
        ir.async_delete_issue(hass, DOMAIN, key)
    if gone:
        await journal.save()


async def async_raise_leftovers(
    hass: HomeAssistant, *, snmp_host: str | None = None,
    rights_set: tuple[str, str] | None = None,
) -> None:
    """Notices for what is left, unless the user ignored them.

    What an account uses is left out, also in notices that are shown already:
    they would tell the user to remove the account that works. ``snmp_host``
    is the firewall of an SNMP user stored just now that got through without a
    rule of its own: one that an earlier try left may be what lets it. ``rights_set``
    is (host, profile) of an account whose rights are as chosen since just now.
    """
    journal = _journal(hass)
    await journal.load()
    registry = ir.async_get(hass)
    changed = False
    for key, record in list(journal.records.items()):
        if key in journal.active:
            continue
        # Home Assistant may have stopped between storing an account and
        # closing its record.
        host = record["host"].lower()  # DNS ignores the case
        entries = [
            entry for entry in hass.config_entries.async_entries(DOMAIN)
            if entry.data[CONF_HOST].lower() == host
        ]
        used = [
            item for entry in entries if CONF_ACCOUNT in entry.data
            for item in account_objects(entry.data[CONF_ACCOUNT])
        ]
        objects = [(tag, name) for tag, name in record["objects"]]
        # There is one agent, needed by any entry with SNMP. A zone is needed
        # if the SNMP user it was opened for is.
        needed = set()
        if any(entry.options.get(CONF_SNMP_ENABLED, False) for entry in entries):
            needed.add(XML_TAG_SNMP_AGENT)
        if snmp_host is not None and snmp_host.lower() == host:
            needed |= {XML_TAG_ACCESS_RULE, XML_TAG_IP_HOST}
        if any(tag == XML_TAG_SNMP_USER and (tag, name) in used for tag, name in objects):
            needed.add(XML_TAG_ZONE)
        left = [
            (tag, name) for tag, name in objects
            if (tag, name) not in used
            and tag not in needed
        ]
        if record["text"] == RIGHTS_UNSURE:
            # The other way round: it matters only while an account uses the
            # profile, and not if Home Assistant stopped right after storing
            # the entry with these very functions.
            left = [
                item for item in objects
                if any(
                    item in account_objects(account)
                    and sorted(account[CONF_ACCOUNT_FUNCTIONS]) != record["functions"]
                    for entry in entries if (account := entry.data.get(CONF_ACCOUNT))
                )
                and (rights_set is None or (host, item[1]) != (rights_set[0].lower(), rights_set[1]))
            ]
        issue = registry.async_get_issue(DOMAIN, key)
        if not left or (issue is not None and issue.dismissed_version is not None):
            del journal.records[key]
            ir.async_delete_issue(hass, DOMAIN, key)
            changed = True
        else:
            if left != objects:
                record["objects"] = [list(item) for item in left]
                changed = True
            _raise(hass, key, record["host"], record["text"], left)
    if changed:
        await journal.save()


@callback
def _raise(hass: HomeAssistant, key: str, host: str, text: str, left: Objects) -> None:
    ir.async_create_issue(
        # Neither persistent nor named after the host: Home Assistant puts
        # both into every diagnostics download (see issues.py).
        hass, DOMAIN, key,
        is_fixable=False, is_persistent=False, severity=ir.IssueSeverity.WARNING,
        translation_key=text,
        translation_placeholders={
            "host": host,
            "objects": "\n".join(
                f"- {_WHERE.get(tag, tag + ': {name}').format(name=name)}" for tag, name in left
            ),
        },
    )
