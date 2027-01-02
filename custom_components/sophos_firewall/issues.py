"""Repair issues (Settings → Repairs) for problems only the user can fix.

Raised for conditions that persist until the user changes something on the
firewall — never for transient outages, which only make entities
unavailable and are logged once:

* ``api_access_denied`` — the firewall answered with status 532/534: the API
  is disabled or Home Assistant's IP address is not on the API allow list.
* ``missing_rights`` — the account's admin profile may not read some of what
  is polled (status 599 for the object type, #233). One issue that lists the
  areas of the profile. A warning: everything else works. Cleared once every
  enabled poll succeeded, or by switching the polls off.
* ``snmp_unreachable`` — the SNMP agent has not answered once since the
  entry was set up, for at least 10 minutes (agent disabled, SNMP not
  allowed in the zone, or a wrong community; an SNMPv2c agent silently
  ignores a wrong community). A warning, not an error: SNMP is optional.
  With SNMPv3 the same issue uses the text ``snmp_unreachable_v3``, which
  names the SNMPv3 user and its passwords instead of a community.
* ``port_forward_overdue`` — a server opened for a while is still open after
  its time, because the firewall refused to close it or did not answer (#67).
  An error: only Home Assistant was to close it. Cleared once it is closed,
  by the next try or by anybody, or opened on purpose.
* ``license_expiring_<module>``, ``license_expired_<module>`` — a
  subscription module runs out within 30 days (a warning) or has expired
  (an error), one issue per module (R3, ``licenses.py``). Each clears once
  the firewall reports the module renewed, or when SNMP or the licence poll
  is switched off. They share the texts ``license_expiring`` and
  ``license_expired``.
* ``certificate_pinned`` — a one-time notice: an entry set up without
  certificate verification before pinning existed now remembers the
  certificate the firewall presented (trust on first use, #151). It shows
  the fingerprint to compare with the firewall. A warning; it stays until
  the user ignores it. Cleared when another certificate is confirmed or the
  entry is disabled or removed. Raised again at every setup while Home
  Assistant still lists it, see ``async_restore_issue``.
* ``certificate_changed`` — the firewall presents another certificate than
  the pinned one, so the XML API is not used (#151). Fixable: the repair
  flow (``repairs.py``) shows both fingerprints and pins the new one once
  the user confirms it. Cleared as soon as the XML API answers again.
* ``full_admin`` — the login may read the firewall's admin accounts, so it is
  a full administrator, far more than the integration needs (#233). A
  warning, looked at once after every start. Cleared once the entry uses
  another account.
* ``after_update`` — the firewall reports another version than before, and
  the check that runs once then found something that does not work (#233).
  A warning that points to *Check the connection* in the options. Cleared by
  the next check without a finding.
* ``typed_names_removed_<action>`` — an automation or script called *Add to
  rule* or *Remove from rule* with a typed rule or host name, which 1.6.0 no
  longer takes (#165). An error: that automation changes nothing any more.
  One issue per action, so each names its own; both share the text
  ``typed_names_removed``. Another name than the warning of 1.5.0 had, or
  someone who ignored that one would never see this. The integration can't
  tell when the automation is changed: the issue is gone after a restart, or
  the user ignores it.

* ``syslog_port_unavailable`` — syslog is switched on, but its port could not
  be opened (#125), with the text ``syslog_no_address`` if the firewall is set
  up by host name and no sender address is given. Tried again at every setup.
* ``syslog_silent`` — no syslog line for an hour. A warning: polling still
  works. Cleared by the next line. Over TLS with the text
  ``syslog_silent_tls``, which names the certificate.
* ``syslog_certificate_expiring`` — the user's own certificate for syslog over
  TLS, or its CA, ends within 30 days (``own_certificate.py``). A warning,
  checked every few minutes while syslog is on. Cleared once it is replaced.
* ``netflow_port_unavailable``, ``netflow_silent`` — the same for NetFlow,
  with the text ``netflow_no_address``.

* ``parental_rule_missing``, ``parental_rule_off``, ``parental_not_blocking``,
  ``parental_not_top``, ``parental_foreign_source`` — the parental-control
  rule (R12, R9a, #175) is gone, is off while it holds blocked devices, does
  not drop or reject, is not the first rule, or holds an object that was not
  picked in the options. Checked after every poll of the firewall rules
  (``parental.py``); each clears once the rule is fixed or parental control
  is turned off. "Not the first rule" and the foreign object are warnings:
  another rule above may not overlap, and the object may be wanted.

Each issue is cleared as soon as the source works again. The module is not
called ``repairs.py``: Home Assistant loads a module of that name as a
repair-flow platform.
"""
from __future__ import annotations

from collections.abc import Collection

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_HOST
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import issue_registry as ir

from .const import DOMAIN, LICENSE_OIDS

ISSUE_API_ACCESS_DENIED = "api_access_denied"
ISSUE_MISSING_RIGHTS = "missing_rights"
ISSUE_SNMP_UNREACHABLE = "snmp_unreachable"
#: Text of the typed-names issues; see typed_names_removed().
ISSUE_TYPED_NAMES_REMOVED = "typed_names_removed"
#: The actions that took typed names until 1.5.0 (#165).
TYPED_NAMES_ACTIONS = ("add_to_rule", "remove_from_rule")


def typed_names_removed(action: str) -> str:
    """The issue kind for typed names in one action."""
    return f"{ISSUE_TYPED_NAMES_REMOVED}_{action}"


_TYPED_NAMES = tuple(typed_names_removed(action) for action in TYPED_NAMES_ACTIONS)
ISSUE_CERTIFICATE_PINNED = "certificate_pinned"
ISSUE_FULL_ADMIN = "full_admin"
ISSUE_PORT_FORWARD_OVERDUE = "port_forward_overdue"
#: Its text when every refusal was for want of a right (and ``_ha_account``, rights.py).
PORT_FORWARD_NOT_ALLOWED_TEXT = "port_forward_overdue_not_allowed"
ISSUE_CERTIFICATE_CHANGED = "certificate_changed"
ISSUE_AFTER_UPDATE = "after_update"
ISSUE_SYSLOG_PORT = "syslog_port_unavailable"
ISSUE_SYSLOG_SILENT = "syslog_silent"
#: Text of ISSUE_SYSLOG_PORT when the firewall's address is a host name.
SYSLOG_NO_ADDRESS_TEXT = "syslog_no_address"
#: Text of ISSUE_SYSLOG_SILENT over TLS, where the certificate can be the reason.
SYSLOG_SILENT_TLS_TEXT = "syslog_silent_tls"
ISSUE_SYSLOG_CERTIFICATE = "syslog_certificate_expiring"
ISSUE_NETFLOW_PORT = "netflow_port_unavailable"
ISSUE_NETFLOW_SILENT = "netflow_silent"
NETFLOW_NO_ADDRESS_TEXT = "netflow_no_address"
ISSUE_PARENTAL_RULE_MISSING = "parental_rule_missing"
ISSUE_PARENTAL_RULE_OFF = "parental_rule_off"
ISSUE_PARENTAL_NOT_BLOCKING = "parental_not_blocking"
ISSUE_PARENTAL_NOT_TOP = "parental_not_top"
ISSUE_PARENTAL_FOREIGN_SOURCE = "parental_foreign_source"
ISSUE_PARENTAL_RULE_OPEN = "parental_rule_open"
PARENTAL_ISSUES = (
    ISSUE_PARENTAL_RULE_MISSING,
    ISSUE_PARENTAL_RULE_OFF,
    ISSUE_PARENTAL_RULE_OPEN,
    ISSUE_PARENTAL_NOT_BLOCKING,
    ISSUE_PARENTAL_NOT_TOP,
    ISSUE_PARENTAL_FOREIGN_SOURCE,
)
ISSUES = (
    ISSUE_API_ACCESS_DENIED,
    ISSUE_MISSING_RIGHTS,
    ISSUE_SNMP_UNREACHABLE,
    ISSUE_CERTIFICATE_PINNED,
    ISSUE_CERTIFICATE_CHANGED,
    ISSUE_FULL_ADMIN,
    ISSUE_AFTER_UPDATE,
    ISSUE_SYSLOG_PORT,
    ISSUE_SYSLOG_SILENT,
    ISSUE_SYSLOG_CERTIFICATE,
    ISSUE_NETFLOW_PORT,
    ISSUE_NETFLOW_SILENT,
    ISSUE_PORT_FORWARD_OVERDUE,
    *_TYPED_NAMES,
    *PARENTAL_ISSUES,
)
#: Issues with a repair flow in repairs.py.
FIXABLE = (ISSUE_CERTIFICATE_CHANGED,)
#: Issues that inform rather than block: shown as warnings.
_WARNINGS: tuple[str, ...] = (
    ISSUE_MISSING_RIGHTS,
    ISSUE_SNMP_UNREACHABLE,
    ISSUE_CERTIFICATE_PINNED,
    ISSUE_FULL_ADMIN,
    ISSUE_AFTER_UPDATE,
    ISSUE_SYSLOG_PORT,
    ISSUE_SYSLOG_SILENT,
    ISSUE_SYSLOG_CERTIFICATE,
    ISSUE_NETFLOW_PORT,
    ISSUE_NETFLOW_SILENT,
    ISSUE_PARENTAL_NOT_TOP,
    ISSUE_PARENTAL_FOREIGN_SOURCE,
)
#: Text of ISSUE_SNMP_UNREACHABLE for an SNMPv3 entry. The issue id stays
#: the same, so an entry never has both.
SNMP_UNREACHABLE_V3_TEXT = "snmp_unreachable_v3"

#: Texts of the licence issues (R3); the issues are per module, see
#: license_issue() and licenses.py.
LICENSE_EXPIRING = "license_expiring"
LICENSE_EXPIRED = "license_expired"


def license_issue(text: str, module: str) -> str:
    """The issue kind of one subscription module."""
    return f"{text}_{module}"


LICENSE_ISSUES = tuple(
    license_issue(text, module)
    for text in (LICENSE_EXPIRING, LICENSE_EXPIRED)
    for module, _, _ in LICENSE_OIDS.values()
)
_WARNINGS = (*_WARNINGS, *(license_issue(LICENSE_EXPIRING, m) for m, _, _ in LICENSE_OIDS.values()))


def issue_id(kind: str, entry: ConfigEntry) -> str:
    """Return the issue id of this kind for one config entry."""
    return f"{kind}_{entry.entry_id}"


@callback
def async_raise_issue(
    hass: HomeAssistant,
    entry: ConfigEntry,
    kind: str,
    *,
    text: str | None = None,
    **placeholders: str,
) -> None:
    """Create (or update) the issue of this kind for the entry.

    ``text`` picks another translation than the one named like the kind.
    """
    severity = ir.IssueSeverity.WARNING if kind in _WARNINGS else ir.IssueSeverity.ERROR
    ir.async_create_issue(
        hass,
        DOMAIN,
        issue_id(kind, entry),
        is_fixable=kind in FIXABLE,
        # Never persistent: Home Assistant adds the domain's issues to every
        # diagnostics download, and a persistent one with its placeholders,
        # here the firewall's address (IssueEntry.to_json in
        # homeassistant/helpers/issue_registry.py, used by
        # components/diagnostics; HA 2025.8 and 2026.12). diagnostics.py
        # can't redact that part.
        is_persistent=False,
        # The repair flow finds the entry by this (repairs.py).
        data={"entry_id": entry.entry_id} if kind in FIXABLE else None,
        severity=severity,
        translation_key=text or kind,
        translation_placeholders={
            "title": entry.title,
            "host": entry.data.get(CONF_HOST, ""),
            **placeholders,
        },
    )


@callback
def async_restore_issue(
    hass: HomeAssistant, entry: ConfigEntry, kind: str, **placeholders: str
) -> None:
    """Raise an issue again if Home Assistant still lists it.

    For a notice raised once: after a restart Home Assistant keeps only its id
    and whether it was ignored, and hides it until it is raised again (review
    of #151). An ignored one stays ignored, a deleted one stays away. It also
    replaces the persistent notice that 1.5.0b1 to rc1 stored with the address.
    """
    if ir.async_get(hass).async_get_issue(DOMAIN, issue_id(kind, entry)) is not None:
        async_raise_issue(hass, entry, kind, **placeholders)


@callback
def async_clear_issue(hass: HomeAssistant, entry: ConfigEntry, kind: str) -> None:
    """Delete the issue of this kind for the entry (no-op if there is none)."""
    ir.async_delete_issue(hass, DOMAIN, issue_id(kind, entry))


@callback
def async_clear_all_issues(
    hass: HomeAssistant, entry: ConfigEntry, *, keep: Collection[str] = ()
) -> None:
    """Delete every issue of the entry (when it is disabled or removed)."""
    for kind in (*ISSUES, *LICENSE_ISSUES):
        if kind not in keep:
            async_clear_issue(hass, entry, kind)
