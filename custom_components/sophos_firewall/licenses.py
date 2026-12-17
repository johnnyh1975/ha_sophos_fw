"""Repair issues for subscriptions that are about to expire or have (R3, #66).

The SNMP agent reports each subscription module's status and expiry date
(``sfosXGLicenseDetails`` in SFOS-FIREWALL-MIB: SubscriptionStatusType and
the ``...LicExpiryDate`` strings). After every SNMP poll:

* a module that is subscribed or evaluating and runs out within
  ``LICENSE_WARNING_DAYS`` days raises ``license_expiring_<module>``,
  a warning;
* a module the firewall reports as expired raises ``license_expired_<module>``,
  an error.

One issue per module, so the user can ignore one module (say, a
subscription dropped on purpose) and still hear about the others. Each
clears when the firewall reports the module renewed. Modules never
subscribed (none, not subscribed, deactivated) raise nothing.

The date format is the one the agent returns, ``Dec 31 2999`` (field data:
SFOS 22.0.3 home licence, every module "evaluating" until 2999, 12.12.2026).
A real date close to expiry has not been seen on a device yet: the parser
also accepts a padded day (``Mar  1 2027``); an unreadable date raises
nothing.
"""
from __future__ import annotations

from datetime import date, datetime

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.util import dt as dt_util

from .const import EP_LICENSES, LICENSE_OK_STATES
from .coordinator import SophosSnmpCoordinator
from .issues import (
    LICENSE_EXPIRED,
    LICENSE_EXPIRING,
    LICENSE_ISSUES,
    async_clear_issue,
    async_raise_issue,
    license_issue,
)

#: Lead time of the expiry warning. Sophos sends its own renewal reminders
#: from 30 days before (roadmap R3: "about 30 days").
LICENSE_WARNING_DAYS = 30
#: SubscriptionStatusType expired(4) (SFOS-FIREWALL-MIB).
LICENSE_EXPIRED_STATE = 4


def parse_expiry(value: str) -> date | None:
    """The expiry date as the agent writes it, or None if unreadable."""
    for fmt in ("%b %d %Y", "%b  %d %Y"):
        try:
            return datetime.strptime(value.strip(), fmt).date()
        except ValueError:
            continue
    return None


@callback
def async_check_licenses(
    hass: HomeAssistant, entry: ConfigEntry, coordinator: SophosSnmpCoordinator | None
) -> None:
    """Raise or clear the licence issues of the entry.

    All are cleared without SNMP or with the licence poll switched off.
    Nothing changes while the licences could not be read: a failed poll is
    no reason to raise or clear anything.
    """
    if coordinator is None or not coordinator.endpoint_enabled(EP_LICENSES):
        for kind in LICENSE_ISSUES:
            async_clear_issue(hass, entry, kind)
        return
    data = coordinator.data
    if data is None or data.licenses is None or not coordinator.endpoint_available(EP_LICENSES):
        return
    today = dt_util.now().date()
    found: dict[str, dict[str, str]] = {}
    for key, lic in data.licenses.items():
        expiry = parse_expiry(lic.expiry_date) if lic.expiry_date else None
        placeholders = {
            "name": lic.name,
            "date": expiry.isoformat() if expiry else "",
        }
        if lic.status_code == LICENSE_EXPIRED_STATE:
            found[license_issue(LICENSE_EXPIRED, key)] = placeholders
        elif (
            lic.status_code in LICENSE_OK_STATES
            and expiry is not None
            and (days := (expiry - today).days) <= LICENSE_WARNING_DAYS
        ):
            found[license_issue(LICENSE_EXPIRING, key)] = {
                **placeholders, "days": str(max(days, 0)),
            }
    for kind in LICENSE_ISSUES:
        if kind in found:
            text = LICENSE_EXPIRED if kind.startswith(LICENSE_EXPIRED) else LICENSE_EXPIRING
            async_raise_issue(hass, entry, kind, text=text, **found[kind])
        else:
            async_clear_issue(hass, entry, kind)
