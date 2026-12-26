"""Repair flows (Settings → Repairs).

Home Assistant loads this module as the integration's repair platform; the
issues themselves are raised in ``issues.py``.

``certificate_changed`` (#151): the firewall presents another certificate
than the pinned one. The flow reads the certificate the firewall presents
now (a bare TLS handshake, no credentials), shows it next to the pinned one
and pins it once the user confirms. If Home Assistant's trust store
verifies it (a certificate from a public CA, such as Let's Encrypt), the
flow recommends turning "Verify TLS certificate" on instead, as setup does.
"""
from __future__ import annotations

from typing import Any

import voluptuous as vol
from homeassistant.components.repairs import RepairsFlow
from homeassistant.config_entries import ConfigEntry, ConfigEntryState
from homeassistant.const import CONF_HOST, CONF_PORT, CONF_VERIFY_SSL
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResult

from . import certificate
from .const import CONF_CERTIFICATE_SHA256, DEFAULT_PORT
from .issues import ISSUE_CERTIFICATE_PINNED, async_clear_issue
from .sophos_client import SophosError


class CertificateChangedFlow(RepairsFlow):
    """Confirm the certificate the firewall presents now, and pin it."""

    def __init__(self, entry: ConfigEntry) -> None:
        self._entry = entry
        self._fingerprint = ""
        self._verifies = False

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        return await self.async_step_confirm()

    async def async_step_confirm(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        host = self._entry.data[CONF_HOST]
        port = self._entry.data.get(CONF_PORT, DEFAULT_PORT)
        try:
            fingerprint = await certificate.async_read_fingerprint(host, port)
            verifies = await certificate.async_certificate_verifies(host, port)
        except SophosError:
            return self.async_abort(reason="cannot_connect")
        if user_input is not None and fingerprint == self._fingerprint:
            return self._async_store(user_input)
        # First visit, or the certificate changed again since it was shown:
        # never pin a certificate the user has not seen.
        self._fingerprint, self._verifies = fingerprint, verifies
        schema = (
            vol.Schema({vol.Required(CONF_VERIFY_SSL, default=True): bool})
            if verifies
            else vol.Schema({})
        )
        return self.async_show_form(
            step_id="confirm",
            data_schema=schema,
            description_placeholders={
                "host": host,
                "pinned": certificate.format_fingerprint(
                    self._entry.data.get(CONF_CERTIFICATE_SHA256, "")
                ),
                "presented": certificate.format_fingerprint(fingerprint),
                "command": certificate.compare_command(
                    host, self._entry.data.get(CONF_PORT, DEFAULT_PORT)
                ),
            },
        )

    def _async_store(self, user_input: dict[str, Any]) -> FlowResult:
        data = dict(self._entry.data)
        if self._verifies and user_input.get(CONF_VERIFY_SSL):
            data[CONF_VERIFY_SSL] = True
            data.pop(CONF_CERTIFICATE_SHA256, None)
        else:
            data[CONF_CERTIFICATE_SHA256] = self._fingerprint
        # The session holds the pin, so the entry needs a reload. A loaded
        # entry's update listener reloads it on the data change; an entry
        # waiting to retry its setup (the certificate changed before a
        # restart) has no listener, so schedule its retry now.
        self.hass.config_entries.async_update_entry(self._entry, data=data)
        # The notice of the first pin shows a fingerprint no longer in use.
        async_clear_issue(self.hass, self._entry, ISSUE_CERTIFICATE_PINNED)
        if self._entry.state is not ConfigEntryState.LOADED:
            self.hass.config_entries.async_schedule_reload(self._entry.entry_id)
        return self.async_create_entry(data={})


async def async_create_fix_flow(
    hass: HomeAssistant, issue_id: str, data: dict[str, Any] | None
) -> RepairsFlow:
    """Create the repair flow of a fixable issue (issues.FIXABLE)."""
    entry = hass.config_entries.async_get_entry((data or {}).get("entry_id", ""))
    if entry is None:
        raise ValueError(f"No config entry for issue {issue_id}")
    return CertificateChangedFlow(entry)
