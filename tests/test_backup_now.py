"""The "Backup now" button (#233)."""
from __future__ import annotations

import pytest
from homeassistant.core import Context, HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from pytest_homeassistant_custom_component.common import MockUser

from .conftest import make_entry, setup_entry
from .fake_sophos import FakeSophosApi

BUTTON = "button.myfirewall_backup_now"
NOW = "BackupRestore_Now"


async def _press(hass: HomeAssistant, context: Context | None = None) -> None:
    await hass.services.async_call(
        "button", "press", {"entity_id": BUTTON}, blocking=True, context=context
    )


async def test_starts_one_backup(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    assert xml_api.backups == 0
    await _press(hass)
    assert xml_api.backups == 1


async def test_only_with_allow_changes(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = make_entry(snmp_enabled=False, write_access=True)
    await setup_entry(hass, entry)
    assert hass.states.get(BUTTON) is not None
    hass.config_entries.async_update_entry(entry, options={**entry.options, "write_access": False})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(BUTTON) is None


async def test_only_with_the_right(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """An account of our own that was made without it gets no button."""
    entry = make_entry(snmp_enabled=False, write_access=True)
    entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(entry, data={**entry.data, "account": {
        "account_name": entry.data["username"], "account_profile": "Home Assistant",
        "account_snmp_user": None, "functions": ["rules"],
    }})
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(BUTTON) is None


@pytest.mark.parametrize(
    ("code", "key"), [("599", "backup_not_allowed"), ("541", "backup_failed")]
)
async def test_refusal_is_told(
    hass: HomeAssistant, xml_api: FakeSophosApi, code: str, key: str
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    xml_api.set_codes[NOW] = code
    with pytest.raises(HomeAssistantError) as raised:
        await _press(hass)
    assert raised.value.translation_key == key
    assert raised.value.translation_placeholders is not None
    if code == "599":
        assert raised.value.translation_placeholders["area"] == "System > Backup"


async def test_a_rejected_login_is_told(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    xml_api.password = "rotated"
    with pytest.raises(HomeAssistantError) as raised:
        await _press(hass)
    assert raised.value.translation_key == "login_rejected"


async def test_a_timeout_is_not_sent_again(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    xml_api.timeout_sets.add(NOW)
    with pytest.raises(HomeAssistantError) as raised:
        await _press(hass)
    assert raised.value.translation_key == "backup_unconfirmed"
    assert xml_api.count("set", NOW) == 1


async def test_only_for_admins(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    user = MockUser().add_to_hass(hass)
    with pytest.raises(HomeAssistantError):
        await _press(hass, Context(user_id=user.id))
    assert xml_api.count("set", NOW) == 0
