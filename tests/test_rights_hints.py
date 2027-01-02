"""What people read when Home Assistant's account lacks a right (#233).

Found in the second independent review of 1.6.0: with an account Home
Assistant made, the texts named the profile on the firewall or Allow changes,
and parental control made things nobody could switch.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from homeassistant import config_entries
from homeassistant.const import ATTR_ENTITY_ID, SERVICE_TURN_ON
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.translation import async_get_translations

from custom_components.sophos_firewall import rights
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.rights import WriteFunction

from .conftest import ENTRY_ID, in_sections, page_field
from .fake_sophos import HOST, FakeSophosApi
from .setup_pages import STRINGS, default, next_page
from .test_account_flow import ADMIN, _own_account
from .test_account_rights import READS
from .test_parental import NEW_LIST, RULE, _add_rule
from .test_port_forward_timer import NAT, _action, _sensor_of

pytestmark = pytest.mark.usefixtures("full_admin", "no_waiting")

RULES = "Firewall and NAT rules, parental control"
OBJECTS = "IP host groups and MAC lists"
ALL = tuple(WriteFunction)
TRANSLATIONS = Path(__file__).parent.parent / "custom_components" / DOMAIN / "translations"


async def _account(hass: HomeAssistant, api: FakeSophosApi, **more: Any) -> Any:
    """An entry with an account of our own that can read everything."""
    return await _own_account(hass, api, **{"areas": dict(READS), **more})


async def _pages(hass: HomeAssistant, *steps: str) -> Any:
    """The options, through these menu entries."""
    options = hass.config_entries.options
    result = await options.async_init(ENTRY_ID)
    for step in steps:
        result = await options.async_configure(result["flow_id"], {"next_step_id": step})
    return result


def _text(key: str, placeholders: Any) -> str:
    return STRINGS["exceptions"][key]["message"].format(**placeholders)


# ── A refused change ─────────────────────────────────────────────────────────


async def test_a_refused_switch_leads_to_reconfigure(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Somebody changed the profile on the firewall: a page puts it right."""
    await _account(hass, xml_api, functions=ALL, write_access=True)
    switch = next(s for s in hass.states.async_entity_ids("switch") if "block_guest" in s)
    xml_api.set_codes["FirewallRule"] = "599"
    with pytest.raises(HomeAssistantError) as err:
        await hass.services.async_call(
            "switch", SERVICE_TURN_ON, {ATTR_ENTITY_ID: switch}, blocking=True
        )
    assert err.value.translation_key == "write_not_allowed_ha_account"
    text = _text(err.value.translation_key, err.value.translation_placeholders)
    assert f'"{RULES}"' in text
    assert "Reconfigure > Change what Home Assistant may do" in text
    assert "Device access" not in text


async def test_a_refused_action_leads_to_reconfigure(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await _account(hass, xml_api, functions=ALL, write_access=True)
    xml_api.set_codes["WebFilterURLGroup"] = "599"
    with pytest.raises(HomeAssistantError) as err:
        await hass.services.async_call(DOMAIN, "block_url", {
            "config_entry_id": ENTRY_ID, "url_group": "HA Blocked Sites", "url": "new.example",
        }, blocking=True, return_response=True)
    assert err.value.translation_key == "write_not_allowed_ha_account"
    assert err.value.translation_placeholders is not None
    assert err.value.translation_placeholders["area"] == "Web filter and URL groups"


async def test_a_refused_backup_leads_to_reconfigure(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await _account(hass, xml_api, functions=ALL, write_access=True)
    button = next(s for s in hass.states.async_entity_ids("button") if "backup" in s)
    xml_api.set_codes["BackupNow"] = "599"
    with pytest.raises(HomeAssistantError) as err:
        await hass.services.async_call("button", "press", {ATTR_ENTITY_ID: button}, blocking=True)
    assert err.value.translation_key == "backup_not_allowed_ha_account"
    assert "Start a backup of the firewall" in _text(
        err.value.translation_key, err.value.translation_placeholders
    )


async def test_a_port_forward_names_the_missing_function(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Allow changes is on: turning it on, as the text said, was no help."""
    await _account(
        hass, xml_api, functions=("vpn",), write_access=True, **NAT
    )
    with pytest.raises(ServiceValidationError) as err:
        await _action(hass, port_forward=_sensor_of(hass, "npm", "HTTP"), open=True)
    assert err.value.translation_key == "write_not_allowed_ha_account"
    assert err.value.translation_placeholders == {"name": "npm", "area": RULES}
    assert ("set", "NATRule") not in xml_api.requests


# ── A refused read ───────────────────────────────────────────────────────────


async def test_the_notice_leads_to_reconfigure(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await _account(hass, xml_api)
    xml_api.fail_tags = {"Interface": "599"}
    xml = hass.config_entries.async_get_entry(ENTRY_ID).runtime_data.xml  # type: ignore[union-attr]
    xml.invalidate(*(ep.key for ep in xml.endpoints))
    await xml.async_refresh()
    issue = ir.async_get(hass).async_get_issue(DOMAIN, f"missing_rights_{ENTRY_ID}")
    assert issue is not None
    assert issue.translation_key == "missing_rights_ha_account"
    assert issue.translation_placeholders == {"title": HOST, "host": HOST, "areas": "- Network"}
    result = await _pages(hass, "check")
    await hass.async_block_till_done()
    result = await hass.config_entries.options.async_configure(result["flow_id"])
    assert result["step_id"] == "check_rights_ha_account"


# ── Parental control ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(("functions", "rule", "way", "missing"), [
    (("vpn",), None, ("parental_new_rule",), [RULES]),
    (("vpn",), None, ("parental_pick_rule",), [RULES]),
    (("rules",), RULE, ("parental_new_list",), [OBJECTS]),
    # The list was made, and success reported, but no switch came.
    (("objects",), RULE, ("parental_new_list",), [RULES]),
    (("vpn",), RULE, ("parental_new_list",), [RULES, OBJECTS]),
])
async def test_says_what_is_missing_before_anything_is_made(
    hass: HomeAssistant, xml_api: FakeSophosApi,
    functions: tuple[str, ...], rule: str | None, way: tuple[str, ...], missing: list[str],
) -> None:
    _add_rule(xml_api)
    await _account(
        hass, xml_api, functions=functions, write_access=True,
        **({"parental_rule": rule} if rule else {}),
    )
    result = await _pages(hass, "parental_control", *way)
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "parental_needs_rights"
    assert result["description_placeholders"] == {"functions": "\n".join(f"- {m}" for m in missing)}
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "parental_back"}
    )
    assert result["step_id"] == "parental_control"
    assert not [name for kind, name in xml_api.requests if kind == "set"]


async def test_choosing_children_needs_the_rules(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """With a rule from earlier the page opens: it also turns parental control off."""
    _add_rule(xml_api)
    entry = await _account(
        hass, xml_api, functions=("vpn",), write_access=True, parental_rule=RULE
    )
    options = hass.config_entries.options
    result = await _pages(hass, "parental_control", "parental_settings")
    child = page_field(result, "parental_devices")[1].config["options"][0]["value"]
    result = await options.async_configure(result["flow_id"], in_sections(
        result, {"parental_rule": RULE, "parental_devices": [child]}
    ))
    assert result["step_id"] == "parental_needs_rights"
    result = await _pages(hass, "parental_control", "parental_settings")
    result = await options.async_configure(
        result["flow_id"], in_sections(result, {"parental_devices": []})
    )
    result = await options.async_configure(result["flow_id"], {"next_step_id": "save"})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options["parental_rule"] == ""


async def test_a_right_taken_away_leads_to_reconfigure(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _add_rule(xml_api)
    await _account(hass, xml_api, functions=ALL, write_access=True, parental_rule=RULE)
    result = await _pages(hass, "parental_control", "parental_new_list")
    xml_api.set_codes["MACHost"] = "599"
    result = await hass.config_entries.options.async_configure(result["flow_id"], NEW_LIST)
    assert result["errors"] == {"base": "parental_create_not_allowed_ha_account"}
    assert result["description_placeholders"]["area"] == OBJECTS


async def test_the_missing_function_is_ticked_in_reconfigure(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """And its section is open; what the account may already stays ticked."""
    monkeypatch.setattr(config_entries, "FlowType", object(), raising=False)
    _add_rule(xml_api)
    await _account(
        hass, xml_api, functions=("rules",), write_access=True, parental_rule=RULE
    )
    result = await _pages(hass, "parental_control", "parental_new_list", "write_access_firewall")
    flow = hass.config_entries.flow
    result = await flow.async_configure(result["next_flow"][1])
    result = await next_page(hass, result, ADMIN)
    assert result["step_id"] == "scope_rights"
    details = next(v for k, v in result["data_schema"].schema.items() if k == "details")
    assert details.options["collapsed"] is False
    ticked = {str(k) for k in details.schema.schema if default(k) is True}
    assert ticked == {"rules", "objects"}
    flow.async_abort(result["flow_id"])


# ── Allow changes ────────────────────────────────────────────────────────────


async def test_allow_changes_names_what_was_left_out(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await _account(hass, xml_api, functions=("rules", "objects", "web_filter", "wireless"))
    result = await _pages(hass, "write_access")
    assert result["errors"] == {}
    assert "left_out" in result["data_schema"].schema
    names = result["description_placeholders"]["functions"]
    assert names == "VPN connections; Start a backup of the firewall"
    # Its text is the page's own, so in the reader's language (review of #329).
    texts = STRINGS["options"]["step"]["write_access"]["sections"]["left_out"]
    assert "{functions}" in texts["description"]
    # The frontend sends the section back, without a field in it.
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"write_access": True, "left_out": {}}
    )
    assert result["type"] is FlowResultType.MENU


@pytest.mark.parametrize("functions", [(), ALL])
async def test_allow_changes_has_nothing_to_name(
    hass: HomeAssistant, xml_api: FakeSophosApi, functions: tuple[str, ...]
) -> None:
    """An account that only reads has its own text."""
    await _account(hass, xml_api, functions=functions)
    result = await _pages(hass, "write_access")
    assert "left_out" not in result["data_schema"].schema


# ── Texts ────────────────────────────────────────────────────────────────────


def test_every_text_has_both_ways() -> None:
    """The keys are put together in the code, where no check finds them."""
    for path in (TRANSLATIONS / f"{lang}.json" for lang in ("de", "en", "es", "fr", "it", "nl", "pl", "pt")):
        texts = json.loads(path.read_text(encoding="utf-8"))
        page = texts["config"]["step"]["reconfigure"]["menu_options"]["change_account"]
        for group, key in (
            (texts["exceptions"], "write_not_allowed"), (texts["exceptions"], "backup_not_allowed"),
            (texts["issues"], "missing_rights"),
            (texts["issues"], "port_forward_overdue_not_allowed"), (texts["options"]["step"], "check_rights"),
            (texts["options"]["error"], "parental_create_not_allowed"),
        ):
            assert page not in str(group[key])
            assert page in str(group[f"{key}_ha_account"]), (path.name, key)


async def test_functions_in_the_language_of_the_installation(hass: HomeAssistant) -> None:
    hass.config.language = "de"
    await async_get_translations(hass, "de", "config", {DOMAIN})
    assert await rights.async_function_names(hass, [WriteFunction.VPN]) == ["VPN-Verbindungen"]
