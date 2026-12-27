"""Walk through the pages that create an account on the firewall (#233)."""
from __future__ import annotations

import asyncio
import contextlib
import json
import re
from pathlib import Path
from typing import Any

from homeassistant.config_entries import SOURCE_USER
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType, UnknownFlow, section

from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.rights import WriteFunction

from .conftest import CONNECTION
from .fake_sophos import FakeSophosApi

HERE = "192.0.2.10"
MADE = ("User", "AdministrationProfile", "SNMPv3User")
ALL = {function.value: True for function in WriteFunction}
STRINGS = json.loads(
    (Path(__file__).parent.parent / "custom_components/sophos_firewall/strings.json").read_text()
)


def names(api: FakeSophosApi) -> dict[str, list[str]]:
    return {tag: [rec["Name"] for rec in api.records[tag]] for tag in MADE}


def scope(**changes: Any) -> dict[str, Any]:
    """What the form sends, with the zone's tick set."""
    details = {**ALL, "address": HERE}
    way = changes.pop("way", "create")
    details.update(changes.pop("details", {}))
    return {"mode": "view", "allow_zone": True, "details": details,
            "other_ways": {"way": way}, **changes}


def check_texts(result: Any, flow: str = "config") -> None:
    """Every page has its texts, every field a label, every placeholder a value."""
    config = STRINGS[flow]
    if result["type"] is FlowResultType.SHOW_PROGRESS:
        assert result["progress_action"] in config["progress"]
    if result["type"] is FlowResultType.ABORT:
        assert result["reason"] in config["abort"]
    if result["type"] not in (FlowResultType.FORM, FlowResultType.MENU):
        return
    texts = config["step"][result["step_id"]]
    assert texts["title"]
    used = set(re.findall(r"{(\w+)}", json.dumps(texts)))
    assert used <= set(result["description_placeholders"] or ())
    # On an entry that exists, a page may offer less than during the setup.
    assert set(result.get("menu_options") or ()) <= set(texts.get("menu_options", ()))
    assert set((result.get("errors") or {}).values()) <= set(config["error"])
    if result["type"] is FlowResultType.MENU:
        return
    schema = result["data_schema"]
    for key, value in (schema.schema if schema else {}).items():
        if isinstance(value, section):
            labels = texts["sections"][str(key)]
            assert labels["name"]
            assert {str(field) for field in value.schema.schema} == set(labels.get("data", ()))
        else:
            assert texts["data"][str(key)]


async def next_page(hass: HomeAssistant, result: Any, data: dict[str, Any] | None = None) -> Any:
    """Submit, then wait through the pages with progress."""
    result = await hass.config_entries.flow.async_configure(result["flow_id"], data)
    return await through_progress(hass, result)


def login_page(**changes: Any) -> dict[str, Any]:
    """What the page for a login that is kept sends."""
    create = changes.pop("create_account", False)
    return {"mode": "view", "other_ways": {"create_account": create}, **changes}


async def to_snmp(hass: HomeAssistant, result: Any, **changes: Any) -> Any:
    """From the login that is kept to the SNMP menu."""
    result = await through_progress(hass, result)
    assert result["step_id"] == "login_scope", result
    result = await next_page(hass, result, login_page(**changes))
    assert result["step_id"] == "snmp"
    return result


async def through_progress(hass: HomeAssistant, result: Any) -> Any:
    check_texts(result)
    while result["type"] in (FlowResultType.SHOW_PROGRESS, FlowResultType.SHOW_PROGRESS_DONE):
        await hass.async_block_till_done(wait_background_tasks=True)
        result = await hass.config_entries.flow.async_configure(result["flow_id"])
        check_texts(result)
    return result


async def login(hass: HomeAssistant, **changes: Any) -> Any:
    """Up to the page after the login."""
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    result = await next_page(hass, result, {**CONNECTION, **changes})
    assert result["step_id"] == "certificate"
    return await next_page(hass, result, {})


async def close_during(hass: HomeAssistant, result: Any, data: dict[str, Any]) -> None:
    """Close the dialog while the step after Submit still waits for the firewall."""
    step = hass.async_create_task(
        hass.config_entries.flow.async_configure(result["flow_id"], data)
    )
    await asyncio.sleep(0.03)
    assert not step.done()
    hass.config_entries.flow.async_abort(result["flow_id"])
    with contextlib.suppress(UnknownFlow):
        assert (await step)["type"] is FlowResultType.ABORT


async def close(hass: HomeAssistant, result: Any) -> None:
    hass.config_entries.flow.async_abort(result["flow_id"])
    await hass.async_block_till_done(wait_background_tasks=True)
