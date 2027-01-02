"""Walk through the pages that create an account on the firewall (#233)."""
from __future__ import annotations

import asyncio
import contextlib
import json
import re
from pathlib import Path
from typing import Any

import voluptuous as vol
from homeassistant.config_entries import SOURCE_USER
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType, UnknownFlow, section

from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.rights import WriteFunction

from .conftest import CONNECTION
from .fake_sophos import FakeSophosApi

HERE = "192.0.2.10"
MADE = ("User", "AdministrationProfile", "SNMPv3User")
RECEPTION_FIELDS = ("syslog_transport", "syslog_port", "netflow_port")
ALL = {function.value: True for function in WriteFunction}
STRINGS = json.loads(
    (Path(__file__).parent.parent / "custom_components/sophos_firewall/strings.json").read_text()
)


def names(api: FakeSophosApi) -> dict[str, list[str]]:
    return {tag: [rec["Name"] for rec in api.records[tag]] for tag in MADE}


def default(key: Any) -> Any:
    """What a field starts with; None if it has no default."""
    return None if key.default is vol.UNDEFINED else key.default()


def scope(**changes: Any) -> dict[str, Any]:
    """What the form sends."""
    details = {**ALL, "address": HERE, "syslog_transport": "udp", "syslog_port": 5140,
               "netflow_port": 2055}
    way = changes.pop("way", "create")
    details.update(changes.pop("details", {}))
    return {"mode": "view", "syslog": False, "netflow": False, "details": details,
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
    # A page may offer less than it could, on an entry that exists for example.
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


def split_reception(data: dict[str, Any] | None) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """What the first page gets, and what the page about the reception gets."""
    if data is None or "details" not in data:
        return data, {}
    details = data["details"]
    return (
        {**data, "details": {k: v for k, v in details.items() if k not in RECEPTION_FIELDS}},
        {k: v for k, v in details.items() if k in RECEPTION_FIELDS},
    )


def first_page(data: dict[str, Any]) -> dict[str, Any]:
    """The same without transport and ports."""
    sent = split_reception(data)[0]
    assert sent is not None
    return sent


def as_asked(result: Any, data: dict[str, Any]) -> dict[str, Any]:
    """What works already has a tick of another name on the page."""
    asked = {str(key) for key in result["data_schema"].schema}
    sent = {f"{k}_again" if f"{k}_again" in asked else k: v for k, v in data.items()}
    if result["step_id"] == "scope_rights":
        # A new account unless a test says otherwise: that is the longer way.
        # test_account_rights.py has the other one.
        sent["details"] = {"renew": True, **sent["details"]}
    return sent


async def answer_reception(hass: HomeAssistant, result: Any, reception: dict[str, Any]) -> Any:
    """Fill in the pages about transport and ports, if they come."""
    if reception and result.get("step_id") == "syslog_transport":
        check_texts(result)
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"], {"syslog_transport": reception["syslog_transport"]}
        )
    if reception and result.get("step_id") == "reception":
        check_texts(result)
        asked = {str(key) for key in result["data_schema"].schema}
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"], {k: v for k, v in reception.items() if k in asked}
        )
    return result


async def next_page(
    hass: HomeAssistant, result: Any, data: dict[str, Any] | None = None, *, confirm: bool = True
) -> Any:
    """Submit, allow SNMP if asked, confirm a preview, then wait through the pages with progress.

    Transport and ports, given with the "details", go to the pages after."""
    data, reception = split_reception(data)
    if data is not None and result.get("step_id") in ("scope_existing", "scope_rights"):
        data = as_asked(result, data)
    result = await hass.config_entries.flow.async_configure(result["flow_id"], data)
    result = await answer_reception(hass, result, reception)
    if confirm and result.get("step_id") == "snmp_closed":
        check_texts(result)
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"], {"next_step_id": "snmp_allow"}
        )
        result = await answer_reception(hass, result, reception)
    while confirm and result.get("step_id", "").startswith("preview_"):
        check_texts(result)
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"], {"next_step_id": result["menu_options"][0]}
        )
    return await through_progress(hass, result)


async def pick(hass: HomeAssistant, result: Any, option: str) -> Any:
    """Choose an entry of a menu."""
    assert option in result["menu_options"], result
    return await next_page(hass, result, {"next_step_id": option})


async def to_snmp(hass: HomeAssistant, result: Any, option: str = "view_only") -> Any:
    """From the login that is kept to the SNMP menu."""
    result = await through_progress(hass, result)
    assert result["step_id"].startswith("login_scope"), result
    result = await pick(hass, result, option)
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
