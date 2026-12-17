"""Confirmed changes as events for the logbook (R13, #175)."""
from __future__ import annotations

import asyncio
from typing import Any

import pytest
from homeassistant.components.switch import DOMAIN as SWITCH_DOMAIN
from homeassistant.const import ATTR_ENTITY_ID, SERVICE_TURN_OFF, SERVICE_TURN_ON
from homeassistant.core import Context, Event, HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import device_registry as dr

from custom_components.sophos_firewall import logbook
from custom_components.sophos_firewall.changes import EVENT_CHANGE
from custom_components.sophos_firewall.const import DOMAIN

from .conftest import ENTRY_ID, make_entry, setup_entry
from .fake_sophos import FakeSophosApi

RULE_SWITCH = "switch.myfirewall_switch_fwrule_block_guest"


@pytest.fixture
def changes(hass: HomeAssistant) -> list[Event]:
    events: list[Event] = []

    @callback
    def collect(event: Event) -> None:
        events.append(event)

    hass.bus.async_listen(EVENT_CHANGE, collect)
    return events


def _describe(hass: HomeAssistant, event: Event) -> dict[str, str]:
    describers: dict[tuple[str, str], Any] = {}
    logbook.async_describe_events(
        hass, lambda domain, name, fn: describers.__setitem__((domain, name), fn)
    )
    result: dict[str, str] = describers[(DOMAIN, EVENT_CHANGE)](event)
    return result


async def _call(hass: HomeAssistant, service: str, context: Context, **data: Any) -> None:
    await hass.services.async_call(
        DOMAIN, service, {"config_entry_id": ENTRY_ID, **data},
        blocking=True, return_response=True, context=context,
    )


async def test_a_confirmed_switch_write_names_who_asked(
    hass: HomeAssistant, xml_api: FakeSophosApi, changes: list[Event]
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    context = Context(parent_id="automation-run")
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: RULE_SWITCH},
        blocking=True, context=context,
    )
    await hass.async_block_till_done()
    assert len(changes) == 1
    event = changes[0]
    assert event.data == {
        "config_entry_id": ENTRY_ID, "kind": "firewall_rule", "name": "Block Guest",
        "state": "on", "entity_id": RULE_SWITCH,
    }
    assert event.context.id == context.id  # the logbook names the automation
    assert _describe(hass, event) == {
        "name": "Block Guest", "message": "enabled on the firewall", "entity_id": RULE_SWITCH,
    }


async def test_a_failed_switch_write_is_not_a_change(
    hass: HomeAssistant, xml_api: FakeSophosApi, changes: list[Event]
) -> None:
    """The switch flips back and the caller gets the error; the logbook
    must not say the rule was disabled (#94)."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    xml_api.reject_sets.add("FirewallRule")
    with pytest.raises(HomeAssistantError):
        await hass.services.async_call(
            SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: RULE_SWITCH}, blocking=True,
        )
    await hass.async_block_till_done()
    assert changes == []


async def _quick_taps(
    hass: HomeAssistant, taps: tuple[tuple[str, Context], ...]
) -> None:
    """Taps that reach the switch while the request slot is busy (#94)."""
    client = hass.config_entries.async_get_entry(ENTRY_ID).runtime_data.xml.client
    calls = []
    async with client.request_slot():
        for service, context in taps:
            calls.append(hass.async_create_task(hass.services.async_call(
                SWITCH_DOMAIN, service, {ATTR_ENTITY_ID: RULE_SWITCH},
                blocking=True, context=context,
            )))
            for _ in range(5):  # let the tap reach the switch's queue
                await asyncio.sleep(0)
    await asyncio.gather(*calls)
    await hass.async_block_till_done()


async def test_quick_taps_are_one_change_of_the_last_caller(
    hass: HomeAssistant, xml_api: FakeSophosApi, changes: list[Event]
) -> None:
    """Taps served by one write (#94) give one entry, with the last tap's
    target and context. "Block Guest" starts disabled."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    first, last = Context(), Context()
    await _quick_taps(hass, ((SERVICE_TURN_OFF, first), (SERVICE_TURN_ON, last)))
    assert [(e.data["state"], e.context.id) for e in changes] == [("on", last.id)]


async def test_on_then_off_before_the_write_is_no_change(
    hass: HomeAssistant, xml_api: FakeSophosApi, changes: list[Event]
) -> None:
    """Back to the firewall's state before anything was sent: no Set, and
    the logbook names nobody for a write that never happened (#183 review)."""
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    await _quick_taps(hass, ((SERVICE_TURN_ON, Context()), (SERVICE_TURN_OFF, Context())))
    assert xml_api.count("set", "FirewallRule") == 0
    assert changes == []


async def test_a_state_the_firewall_already_has_is_no_change(
    hass: HomeAssistant, xml_api: FakeSophosApi, changes: list[Event]
) -> None:
    """An automation that re-asserts a state every evening, or a rule
    changed in the web admin and credited to whoever taps next (#183
    review): no Set, no entry."""
    rule = next(r for r in xml_api.records["FirewallRule"] if r["Name"] == "Block Guest")
    rule["Status"] = "Enable"  # changed on the firewall, not yet polled
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: RULE_SWITCH}, blocking=True,
    )
    await hass.async_block_till_done()
    assert xml_api.count("set", "FirewallRule") == 0
    assert changes == []


async def test_actions_log_what_changed(
    hass: HomeAssistant, xml_api: FakeSophosApi, changes: list[Event]
) -> None:
    await setup_entry(
        hass, make_entry(snmp_enabled=False, write_access=True, poll_xml_mac_hosts=True)
    )
    context = Context()
    await _call(hass, "block_url", context, url_group="HA Blocked Sites", url="a.example")
    await _call(hass, "block_url", context, url_group="HA Blocked Sites", url="a.example")
    await _call(hass, "unblock_url", context, url_group="HA Blocked Sites", url="a.example")
    await _call(hass, "block_device", context, host_group="Empty Devices",
                ip_address="192.0.2.77", host_name="Kids tablet")
    await _call(hass, "unblock_device", context, host_group="HA Blocked Devices",
                ip_address="192.0.2.50")
    devices = {
        name: next(
            d.id for d in dr.async_entries_for_config_entry(dr.async_get(hass), ENTRY_ID)
            if (DOMAIN, f"{ENTRY_ID}_machost_{name}") in d.identifiers
        )
        for name in ("Kids Tablet", "Shelly Plug")
    }
    # Kids Tablet is already a source: only Shelly Plug changes.
    await _call(hass, "add_to_rule", context, rule_entity=RULE_SWITCH,
                network_device=list(devices.values()))
    await _call(hass, "remove_from_rule", context, rule_entity=RULE_SWITCH,
                network_device=[devices["Shelly Plug"]])
    await _call(hass, "create_mac_host", context, mac="02:00:5e:10:00:09", name="Kids Laptop")
    await hass.async_block_till_done()

    assert all(e.context.id == context.id for e in changes)
    messages = [(e.data["kind"], _describe(hass, e)) for e in changes]
    assert messages == [  # block_url twice: the second changed nothing
        ("url_group", {"name": "HA Blocked Sites",
                       "message": "a.example added to the URL group"}),
        ("url_group", {"name": "HA Blocked Sites",
                       "message": "a.example removed from the URL group"}),
        ("host_group", {"name": "Empty Devices",
                        "message": "192.0.2.77 blocked in the host group"}),
        ("host_group", {"name": "HA Blocked Devices",
                        "message": "192.0.2.50 unblocked in the host group"}),
        ("rule_source", {"name": "Block Guest",
                         "message": "Shelly Plug added to the rule's sources"}),
        ("rule_source", {"name": "Block Guest",
                         "message": "Shelly Plug removed from the rule's sources"}),
        ("mac_host", {"name": "Kids Laptop",
                      "message": "MAC host created for 02:00:5E:10:00:09"}),
    ]


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"kind": "firewall_rule", "state": "off"}, "disabled on the firewall"),
        ({"kind": "web_filter", "state": "on"}, "set to allow on the firewall"),
        ({"kind": "web_filter", "state": "off"}, "set to deny on the firewall"),
        ({"kind": "wireless_network", "state": "on"}, "enabled on the firewall"),
        ({"kind": "ipsec_connection", "state": "off"}, "deactivated on the firewall"),
        ({"kind": "something new"}, "changed on the firewall"),
    ],
)
def test_logbook_messages(hass: HomeAssistant, data: dict[str, str], message: str) -> None:
    event = Event(EVENT_CHANGE, {"name": "X", **data})
    assert _describe(hass, event) == {"name": "X", "message": message}
