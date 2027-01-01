"""The port-forward switch per server (#67, step 2).

Rules from a real firewall (SFVH, SFOS 22.0.1 MR-1,
tests/fixtures/nat_rules_sfos_22_0_1.xml): SERVER_A1 has a forward and a
loopback rule, both on; SERVER_B1 a forward and a loopback rule, both off;
npm two forwards and two loopback rules, all on. Each server also has a
reflexive rule, which a switch never touches.
"""
from __future__ import annotations

from typing import Any

import pytest
from homeassistant.components.switch import DOMAIN as SWITCH_DOMAIN
from homeassistant.const import (
    ATTR_ENTITY_ID,
    SERVICE_TURN_OFF,
    SERVICE_TURN_ON,
    STATE_OFF,
    STATE_ON,
)
from homeassistant.core import HomeAssistant, State
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er
from pytest_homeassistant_custom_component.common import mock_restore_cache_with_extra_data

from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.diagnostics import async_get_config_entry_diagnostics

from .conftest import ENTRY_ID, in_sections, make_entry, page_field, setup_entry
from .fake_sophos import FakeSophosApi

NAT = {"poll_xml_nat_rules": True}
SERVER_A = "192.0.2.117-SERVER_A1"
SERVER_B = "192.0.2.34-SERVER_B1"
A1_FORWARD = "DNAT to 192.0.2.117-SERVER_A1_1715405686548"
A1_LOOPBACK = "Loopback_NAT#15_DNAT to 192.0.2.117-SERVER_A1_1715"
A1_REFLEXIVE = "Reflexive_NAT#15_DNAT to 192.0.2.117-SERVER_A1_171"
B1_FORWARD = "DNAT to 192.0.2.34-SERVER_B1_1713870829221"
B1_LOOPBACK = "Loopback_NAT#12_DNAT to 192.0.2.34-SERVER_B1_17138"


def _entity_id(hass: HomeAssistant, server: str) -> str | None:
    return er.async_get(hass).async_get_entity_id(SWITCH_DOMAIN, DOMAIN, f"{ENTRY_ID}_natsrv_{server}")


def _status(xml_api: FakeSophosApi, name: str) -> str:
    return str(next(r for r in xml_api.records["NATRule"] if r["Name"] == name)["Status"])


def _set_status(xml_api: FakeSophosApi, name: str, status: str) -> None:
    next(r for r in xml_api.records["NATRule"] if r["Name"] == name)["Status"] = status


async def _switch(hass: HomeAssistant, entity_id: str, on: bool) -> None:
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON if on else SERVICE_TURN_OFF,
        {ATTR_ENTITY_ID: entity_id}, blocking=True,
    )
    await hass.async_block_till_done(wait_background_tasks=True)


async def _setup(hass: HomeAssistant, **options: Any) -> str:
    await setup_entry(hass, make_entry(NAT, snmp_enabled=False, write_access=True, **options))
    entity_id = _entity_id(hass, SERVER_A)
    assert entity_id is not None
    return entity_id


async def test_one_switch_per_server(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await _setup(hass)
    states = {
        server: hass.states.get(entity_id).state  # type: ignore[union-attr]
        for server in (SERVER_A, SERVER_B, "npm", "HASSIO")
        if (entity_id := _entity_id(hass, server))
    }
    assert states == {SERVER_A: STATE_ON, SERVER_B: STATE_OFF, "npm": STATE_ON, "HASSIO": STATE_OFF}
    state = hass.states.get(_entity_id(hass, SERVER_A) or "")
    assert state is not None
    assert state.name == "Ports 192.0.2.117-SERVER_A1"
    assert state.attributes["services"] == ["SVC_A1", "SVC_A2"]
    assert {r["name"] for r in state.attributes["rules"]} == {A1_FORWARD, A1_LOOPBACK}


async def test_closing_disables_the_forward_and_its_loopback_rule(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entity_id = await _setup(hass)
    await _switch(hass, entity_id, False)
    assert _status(xml_api, A1_FORWARD) == _status(xml_api, A1_LOOPBACK) == "Disable"
    assert _status(xml_api, A1_REFLEXIVE) == "Enable"  # outbound, never touched
    assert len(xml_api.set_operations) == 1  # one <Set> for both
    assert hass.states.get(entity_id).state == STATE_OFF  # type: ignore[union-attr]
    assert _status(xml_api, B1_FORWARD) == "Disable"  # other servers unchanged
    assert _status(xml_api, "DNAT to NPM_1690983513991") == "Enable"


async def test_opening_brings_back_only_what_was_closed(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entity_id = await _setup(hass)
    _set_status(xml_api, A1_LOOPBACK, "Disable")  # off on purpose, on the firewall
    await _switch(hass, entity_id, False)
    assert hass.states.get(entity_id).attributes["closed_by_home_assistant"] == [A1_FORWARD]  # type: ignore[union-attr]
    await _switch(hass, entity_id, True)
    assert _status(xml_api, A1_FORWARD) == "Enable"
    assert _status(xml_api, A1_LOOPBACK) == "Disable"
    assert hass.states.get(entity_id).attributes["closed_by_home_assistant"] == []  # type: ignore[union-attr]


async def test_opening_a_server_closed_elsewhere_enables_every_rule(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await _setup(hass)
    entity_id = _entity_id(hass, SERVER_B)
    assert entity_id is not None
    await _switch(hass, entity_id, True)
    assert _status(xml_api, B1_FORWARD) == _status(xml_api, B1_LOOPBACK) == "Enable"
    assert hass.states.get(entity_id).state == STATE_ON  # type: ignore[union-attr]


async def test_a_change_on_the_firewall_forgets_what_was_closed(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Suggested by johnnyh1975 in #67: the remembered rules no longer say
    what Home Assistant closed once one of them changed elsewhere."""
    entity_id = await _setup(hass)
    _set_status(xml_api, A1_LOOPBACK, "Disable")
    await _switch(hass, entity_id, False)  # remembers the forward only
    _set_status(xml_api, A1_FORWARD, "Enable")  # opened in the web admin
    coordinator = hass.config_entries.async_get_entry(ENTRY_ID).runtime_data.xml  # type: ignore[union-attr]
    coordinator.invalidate("nat_rules")
    await coordinator.async_refresh()
    await hass.async_block_till_done()
    assert hass.states.get(entity_id).attributes["closed_by_home_assistant"] == []  # type: ignore[union-attr]
    await _switch(hass, entity_id, False)
    await _switch(hass, entity_id, True)
    assert _status(xml_api, A1_FORWARD) == "Enable"
    assert _status(xml_api, A1_LOOPBACK) == "Disable"  # still only what this close changed


async def test_what_was_closed_survives_a_restart(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    _set_status(xml_api, A1_FORWARD, "Disable")
    _set_status(xml_api, A1_LOOPBACK, "Disable")
    mock_restore_cache_with_extra_data(hass, ((
        State(f"{SWITCH_DOMAIN}.ports_192_0_2_117_server_a1", STATE_OFF),
        {"closed": [A1_FORWARD]},
    ),))
    entity_id = await _setup(hass)
    assert entity_id == f"{SWITCH_DOMAIN}.ports_192_0_2_117_server_a1"
    await _switch(hass, entity_id, True)
    assert _status(xml_api, A1_FORWARD) == "Enable"
    assert _status(xml_api, A1_LOOPBACK) == "Disable"


async def test_a_failed_write_flips_back(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entity_id = await _setup(hass)
    xml_api.reject_sets.add("NATRule")
    with pytest.raises(HomeAssistantError):
        await _switch(hass, entity_id, False)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(entity_id).state == STATE_ON  # type: ignore[union-attr]
    assert _status(xml_api, A1_FORWARD) == "Enable"


async def test_the_logbook_names_the_server(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entity_id = await _setup(hass)
    events: list[dict[str, Any]] = []
    hass.bus.async_listen(f"{DOMAIN}_change", lambda event: events.append(dict(event.data)))
    await _switch(hass, entity_id, False)
    assert [(e["kind"], e["name"], e["state"]) for e in events] == [("port_forward", SERVER_A, "off")]


async def test_a_protected_server_gets_no_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(
        NAT, snmp_enabled=False, write_access=True, protected_port_forwards=["npm"],
    ))
    assert _entity_id(hass, "npm") is None
    assert _entity_id(hass, SERVER_A) is not None


async def test_no_switch_without_allow_changes(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(NAT, snmp_enabled=False))
    assert _entity_id(hass, SERVER_A) is None


async def test_diagnostics_hide_the_protected_servers(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(NAT, snmp_enabled=False, write_access=True, protected_port_forwards=["npm"])
    await setup_entry(hass, entry)
    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    assert diagnostics["entry"]["options"]["protected_port_forwards"] == "**REDACTED**"


async def _options(hass: HomeAssistant) -> dict[str, Any]:
    from homeassistant.data_entry_flow import FlowResultType

    result = await hass.config_entries.options.async_init(ENTRY_ID)
    assert result["type"] is FlowResultType.MENU
    return await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "write_access"}
    )


async def test_the_options_offer_the_forwarded_servers(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await _setup(hass)
    result = await _options(hass)
    _key, selector, collapsed = page_field(result, "protected_port_forwards")
    assert collapsed is True  # none is ticked
    options = selector.config["options"]
    assert options == sorted([SERVER_A, SERVER_B, "HASSIO", "npm"])
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], in_sections(result, {"write_access": True, "protected_port_forwards": ["npm"]}),
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "save"}
    )
    await hass.async_block_till_done()
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    assert entry.options["protected_port_forwards"] == ["npm"]
    assert _entity_id(hass, "npm") is None


async def test_a_protected_server_stays_offered_while_its_rules_are_gone(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await _setup(hass, protected_port_forwards=["old-server"])
    result = await _options(hass)
    key, selector, collapsed = page_field(result, "protected_port_forwards")
    assert "old-server" in selector.config["options"]
    assert key.default() == ["old-server"]
    assert collapsed is False


async def test_no_protected_field_without_the_port_forwards_source(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    result = await _options(hass)
    assert set(result["data_schema"].schema) == {"write_access"}


# ── Review of #286: what "on" and "off" may change ────────────────────────────

NPM_RULES = [
    "DNAT to NPM_1690983513991", "Loopback_NAT#9_DNAT to NPM_1690983513991",
    "DNAT to HASSIO_1686373527680", "Loopback_NAT#6_DNAT to HASSIO_1686373527680",
]


def _closed(hass: HomeAssistant, entity_id: str) -> list[str]:
    return list(hass.states.get(entity_id).attributes["closed_by_home_assistant"])  # type: ignore[union-attr]


async def _poll(hass: HomeAssistant) -> None:
    coordinator = hass.config_entries.async_get_entry(ENTRY_ID).runtime_data.xml  # type: ignore[union-attr]
    coordinator.invalidate("nat_rules")
    await coordinator.async_refresh()
    await hass.async_block_till_done()


async def test_on_for_an_open_server_leaves_a_rule_that_is_off(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Must 1: nothing remembered and the server open, so "on" writes nothing.
    A script that calls "on" twice must not open a rule that is off on purpose."""
    entity_id = await _setup(hass)
    _set_status(xml_api, A1_LOOPBACK, "Disable")
    await _poll(hass)
    await _switch(hass, entity_id, True)
    assert _status(xml_api, A1_LOOPBACK) == "Disable"
    assert xml_api.set_operations == []


async def test_a_half_closed_server_remembers_what_was_closed(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Must 2, closing: the forward went off, the loopback rule was refused.
    Opening later must bring back both, not only the loopback rule."""
    entity_id = await _setup(hass)
    xml_api.reject_records.add(A1_LOOPBACK)
    with pytest.raises(HomeAssistantError):
        await _switch(hass, entity_id, False)
    assert _status(xml_api, A1_FORWARD) == "Disable"
    assert _closed(hass, entity_id) == [A1_FORWARD]
    xml_api.reject_records.clear()
    await _switch(hass, entity_id, False)
    assert _closed(hass, entity_id) == [A1_FORWARD, A1_LOOPBACK]
    await _switch(hass, entity_id, True)
    assert _status(xml_api, A1_FORWARD) == _status(xml_api, A1_LOOPBACK) == "Enable"


async def test_a_half_opened_server_keeps_a_rule_that_was_off_on_purpose(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Must 2, opening: one remembered rule is refused. The poll must not
    forget the rest of the list, or the next try opens everything."""
    await _setup(hass)
    entity_id = _entity_id(hass, "npm")
    assert entity_id is not None
    off_on_purpose, refused = NPM_RULES[3], NPM_RULES[1]
    _set_status(xml_api, off_on_purpose, "Disable")
    await _poll(hass)
    await _switch(hass, entity_id, False)
    assert sorted(_closed(hass, entity_id)) == sorted(NPM_RULES[:3])
    xml_api.reject_records.add(refused)
    with pytest.raises(HomeAssistantError):
        await _switch(hass, entity_id, True)
    assert _closed(hass, entity_id) == [refused]
    await _poll(hass)
    assert _closed(hass, entity_id) == [refused]
    xml_api.reject_records.clear()
    await _switch(hass, entity_id, True)
    assert _status(xml_api, refused) == "Enable"
    assert _status(xml_api, off_on_purpose) == "Disable"


async def test_on_never_opens_a_rule_that_points_elsewhere_by_now(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Must 3: the loopback rule was changed on the firewall to another
    server since the last poll; opening the old server leaves it alone."""
    entity_id = await _setup(hass)
    await _switch(hass, entity_id, False)
    loopback = next(r for r in xml_api.records["NATRule"] if r["Name"] == A1_LOOPBACK)
    loopback["TranslatedDestination"] = "npm"  # no poll since
    await _switch(hass, entity_id, True)
    assert _status(xml_api, A1_FORWARD) == "Enable"
    assert _status(xml_api, A1_LOOPBACK) == "Disable"


async def test_closing_works_on_the_rules_as_they_are_now(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Must 3: since the last poll the loopback rule was deleted and a new
    forward added. Closing doesn't stop at the missing rule, and closes the
    new one too."""
    entity_id = await _setup(hass)
    records = xml_api.records["NATRule"]
    forward = next(r for r in records if r["Name"] == A1_FORWARD)
    records[:] = [r for r in records if r["Name"] != A1_LOOPBACK]
    records.append({**forward, "Name": "Added on the firewall", "Status": "Enable"})
    await _switch(hass, entity_id, False)
    assert _status(xml_api, A1_FORWARD) == "Disable"
    assert _status(xml_api, "Added on the firewall") == "Disable"


@pytest.mark.parametrize(("on", "key", "done"), [
    (False, "port_forward_partly_closed", "1"), (True, "port_forward_partly_opened", "1"),
])
async def test_a_partial_write_says_how_far_it_got(
    hass: HomeAssistant, xml_api: FakeSophosApi, on: bool, key: str, done: str
) -> None:
    """Should 8 of the #286 review: not one code for four rule names, but
    how many changed and which didn't."""
    entity_id = await _setup(hass)
    if on:
        await _switch(hass, entity_id, False)
    xml_api.reject_records.add(A1_LOOPBACK)
    with pytest.raises(HomeAssistantError) as err:
        await _switch(hass, entity_id, on)
    assert err.value.translation_key == key
    assert err.value.translation_placeholders == {
        "name": SERVER_A, "error": str(err.value.__cause__), "area": "",
        "done": done, "total": "2", "refused": A1_LOOPBACK,
    }


async def test_a_refused_write_that_changed_nothing_is_a_plain_failure(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entity_id = await _setup(hass)
    xml_api.reject_records.update({A1_FORWARD, A1_LOOPBACK})
    with pytest.raises(HomeAssistantError) as err:
        await _switch(hass, entity_id, False)
    assert err.value.translation_key == "write_failed"


# ── Opening brings back a forward with its loopback rule (#67) ───────────────

NPM_HTTP_FORWARD = "DNAT to NPM_1690983513991"
NPM_HTTP_LOOPBACK = "Loopback_NAT#9_DNAT to NPM_1690983513991"
NPM_HTTPS_FORWARD = "DNAT to HASSIO_1686373527680"
NPM_HTTPS_LOOPBACK = "Loopback_NAT#6_DNAT to HASSIO_1686373527680"
HASSIO_FORWARD = "Home Asistant"
HASSIO_LOOPBACK = "Loopback_NAT#3_Home Asistant"


async def _loopback_closed_by_the_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi, server: str, loopback: str, *forwards: str
) -> str:
    """The case of the XGS test (#67): the server open, its forwards
    disabled by hand on the firewall, then the switch closes the rest, which
    is only the loopback rule."""
    entity_id = _entity_id(hass, server)
    assert entity_id is not None
    if hass.states.get(entity_id).state == STATE_OFF:  # type: ignore[union-attr]
        await _switch(hass, entity_id, True)  # nothing remembered: every rule
    for forward in forwards:
        _set_status(xml_api, forward, "Disable")
    await _poll(hass)
    await _switch(hass, entity_id, False)
    assert _closed(hass, entity_id) == [loopback]
    return entity_id


async def test_opening_a_loopback_rule_brings_back_its_forward(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Forward off by hand, loopback rule closed by the switch, then "open":
    the loopback rule alone would open the server from outside with the
    client's address hidden, so the forward for the same service comes back
    in the same write (XGS, SFOS 22.0.3, #67)."""
    await _setup(hass)
    entity_id = await _loopback_closed_by_the_switch(
        hass, xml_api, SERVER_B, B1_LOOPBACK, B1_FORWARD
    )
    sets = len(xml_api.set_operations)
    await _switch(hass, entity_id, True)
    assert _status(xml_api, B1_FORWARD) == _status(xml_api, B1_LOOPBACK) == "Enable"
    assert len(xml_api.set_operations) == sets + 1
    assert _closed(hass, entity_id) == []


async def test_a_forward_with_more_services_than_its_loopback_stays_off(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """SERVER_A1's forward has SVC_A1 and SVC_A2, its loopback rule only
    SVC_A1 (capture): bringing the forward back would open SVC_A2 to the
    internet in a rule somebody disabled by hand."""
    await _setup(hass)
    entity_id = await _loopback_closed_by_the_switch(
        hass, xml_api, SERVER_A, A1_LOOPBACK, A1_FORWARD
    )
    await _switch(hass, entity_id, True)
    assert _status(xml_api, A1_LOOPBACK) == "Enable"
    assert _status(xml_api, A1_FORWARD) == "Disable"


async def test_a_forward_to_another_destination_stays_off(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """"Home Asistant" has the destination HASSIO_Public_IP, its loopback
    rule #Port2 (capture): if that is a second address, the forward would
    open it."""
    await _setup(hass)
    entity_id = await _loopback_closed_by_the_switch(
        hass, xml_api, "HASSIO", HASSIO_LOOPBACK, HASSIO_FORWARD
    )
    await _switch(hass, entity_id, True)
    assert _status(xml_api, HASSIO_LOOPBACK) == "Enable"
    assert _status(xml_api, HASSIO_FORWARD) == "Disable"


async def test_one_loopback_rule_for_two_forwards_brings_back_both(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """npm with one loopback rule for HTTP and HTTPS instead of one each:
    together the forwards open nothing more than the loopback rule."""
    records = xml_api.records["NATRule"]
    records[:] = [r for r in records if r["Name"] != NPM_HTTPS_LOOPBACK]
    next(r for r in records if r["Name"] == NPM_HTTP_LOOPBACK)["OriginalServices"] = {
        "Service": ["HTTP", "HTTPS"]
    }
    await _setup(hass)
    entity_id = await _loopback_closed_by_the_switch(
        hass, xml_api, "npm", NPM_HTTP_LOOPBACK, NPM_HTTP_FORWARD, NPM_HTTPS_FORWARD
    )
    await _switch(hass, entity_id, True)
    assert {_status(xml_api, name) for name in (
        NPM_HTTP_LOOPBACK, NPM_HTTP_FORWARD, NPM_HTTPS_FORWARD
    )} == {"Enable"}


async def test_a_forward_other_than_the_pair_stays_off(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """npm as captured: each forward has its own loopback rule. Only the
    loopback rule for HTTP is closed by the switch, so only the HTTP forward
    comes back; the HTTPS forward, off by hand too, stays off."""
    await _setup(hass)
    entity_id = _entity_id(hass, "npm")
    assert entity_id is not None
    _set_status(xml_api, NPM_HTTP_FORWARD, "Disable")
    _set_status(xml_api, NPM_HTTPS_FORWARD, "Disable")
    _set_status(xml_api, NPM_HTTPS_LOOPBACK, "Disable")
    await _poll(hass)
    await _switch(hass, entity_id, False)
    assert _closed(hass, entity_id) == [NPM_HTTP_LOOPBACK]
    await _switch(hass, entity_id, True)
    assert _status(xml_api, NPM_HTTP_LOOPBACK) == _status(xml_api, NPM_HTTP_FORWARD) == "Enable"
    assert _status(xml_api, NPM_HTTPS_FORWARD) == _status(xml_api, NPM_HTTPS_LOOPBACK) == "Disable"


@pytest.mark.parametrize(
    ("rule", "field", "value"),
    [
        pytest.param(B1_LOOPBACK, "InboundInterfaces", {"Interface": "Port1"}, id="loopback-lan-only"),
        pytest.param(B1_LOOPBACK, "TranslatedService", "SVC_OTHER_PORT", id="other-translated-port"),
        pytest.param(B1_FORWARD, "IPFamily", "IPv6", id="other-ip-family"),
    ],
)
async def test_a_forward_that_would_open_more_stays_off(
    hass: HomeAssistant, xml_api: FakeSophosApi, rule: str, field: str, value: Any
) -> None:
    """SERVER_B1 as recorded brings its forward back (test above). Changed in
    one field, it must not (#322 review): a loopback rule limited to the LAN
    would bring back the forward from the WAN port, and another translated
    service or IP family opens something else."""
    next(r for r in xml_api.records["NATRule"] if r["Name"] == rule)[field] = value
    await _setup(hass)
    entity_id = await _loopback_closed_by_the_switch(
        hass, xml_api, SERVER_B, B1_LOOPBACK, B1_FORWARD
    )
    await _switch(hass, entity_id, True)
    assert _status(xml_api, B1_LOOPBACK) == "Enable"
    assert _status(xml_api, B1_FORWARD) == "Disable"
