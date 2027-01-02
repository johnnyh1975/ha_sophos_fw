"""Opening a port forward for a while: the select, the "Closes" sensor and
the set_port_forward action (#67, step 2).

The timer is the one of the children's switches (``_TimedSwitch``), tested
in depth in test_parental_timing.py; here what the port forwards add.
Rules from a real firewall, as in test_port_forward_switch.py.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from freezegun.api import FrozenDateTimeFactory
from homeassistant.auth.const import GROUP_ID_USER
from homeassistant.components.select import DOMAIN as SELECT_DOMAIN
from homeassistant.components.select import SERVICE_SELECT_OPTION
from homeassistant.components.sensor import DOMAIN as SENSOR_DOMAIN
from homeassistant.components.switch import DOMAIN as SWITCH_DOMAIN
from homeassistant.const import ATTR_ENTITY_ID, STATE_OFF, STATE_ON, STATE_UNKNOWN
from homeassistant.core import Context, HomeAssistant, State
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import entity_registry as er
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import (
    async_fire_time_changed,
    mock_restore_cache_with_extra_data,
)

from custom_components.sophos_firewall import switch as switch_module
from custom_components.sophos_firewall.const import DOMAIN

from .conftest import ENTRY_ID, in_sections, make_entry, page_field, setup_entry
from .fake_sophos import FakeSophosApi
from .test_port_forward_switch import (
    A1_FORWARD,
    A1_LOOPBACK,
    B1_FORWARD,
    B1_LOOPBACK,
    NAT,
    SERVER_A,
    SERVER_B,
    _set_status,
    _status,
    _switch,
)

NPM = ["DNAT to NPM_1690983513991", "Loopback_NAT#9_DNAT to NPM_1690983513991"]


def _id(hass: HomeAssistant, domain: str, prefix: str, server: str) -> str:
    entity_id = er.async_get(hass).async_get_entity_id(domain, DOMAIN, f"{ENTRY_ID}_{prefix}{server}")
    assert entity_id is not None, (domain, prefix, server)
    return entity_id


def _state(hass: HomeAssistant, entity_id: str) -> State:
    state = hass.states.get(entity_id)
    assert state is not None
    return state


async def _later(hass: HomeAssistant, freezer: FrozenDateTimeFactory, minutes: float) -> None:
    freezer.tick(timedelta(minutes=minutes))
    async_fire_time_changed(hass)
    await hass.async_block_till_done(wait_background_tasks=True)


async def _select(hass: HomeAssistant, entity_id: str, option: str) -> None:
    await hass.services.async_call(
        SELECT_DOMAIN, SERVICE_SELECT_OPTION, {ATTR_ENTITY_ID: entity_id, "option": option},
        blocking=True,
    )
    await hass.async_block_till_done(wait_background_tasks=True)


async def _action(hass: HomeAssistant, context: Context | None = None, **data: Any) -> None:
    await hass.services.async_call(
        DOMAIN, "set_port_forward", {"config_entry_id": ENTRY_ID, **data},
        blocking=True, context=context,
    )
    await hass.async_block_till_done(wait_background_tasks=True)


def _switch_of(hass: HomeAssistant, server: str) -> str:
    return _id(hass, SWITCH_DOMAIN, "natsrv_", server)


def _sensor_of(hass: HomeAssistant, server: str, service: str) -> str:
    return _id(hass, "binary_sensor", "natfwd_", f"{len(server)}:{server}_{service}")


async def _setup(hass: HomeAssistant, **options: Any) -> None:
    await setup_entry(hass, make_entry(NAT, snmp_enabled=False, write_access=True, **options))


async def test_open_for_an_hour_closes_by_itself(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    await _setup(hass)
    switch = _id(hass, SWITCH_DOMAIN, "natsrv_", SERVER_B)
    select = _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B)
    sensor = _id(hass, SENSOR_DOMAIN, "natcloses_", SERVER_B)
    assert _state(hass, select).state == "closed"
    assert _state(hass, sensor).state == STATE_UNKNOWN
    await _select(hass, select, "open_1h")
    assert _status(xml_api, B1_FORWARD) == _status(xml_api, B1_LOOPBACK) == "Enable"
    assert _state(hass, switch).state == STATE_ON
    assert _state(hass, select).state == "open_1h"
    closes_at = dt_util.parse_datetime(_state(hass, sensor).state)
    assert closes_at is not None
    assert abs(closes_at - (dt_util.utcnow() + timedelta(hours=1))) < timedelta(seconds=5)
    await _later(hass, freezer, 61)
    assert _status(xml_api, B1_FORWARD) == _status(xml_api, B1_LOOPBACK) == "Disable"
    assert _state(hass, switch).state == STATE_OFF
    assert _state(hass, select).state == "closed"
    assert _state(hass, sensor).state == STATE_UNKNOWN


async def test_a_tap_opens_without_a_timer(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await _setup(hass)
    await _switch(hass, _id(hass, SWITCH_DOMAIN, "natsrv_", SERVER_B), True)
    assert _state(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B)).state == "open"
    assert _state(hass, _id(hass, SENSOR_DOMAIN, "natcloses_", SERVER_B)).state == STATE_UNKNOWN


async def test_a_tap_ends_the_timer(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    await _setup(hass)
    await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_30m")
    switch = _id(hass, SWITCH_DOMAIN, "natsrv_", SERVER_B)
    await _switch(hass, switch, False)
    await _switch(hass, switch, True)  # open again, now without an end
    await _later(hass, freezer, 31)
    assert _status(xml_api, B1_FORWARD) == "Enable"


async def test_closing_through_the_select(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await _setup(hass)
    await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_A), "closed")
    assert _status(xml_api, A1_FORWARD) == _status(xml_api, A1_LOOPBACK) == "Disable"


async def test_the_end_time_survives_a_restart(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    switch = "switch.ports_192_0_2_117_server_a1"
    mock_restore_cache_with_extra_data(hass, ((
        State(switch, STATE_ON),
        {
            "until": (dt_util.utcnow() + timedelta(minutes=10)).isoformat(),
            "duration": 1800, "revert_to": False, "closed": [],
        },
    ),))
    await _setup(hass)
    assert _id(hass, SWITCH_DOMAIN, "natsrv_", SERVER_A) == switch
    assert _state(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_A)).state == "open_30m"
    await _later(hass, freezer, 11)
    assert _status(xml_api, A1_FORWARD) == _status(xml_api, A1_LOOPBACK) == "Disable"


async def test_a_failed_close_is_tried_again_after_the_next_poll(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    await _setup(hass)
    await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_30m")
    xml_api.reject_sets.add("NATRule")
    await _later(hass, freezer, 31)
    assert _status(xml_api, B1_FORWARD) == "Enable"
    assert "Could not close 192.0.2.34-SERVER_B1" in caplog.text
    xml_api.reject_sets.clear()
    freezer.tick(switch_module.END_RETRY_INTERVAL)
    coordinator = hass.config_entries.async_get_entry(ENTRY_ID).runtime_data.xml  # type: ignore[union-attr]
    await coordinator.async_refresh()
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _status(xml_api, B1_FORWARD) == _status(xml_api, B1_LOOPBACK) == "Disable"


async def test_no_select_or_sensor_without_allow_changes_or_for_a_protected_server(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await _setup(hass, protected_port_forwards=["npm"])
    registry = er.async_get(hass)
    assert registry.async_get_entity_id(SELECT_DOMAIN, DOMAIN, f"{ENTRY_ID}_natmode_npm") is None
    assert registry.async_get_entity_id(SENSOR_DOMAIN, DOMAIN, f"{ENTRY_ID}_natcloses_npm") is None
    assert _id(hass, SELECT_DOMAIN, "natmode_", SERVER_A)
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    hass.config_entries.async_update_entry(entry, options={**entry.options, "write_access": False})
    await hass.async_block_till_done()
    assert registry.async_get_entity_id(SELECT_DOMAIN, DOMAIN, f"{ENTRY_ID}_natmode_{SERVER_A}") is None
    assert registry.async_get_entity_id(SENSOR_DOMAIN, DOMAIN, f"{ENTRY_ID}_natcloses_{SERVER_A}") is None


# ── The action ────────────────────────────────────────────────────────────────


async def test_the_action_opens_for_a_while_through_the_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    await _setup(hass)
    await _action(hass, port_forward=_switch_of(hass, SERVER_B), open=True, duration={"minutes": 90})
    assert _status(xml_api, B1_FORWARD) == "Enable"
    switch = _state(hass, _id(hass, SWITCH_DOMAIN, "natsrv_", SERVER_B))
    assert switch.attributes["until"] is not None
    # A time the select doesn't offer: the select says "open".
    assert _state(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B)).state == "open"
    await _later(hass, freezer, 91)
    assert _status(xml_api, B1_FORWARD) == "Disable"


async def test_a_duration_only_goes_with_opening(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await _setup(hass)
    with pytest.raises(ServiceValidationError) as err:
        await _action(hass, port_forward=_switch_of(hass, SERVER_A), open=False, duration={"minutes": 30})
    assert err.value.translation_key == "port_forward_duration_open_only"


async def test_a_protected_server_needs_the_flag(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await _setup(hass, protected_port_forwards=["npm"])
    with pytest.raises(ServiceValidationError) as err:
        await _action(hass, port_forward=_sensor_of(hass, "npm", "HTTP"), open=False)
    assert err.value.translation_key == "port_forward_protected"
    assert all(_status(xml_api, name) == "Enable" for name in NPM)
    events: list[dict[str, Any]] = []
    hass.bus.async_listen(f"{DOMAIN}_change", lambda event: events.append(dict(event.data)))
    await _action(hass, port_forward=_sensor_of(hass, "npm", "HTTP"), open=False, protected=True)
    assert all(
        _status(xml_api, name) == "Disable"
        for name in (*NPM, "DNAT to HASSIO_1686373527680", "Loopback_NAT#6_DNAT to HASSIO_1686373527680")
    )
    assert [(e["kind"], e["name"], e["state"]) for e in events] == [("port_forward", "npm", "off")]
    await _action(hass, port_forward=_sensor_of(hass, "npm", "HTTP"), open=True, protected=True)
    assert all(_status(xml_api, name) == "Enable" for name in NPM)


async def test_a_protected_server_is_never_timed(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await _setup(hass, protected_port_forwards=["npm"])
    with pytest.raises(ServiceValidationError) as err:
        await _action(hass, port_forward=_sensor_of(hass, "npm", "HTTP"), open=True, protected=True, duration={"hours": 1})
    assert err.value.translation_key == "port_forward_protected_timed"


async def test_only_a_port_forward_can_be_picked(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await _setup(hass)
    with pytest.raises(ServiceValidationError) as err:
        await _action(hass, port_forward=_id(hass, SENSOR_DOMAIN, "", "nat_open_forwards"), open=False)
    assert err.value.translation_key == "not_a_port_forward"


async def test_a_refused_write_of_a_protected_server(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await _setup(hass, protected_port_forwards=["npm"])
    xml_api.reject_sets.add("NATRule")
    with pytest.raises(HomeAssistantError) as err:
        await _action(hass, port_forward=_sensor_of(hass, "npm", "HTTP"), open=False, protected=True)
    assert err.value.translation_key == "write_failed"


async def test_the_action_needs_allow_changes(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(NAT, snmp_enabled=False))
    with pytest.raises(ServiceValidationError) as err:
        await _action(hass, port_forward=_sensor_of(hass, SERVER_A, "SVC_A1"), open=False)
    assert err.value.translation_key == "write_access_disabled"


@pytest.mark.usefixtures("hass_owner_user")
async def test_the_action_needs_an_admin(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await _setup(hass)
    user = await hass.auth.async_create_user("Kid", group_ids=[GROUP_ID_USER])
    with pytest.raises(ServiceValidationError) as err:
        await _action(hass, Context(user_id=user.id), port_forward=_switch_of(hass, SERVER_A), open=False)
    assert err.value.translation_key == "admin_required"
    assert _status(xml_api, A1_FORWARD) == "Enable"


async def test_a_switch_closed_elsewhere_gets_every_rule_back(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The action on a server with a switch keeps its remembered rules."""
    await _setup(hass)
    _set_status(xml_api, A1_LOOPBACK, "Disable")
    await _action(hass, port_forward=_switch_of(hass, SERVER_A), open=False)
    await _action(hass, port_forward=_switch_of(hass, SERVER_A), open=True)
    assert _status(xml_api, A1_FORWARD) == "Enable"
    assert _status(xml_api, A1_LOOPBACK) == "Disable"  # it was off before


async def test_a_sensor_picks_its_server_too(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """A server with a switch, picked by one of its sensors, goes through the switch."""
    await _setup(hass)
    await _action(hass, port_forward=_sensor_of(hass, SERVER_B, "SVC_B"), open=True, duration={"minutes": 30})
    assert _status(xml_api, B1_FORWARD) == "Enable"
    assert _state(hass, _switch_of(hass, SERVER_B)).attributes["until"] is not None


async def test_closes_at_is_a_diagnostic_entity(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """Out of the way on the device page (#287 review)."""
    await _setup(hass)
    entry = er.async_get(hass).async_get(_id(hass, SENSOR_DOMAIN, "natcloses_", SERVER_A))
    assert entry is not None
    assert entry.entity_category == "diagnostic"


async def test_the_select_and_sensor_are_named_after_the_server(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The device is "Ports" (#286 review): the names add only the server,
    not "Port forward" a second time."""
    await _setup(hass)
    select = _state(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_A))
    sensor = _state(hass, _id(hass, SENSOR_DOMAIN, "natcloses_", SERVER_A))
    assert select.attributes["friendly_name"] == f"Ports {SERVER_A} access"
    assert sensor.attributes["friendly_name"] == f"Ports {SERVER_A} closes"
    # Only the name changed (#67): the entity ID stays "…_closes_at".
    assert sensor.entity_id.endswith("_closes_at")


async def test_a_server_whose_timer_runs_cannot_be_protected(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Its switch, and the timer with it, would go, and it would stay open
    (#287 review)."""
    await _setup(hass)
    await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_1h")
    result = await hass.config_entries.options.async_init(ENTRY_ID)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "write_access"}
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], in_sections(result, {"write_access": True, "protected_port_forwards": [SERVER_B]}),
    )
    assert result["errors"] == {"base": "port_forward_timer_running"}
    assert result["description_placeholders"]["names"] == SERVER_B
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], in_sections(result, {"write_access": True, "protected_port_forwards": [SERVER_A]}),
    )
    assert result["step_id"] == "unsaved"  # a server without a timer may be protected


async def test_a_half_opened_server_still_closes_on_time(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """One rule refused: the server is partly open, and the timer stays
    (#287 review, Must 1)."""
    await _setup(hass)
    xml_api.reject_records.add(B1_LOOPBACK)
    with pytest.raises(HomeAssistantError):
        await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_1h")
    assert _status(xml_api, B1_FORWARD) == "Enable"
    assert _state(hass, _switch_of(hass, SERVER_B)).attributes["until"] is not None
    xml_api.reject_records.clear()
    await _later(hass, freezer, 61)
    assert _status(xml_api, B1_FORWARD) == _status(xml_api, B1_LOOPBACK) == "Disable"


async def test_an_opening_whose_answer_never_came_still_closes_on_time(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Applied, but neither the answer nor the read-back arrived: whether it
    is open nobody knows, so the timer stays (#287 review, Must 1)."""
    monkeypatch.setattr(
        "custom_components.sophos_firewall.sophos_client.WRITE_READBACK_INTERVAL", 0
    )
    await _setup(hass)
    xml_api.timeout_sets.add("NATRule")
    xml_api.break_gets_after_set.add("NATRule")
    with pytest.raises(HomeAssistantError):
        await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_1h")
    assert _status(xml_api, B1_FORWARD) == _status(xml_api, B1_LOOPBACK) == "Enable"
    xml_api.timeout_sets.clear()
    xml_api.break_gets_after_set.clear()
    xml_api.broken_gets.clear()
    await _later(hass, freezer, 61)
    assert _status(xml_api, B1_FORWARD) == _status(xml_api, B1_LOOPBACK) == "Disable"


async def test_a_refused_opening_has_no_timer(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Nothing changed on the firewall: nothing to close later."""
    await _setup(hass)
    xml_api.reject_sets.add("NATRule")
    with pytest.raises(HomeAssistantError):
        await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_1h")
    assert _state(hass, _switch_of(hass, SERVER_B)).attributes["until"] is None


async def _options_page(hass: HomeAssistant, page: str, data: dict[str, Any]) -> Any:
    result = await hass.config_entries.options.async_init(ENTRY_ID)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": page}
    )
    return await hass.config_entries.options.async_configure(
        result["flow_id"], in_sections(result, data)
    )


async def test_allow_changes_cannot_go_off_while_a_timer_runs(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The switch would go, and the timer with it: the server would stay
    open (#287 review, Must 2)."""
    await _setup(hass)
    await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_1h")
    result = await _options_page(hass, "write_access", {"write_access": False})
    assert result["errors"] == {"base": "port_forward_timer_running"}
    assert result["description_placeholders"]["names"] == SERVER_B


async def test_the_port_forwards_source_cannot_go_off_while_a_timer_runs(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """As for Allow changes (#287 review, Must 2)."""
    await _setup(hass)
    await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_1h")
    data = {
        "network": {"poll_xml_interfaces": True, "poll_xml_dhcp": True},
        "rules": {"poll_xml_fw_rules": True, "poll_xml_webfilter": True,
                  "poll_xml_nat_rules": False},
        "vpn_wireless": {},
        "system": {"poll_xml_backup": False},
        "intervals": {"interval_realtime": 30, "interval_fast": 120,
                      "interval_operative": 600, "interval_static": 1800},
    }
    result = await _options_page(hass, "data", data)
    assert result["errors"] == {"base": "port_forward_timer_running"}
    assert result["description_placeholders"]["names"] == SERVER_B
    # Off is the default, and still the section is open: the box to tick
    # again must not hide in it.
    assert page_field(result, "poll_xml_nat_rules")[2] is False
    assert page_field(result, "poll_xml_backup")[2] is True


@pytest.mark.parametrize("duration", [None, {"hours": 1}])
async def test_the_action_refuses_a_server_whose_switch_is_disabled(
    hass: HomeAssistant, xml_api: FakeSophosApi, duration: dict[str, int] | None
) -> None:
    """Not "protected", which it isn't, and no rules opened past the switch
    (#287 review, Should 3)."""
    await _setup(hass)
    er.async_get(hass).async_update_entity(
        _switch_of(hass, SERVER_B), disabled_by=er.RegistryEntryDisabler.USER
    )
    await hass.config_entries.async_reload(ENTRY_ID)
    await hass.async_block_till_done(wait_background_tasks=True)
    data: dict[str, Any] = {"port_forward": _sensor_of(hass, SERVER_B, "SVC_B"), "open": True}
    if duration is not None:
        data["duration"] = duration
    with pytest.raises(ServiceValidationError) as err:
        await _action(hass, **data)
    assert err.value.translation_key == "port_forward_switch_missing"
    assert _status(xml_api, B1_FORWARD) == _status(xml_api, B1_LOOPBACK) == "Disable"


async def test_the_timer_message_keeps_what_was_entered(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Another server just ticked stays ticked (#287 review, Should 4)."""
    await _setup(hass)
    await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_1h")
    result = await _options_page(
        hass, "write_access",
        {"write_access": True, "protected_port_forwards": [SERVER_A, SERVER_B]},
    )
    assert result["errors"] == {"base": "port_forward_timer_running"}
    key, _selector, collapsed = page_field(result, "protected_port_forwards")
    assert sorted(key.default()) == sorted([SERVER_A, SERVER_B])
    assert collapsed is False


async def test_closes_at_is_empty_once_the_server_was_closed_on_the_firewall(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """No time next to a closed switch (#287 review)."""
    await _setup(hass)
    await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_1h")
    sensor = _id(hass, SENSOR_DOMAIN, "natcloses_", SERVER_B)
    assert _state(hass, sensor).state != STATE_UNKNOWN
    _set_status(xml_api, B1_FORWARD, "Disable")
    _set_status(xml_api, B1_LOOPBACK, "Disable")
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    entry.runtime_data.xml.invalidate("nat_rules")
    await entry.runtime_data.xml.async_refresh()
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _state(hass, _switch_of(hass, SERVER_B)).state == STATE_OFF
    assert _state(hass, sensor).state == STATE_UNKNOWN


async def _reread_nat(hass: HomeAssistant, freezer: FrozenDateTimeFactory | None = None) -> None:
    if freezer is not None:
        # A frozen clock would read at the time of the write: the switch
        # takes only a read after its write (#94).
        freezer.tick(timedelta(seconds=1))
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    entry.runtime_data.xml.invalidate("nat_rules")
    await entry.runtime_data.xml.async_refresh()
    await hass.async_block_till_done(wait_background_tasks=True)


@pytest.mark.parametrize(
    ("page", "data"),
    [
        ("write_access", {"write_access": True, "protected_port_forwards": [SERVER_B]}),
        ("write_access", {"write_access": False}),
    ],
)
async def test_a_server_closed_on_the_firewall_holds_nothing_back(
    hass: HomeAssistant, xml_api: FakeSophosApi, page: str, data: dict[str, Any]
) -> None:
    """Its timer has nothing left to close, so "close it first" would be no
    help (#287 review, follow-up)."""
    await _setup(hass)
    await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_1h")
    _set_status(xml_api, B1_FORWARD, "Disable")
    _set_status(xml_api, B1_LOOPBACK, "Disable")
    await _reread_nat(hass)
    switch = _state(hass, _switch_of(hass, SERVER_B))
    assert switch.state == STATE_OFF
    assert switch.attributes["until"] is None  # the poll ended the timer (#299 review)
    result = await _options_page(hass, page, data)
    assert result["step_id"] == "unsaved"


async def test_a_server_of_unknown_state_still_holds_it_back(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Unknown may be open (#293)."""
    await _setup(hass)
    await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_1h")
    _set_status(xml_api, B1_FORWARD, "Enabled")  # invented, as in test_nat.py
    _set_status(xml_api, B1_LOOPBACK, "Enabled")
    await _reread_nat(hass)
    assert _state(hass, _switch_of(hass, SERVER_B)).state == STATE_UNKNOWN
    result = await _options_page(hass, "write_access", {"write_access": False})
    assert result["errors"] == {"base": "port_forward_timer_running"}


async def test_an_opening_whose_answer_never_came_still_holds_it_back(
    hass: HomeAssistant, xml_api: FakeSophosApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The switch shows off from the poll before the write, but the firewall
    is open, and only the timer will close it (#287 review, Must 1)."""
    monkeypatch.setattr(
        "custom_components.sophos_firewall.sophos_client.WRITE_READBACK_INTERVAL", 0
    )
    await _setup(hass)
    xml_api.timeout_sets.add("NATRule")
    xml_api.break_gets_after_set.add("NATRule")
    with pytest.raises(HomeAssistantError):
        await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_1h")
    assert _status(xml_api, B1_FORWARD) == "Enable"
    assert _state(hass, _switch_of(hass, SERVER_B)).state == STATE_OFF
    result = await _options_page(hass, "write_access", {"write_access": False})
    assert result["errors"] == {"base": "port_forward_timer_running"}
    assert result["description_placeholders"]["names"] == SERVER_B


async def _save_options(hass: HomeAssistant, page: str, data: dict[str, Any]) -> None:
    result = await _options_page(hass, page, data)
    assert result["step_id"] == "unsaved"
    await hass.config_entries.options.async_configure(result["flow_id"], {"next_step_id": "save"})
    await hass.async_block_till_done(wait_background_tasks=True)


@pytest.mark.parametrize(
    ("off", "on"),
    [
        ({"write_access": False}, {"write_access": True}),
        (
            {"write_access": True, "protected_port_forwards": [SERVER_B]},
            {"write_access": True, "protected_port_forwards": []},
        ),
    ],
    ids=["allow_changes", "protected"],
)
async def test_an_old_timer_does_not_come_back(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory,
    off: dict[str, Any], on: dict[str, Any],
) -> None:
    """Closed on the firewall, the switch gone for a day, opened again on
    purpose: when the switch comes back, nothing closes it (#299 review)."""
    await _setup(hass)
    await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_1h")
    _set_status(xml_api, B1_FORWARD, "Disable")
    _set_status(xml_api, B1_LOOPBACK, "Disable")
    await _reread_nat(hass, freezer)
    await _save_options(hass, "write_access", off)
    await _later(hass, freezer, 24 * 60)
    _set_status(xml_api, B1_FORWARD, "Enable")
    _set_status(xml_api, B1_LOOPBACK, "Enable")
    await _save_options(hass, "write_access", on)
    await _later(hass, freezer, 1)
    assert _status(xml_api, B1_FORWARD) == _status(xml_api, B1_LOOPBACK) == "Enable"
    switch = _state(hass, _switch_of(hass, SERVER_B))
    assert switch.state == STATE_ON
    assert switch.attributes["until"] is None


async def test_closed_and_opened_again_on_the_firewall_within_the_hour(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory
) -> None:
    """The opening on the firewall is someone's own; the timer that ended
    when the server was closed doesn't close it (#299 review)."""
    await _setup(hass)
    await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_1h")
    _set_status(xml_api, B1_FORWARD, "Disable")
    _set_status(xml_api, B1_LOOPBACK, "Disable")
    await _reread_nat(hass, freezer)
    _set_status(xml_api, B1_FORWARD, "Enable")
    _set_status(xml_api, B1_LOOPBACK, "Enable")
    await _reread_nat(hass, freezer)
    await _later(hass, freezer, 61)
    assert _status(xml_api, B1_FORWARD) == _status(xml_api, B1_LOOPBACK) == "Enable"


async def test_a_poll_from_before_the_opening_does_not_end_its_timer(
    hass: HomeAssistant, xml_api: FakeSophosApi, freezer: FrozenDateTimeFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A poll that lands after the timer started but before the switch shows
    the opening still sees the server closed: that is not the end state
    reached elsewhere, and the timer must stay."""
    await _setup(hass)
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    check = switch_module.async_require_admin

    async def _poll_lands(*args: Any) -> None:
        entry.runtime_data.xml.async_update_listeners()
        await check(*args)

    monkeypatch.setattr(switch_module, "async_require_admin", _poll_lands)
    await _select(hass, _id(hass, SELECT_DOMAIN, "natmode_", SERVER_B), "open_1h")
    assert _status(xml_api, B1_FORWARD) == "Enable"
    assert _state(hass, _switch_of(hass, SERVER_B)).attributes["until"] is not None
    await _later(hass, freezer, 61)
    assert _status(xml_api, B1_FORWARD) == _status(xml_api, B1_LOOPBACK) == "Disable"
