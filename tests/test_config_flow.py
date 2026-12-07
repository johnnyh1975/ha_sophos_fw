"""Config, reauth, reconfigure and options flows through Home Assistant's flow manager."""
from __future__ import annotations

from typing import Any

import aiohttp
import pytest
from aiohttp.client_reqrep import ConnectionKey
from homeassistant.config_entries import SOURCE_USER, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import entity_registry as er

from custom_components.sophos_firewall.const import (
    DEFAULT_INTERVAL_OPERATIVE,
    DEFAULT_POLL_SNMP_STATS,
    DEFAULT_POLL_XML_FW_RULES,
    DOMAIN,
    SETUP_GUIDE_URL,
)
from pytest_homeassistant_custom_component.common import MockConfigEntry

from .conftest import CONNECTION, make_entry, setup_entry
from .fake_snmp import FakeSnmpAgent
from .fake_sophos import HOST, PORT, FakeSophosApi

POLLING: dict[str, Any] = {
    "realtime": {"interval_realtime": 30, "poll_xml_interfaces": True},
    "fast": {"interval_fast": 120},
    "operative": {"interval_operative": 600, "poll_xml_fw_rules": True},
    "static": {"interval_static": 1800, "poll_xml_dhcp": True,
               "poll_xml_webfilter": True, "poll_xml_backup": False},
}
SNMP_POLLING: dict[str, Any] = {
    "realtime": {**POLLING["realtime"], "poll_snmp_stats": True, "poll_snmp_services": True,
                 "poll_snmp_traffic": True},
    "fast": {**POLLING["fast"], "poll_snmp_tunnels": True, "poll_snmp_ha": False},
    "operative": {**POLLING["operative"], "poll_snmp_health": True},
    "static": {**POLLING["static"], "poll_snmp_licenses": True},
}


V3_USER: dict[str, Any] = {
    "snmp_v3_user": "ha", "snmp_v3_auth_protocol": "sha256", "snmp_v3_auth_key": "authpass1",
    "snmp_v3_priv_protocol": "aes", "snmp_v3_priv_key": "privpass1",
}


def _suggested(result: Any) -> dict[str, Any]:
    """The values a re-shown form is pre-filled with."""
    return {
        str(key): key.description["suggested_value"]
        for key in result["data_schema"].schema
        if (key.description or {}).get("suggested_value") not in (None, "")
    }


@pytest.fixture
def v3_agent(snmp_agent: FakeSnmpAgent) -> FakeSnmpAgent:
    snmp_agent.add_v3_user("ha", "sha256", "authpass1", "aes", "privpass1")
    return snmp_agent


async def _user_step(hass: HomeAssistant, user_input: dict[str, Any] = CONNECTION) -> dict[str, Any]:
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "user"
    return await hass.config_entries.flow.async_configure(result["flow_id"], user_input)


async def _pick(hass: HomeAssistant, result: dict[str, Any], option: str) -> dict[str, Any]:
    """Choose an entry of the SNMP menu."""
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "snmp"
    return await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": option}
    )


# ── User flow ─────────────────────────────────────────────────────────────────


def _certificate_error() -> aiohttp.ClientConnectorCertificateError:
    """What aiohttp raises when "Verify TLS certificate" meets a self-signed cert.

    ConnectionKey's fields differ between aiohttp versions, so they are filled
    by name from the class itself.
    """
    values: dict[str, Any] = dict.fromkeys(ConnectionKey._fields)
    values.update(host=HOST, port=PORT, is_ssl=True)
    return aiohttp.ClientConnectorCertificateError(
        ConnectionKey(**values), ValueError("self-signed certificate")
    )


async def test_user_step_links_the_setup_guide(hass: HomeAssistant) -> None:
    """The first form's description links the README (strings.json: {docs_url})."""
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert result["description_placeholders"] == {"docs_url": SETUP_GUIDE_URL}


async def test_full_flow_without_snmp(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """#71: connection, one click, done. Write access and polling are not
    asked; the entry gets the defaults the old setup forms preselected."""
    result = await _pick(hass, await _user_step(hass), "no_snmp")
    assert result["type"] is FlowResultType.CREATE_ENTRY
    entry = result["result"]
    assert entry.title == "MyFirewall"  # the firewall's hostname, not the IP
    assert entry.unique_id == f"{HOST}:{PORT}"
    assert entry.version == 2
    assert dict(entry.data) == CONNECTION  # only connection settings in data
    assert result["description"] == "without_snmp"
    assert result["description_placeholders"] == {"name": "MyFirewall"}
    assert entry.options["write_access"] is False
    assert entry.options["snmp_enabled"] is False
    assert entry.options["snmp_protocol"] == "v3"  # offered first if SNMP is turned on later
    assert entry.options["interval_operative"] == DEFAULT_INTERVAL_OPERATIVE
    assert entry.options["poll_xml_fw_rules"] is DEFAULT_POLL_XML_FW_RULES
    assert not [key for key in entry.options if key.startswith("poll_snmp_")]


@pytest.mark.parametrize("snmp", ["no_snmp", "snmp_v3"])
async def test_setup_stores_every_polling_option(
    hass: HomeAssistant, xml_api: FakeSophosApi, v3_agent: FakeSnmpAgent, snmp: str
) -> None:
    """The entry holds the same option keys the options form edits, so
    nothing depends on a default that only the form knows. With SNMP, that
    includes the SNMP sources; without, they stay out (as before #80)."""
    result = await _pick(hass, await _user_step(hass), snmp)
    if snmp == "snmp_v3":
        result = await hass.config_entries.flow.async_configure(result["flow_id"], V3_USER)
    options = result["result"].options
    await hass.async_block_till_done(wait_background_tasks=True)
    form = await hass.config_entries.options.async_init(result["result"].entry_id)
    form_keys = {
        str(key)
        for marker in form["data_schema"].schema.values()
        if hasattr(marker, "schema")
        for key in marker.schema.schema
    }
    snmp_keys = {key for key in form_keys if key.startswith("poll_snmp_")}
    assert snmp_keys, "the options form lists SNMP sources"
    if snmp == "snmp_v3":
        assert form_keys <= set(options)
    else:
        assert form_keys - snmp_keys <= set(options)
        assert not snmp_keys & set(options)


async def test_setup_logs_in_once(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """Step 1 is one request: the hostname read is the connection test."""
    result = await _user_step(hass)
    assert result["type"] is FlowResultType.MENU
    assert xml_api.requests == [("get", "AdminSettings")]


async def test_snmp_menu_offers_v3_first(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    result = await _user_step(hass)
    assert result["type"] is FlowResultType.MENU
    assert result["menu_options"] == ["snmp_v3", "snmp_v2c", "no_snmp"]


@pytest.mark.parametrize(
    "break_it",
    [
        lambda api: api.records.__setitem__("AdminSettings", []),   # "Number of records Zero."
        lambda api: api.broken_gets.add("AdminSettings"),           # error answer
    ],
)
async def test_title_falls_back_to_the_host(
    hass: HomeAssistant, xml_api: FakeSophosApi, break_it
) -> None:
    """The hostname is only for the title: without it, setup goes on."""
    break_it(xml_api)
    result = await _pick(hass, await _user_step(hass), "no_snmp")
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["result"].title == HOST
    assert result["description_placeholders"] == {"name": HOST}


async def test_full_flow_with_snmp_v3(
    hass: HomeAssistant, xml_api: FakeSophosApi, v3_agent: FakeSnmpAgent
) -> None:
    result = await _pick(hass, await _user_step(hass), "snmp_v3")
    assert result["step_id"] == "snmp_v3"
    result = await hass.config_entries.flow.async_configure(result["flow_id"], V3_USER)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["description"] == "with_snmp"
    assert result["description_placeholders"] == {"name": "MyFirewall", "snmp": "SNMPv3"}
    entry = result["result"]
    assert {k: entry.options[k] for k in V3_USER} == V3_USER
    assert entry.options["snmp_enabled"] is True
    assert entry.options["snmp_protocol"] == "v3"
    assert entry.options["poll_snmp_stats"] is DEFAULT_POLL_SNMP_STATS
    assert entry.options["write_access"] is False
    assert "snmp_community" not in entry.options
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.state is ConfigEntryState.LOADED
    assert hass.states.get("sensor.myfirewall_sensor_memory_percent").state == "33"


@pytest.mark.parametrize(
    ("change", "error"),
    [
        ({"snmp_v3_user": "other"}, "snmp_auth_failed"),            # Unknown USM user
        ({"snmp_v3_auth_key": "wrongpass"}, "snmp_auth_failed"),    # Wrong SNMP PDU digest
        ({"snmp_v3_auth_protocol": "sha512"}, "snmp_auth_failed"),
        ({"snmp_v3_priv_key": "wrongpass"}, "snmp_v3_no_answer"),   # silence, as on SFOS
        ({"snmp_v3_priv_protocol": "des"}, "snmp_v3_no_answer"),
        ({"snmp_v3_priv_protocol": "none"}, "snmp_auth_failed"),    # unsupportedSecLevel
        ({"snmp_v3_auth_key": ""}, "snmp_v3_key_missing"),
        ({"snmp_v3_priv_key": ""}, "snmp_v3_key_missing"),
    ],
)
async def test_snmp_v3_errors_and_recovery(
    hass: HomeAssistant, xml_api: FakeSophosApi, v3_agent: FakeSnmpAgent,
    monkeypatch: pytest.MonkeyPatch, change: dict[str, str], error: str,
) -> None:
    from custom_components.sophos_firewall import snmp_client

    monkeypatch.setattr(snmp_client, "SNMP_TIMEOUT", 0.3)  # the silent cases time out
    result = await _pick(hass, await _user_step(hass), "snmp_v3")
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**V3_USER, **change}
    )
    assert result["errors"] == {"base": error}
    # the re-shown form keeps what was typed, passwords included
    assert _suggested(result) == {k: v for k, v in {**V3_USER, **change}.items() if v}
    result = await hass.config_entries.flow.async_configure(result["flow_id"], V3_USER)
    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_full_flow_with_snmp(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    result = await _pick(hass, await _user_step(hass), "snmp_v2c")
    assert result["step_id"] == "snmp_v2c"
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"snmp_community": "public"}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["description_placeholders"] == {"name": "MyFirewall", "snmp": "SNMPv2c"}
    assert result["result"].options["snmp_protocol"] == "v2c"
    await hass.async_block_till_done(wait_background_tasks=True)
    assert result["result"].state is ConfigEntryState.LOADED
    assert hass.states.get("sensor.myfirewall_sensor_memory_percent").state == "33"


async def test_snmp_step_error_and_recovery(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    result = await _pick(hass, await _user_step(hass), "snmp_v2c")
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"snmp_community": "wrong"}
    )
    assert result["errors"] == {"base": "snmp_cannot_connect"}
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"snmp_community": "public"}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY


@pytest.mark.parametrize(
    ("setup_fake", "error"),
    [
        (lambda api: setattr(api, "password", "other"), "invalid_auth"),
        (lambda api: setattr(api, "access_code", "534"), "api_access_denied"),
        (lambda api: setattr(api, "exc", TimeoutError()), "cannot_connect"),
        (lambda api: setattr(api, "exc", _certificate_error()), "certificate_not_trusted"),
        (lambda api: setattr(api, "exc", RuntimeError("bug")), "unknown"),
    ],
)
async def test_user_step_errors_and_recovery(
    hass: HomeAssistant, xml_api: FakeSophosApi, setup_fake, error: str
) -> None:
    setup_fake(xml_api)
    result = await _user_step(hass)
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": error}
    assert _suggested(result) == CONNECTION  # the typed password too

    fresh = FakeSophosApi()
    xml_api.password, xml_api.access_code, xml_api.exc = fresh.password, None, None
    result = await hass.config_entries.flow.async_configure(result["flow_id"], CONNECTION)
    assert result["step_id"] == "snmp"


async def test_same_firewall_cannot_be_added_twice(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    make_entry().add_to_hass(hass)
    result = await _user_step(hass)
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


async def test_duplicate_detected_even_without_entry_unique_id(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    MockConfigEntry(domain=DOMAIN, data=dict(CONNECTION), version=2).add_to_hass(hass)
    result = await _user_step(hass)
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


# ── Reauth ────────────────────────────────────────────────────────────────────


async def test_reauth(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    xml_api.password = "new-password"
    result = await entry.start_reauth_flow(hass)
    assert result["step_id"] == "reauth_confirm"
    assert result["description_placeholders"]["host"] == HOST
    assert result["description_placeholders"]["username"] == "admin"

    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"password": "wrong"})
    assert result["errors"] == {"base": "invalid_auth"}
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"password": "new-password"}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reauth_successful"
    assert entry.data["password"] == "new-password"
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED


RELOAD_WARNING = "should use it for scheduling a reload"


async def _admin_gets_after(hass: HomeAssistant, xml_api: FakeSophosApi, before: int) -> int:
    await hass.async_block_till_done(wait_background_tasks=True)
    return xml_api.count("get", "AdminSettings") - before


async def test_reauth_reloads_a_loaded_entry_once(
    hass: HomeAssistant, xml_api: FakeSophosApi, caplog: pytest.LogCaptureFixture
) -> None:
    """Review finding: the update listener and async_update_reload_and_abort
    both reloaded the entry (HA warns: breaks in 2026.12)."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    before = xml_api.count("get", "AdminSettings")
    xml_api.password = "new-password"
    result = await entry.start_reauth_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"password": "new-password"}
    )
    assert result["reason"] == "reauth_successful"
    assert await _admin_gets_after(hass, xml_api, before) == 1  # one setup = one reload
    assert entry.state is ConfigEntryState.LOADED
    assert RELOAD_WARNING not in caplog.text


async def test_reauth_with_the_same_password_still_reloads(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Polling stops on rejected credentials; confirming the unchanged
    password (e.g. an account that was locked) must start it again."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    before = xml_api.count("get", "AdminSettings")
    result = await entry.start_reauth_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"password": CONNECTION["password"]}
    )
    assert result["reason"] == "reauth_successful"
    assert await _admin_gets_after(hass, xml_api, before) == 1


async def test_reauth_after_failed_setup_reloads(
    hass: HomeAssistant, xml_api: FakeSophosApi, caplog: pytest.LogCaptureFixture
) -> None:
    xml_api.password = "changed-on-firewall"
    entry = make_entry(snmp_enabled=False)
    entry.add_to_hass(hass)
    assert not await hass.config_entries.async_setup(entry.entry_id)
    assert entry.state is ConfigEntryState.SETUP_ERROR
    result = await entry.start_reauth_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"password": "changed-on-firewall"}
    )
    assert result["reason"] == "reauth_successful"
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.state is ConfigEntryState.LOADED
    assert RELOAD_WARNING not in caplog.text


async def test_reconfigure_reloads_a_loaded_entry_once(
    hass: HomeAssistant, xml_api: FakeSophosApi, caplog: pytest.LogCaptureFixture
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    before = xml_api.count("get", "AdminSettings")
    xml_api.password = "rotated"
    result = await entry.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**CONNECTION, "password": "rotated"}
    )
    assert result["reason"] == "reconfigure_successful"
    assert await _admin_gets_after(hass, xml_api, before) == 1
    assert entry.state is ConfigEntryState.LOADED
    assert RELOAD_WARNING not in caplog.text


async def test_renaming_the_entry_does_not_reload_it(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    before = xml_api.count("get", "AdminSettings")
    hass.config_entries.async_update_entry(entry, title="Firewall Keller")
    assert await _admin_gets_after(hass, xml_api, before) == 0


# ── Reconfigure ───────────────────────────────────────────────────────────────


async def test_reconfigure_validates_credentials(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await entry.start_reconfigure_flow(hass)
    assert result["step_id"] == "reconfigure"
    assert result["description_placeholders"]["host"] == HOST
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**CONNECTION, "password": "wrong"}
    )
    assert result["errors"] == {"base": "invalid_auth"}
    xml_api.password = "rotated"
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**CONNECTION, "password": "rotated"}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert entry.data["password"] == "rotated"
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED


async def test_reconfigure_to_another_host_keeps_entities(
    hass: HomeAssistant, xml_api: FakeSophosApi, aioclient_mock
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    registry = er.async_get(hass)
    before = {e.entity_id: e.unique_id for e in er.async_entries_for_config_entry(registry, entry.entry_id)}
    aioclient_mock.post("https://localhost:4444/webconsole/APIController", side_effect=xml_api.handle)

    result = await entry.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**CONNECTION, "host": "localhost"}
    )
    assert result["reason"] == "reconfigure_successful"
    await hass.async_block_till_done()
    assert entry.data["host"] == "localhost"
    assert entry.unique_id == "localhost:4444"
    assert entry.title == "localhost"
    assert entry.state is ConfigEntryState.LOADED
    after = {e.entity_id: e.unique_id for e in er.async_entries_for_config_entry(registry, entry.entry_id)}
    assert after == before  # regression (A9): v1.0.x orphaned every entity


async def test_reconfigure_to_unique_id_of_another_entry_is_refused(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """An entry whose (stale) unique_id names the target address also blocks it."""
    MockConfigEntry(
        domain=DOMAIN, version=2, data={**CONNECTION, "host": "192.0.2.11"}, unique_id="192.0.2.99:4444"
    ).add_to_hass(hass)
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await entry.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**CONNECTION, "host": "192.0.2.99"}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


async def test_reconfigure_to_an_address_of_another_entry_is_refused(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    other = MockConfigEntry(
        domain=DOMAIN, version=2, data={**CONNECTION, "host": "192.0.2.99"}, unique_id="192.0.2.99:4444"
    )
    other.add_to_hass(hass)
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await entry.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**CONNECTION, "host": "192.0.2.99"}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


# ── Options ───────────────────────────────────────────────────────────────────


async def test_options_flow_writes_options_only(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """Regression (A12): v1.0.x wrote data and options → two reloads."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    data_before = dict(entry.data)
    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert result["step_id"] == "init"
    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {"snmp_enabled": False, "snmp_protocol": "v2c", "write_access": True, **SNMP_POLLING},
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)
    assert dict(entry.data) == data_before
    assert entry.options["write_access"] is True
    assert entry.options["interval_realtime"] == 30
    assert entry.state is ConfigEntryState.LOADED
    assert hass.states.get("switch.myfirewall_switch_fwrule_block_guest") is not None


async def test_options_flow_tests_snmp_when_enabled(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await hass.config_entries.options.async_init(entry.entry_id)
    user_input = {"snmp_enabled": True, "snmp_protocol": "v2c", "write_access": False, **SNMP_POLLING}
    result = await hass.config_entries.options.async_configure(result["flow_id"], user_input)
    assert result["step_id"] == "snmp_v2c"
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"snmp_community": "wrong"}
    )
    assert result["errors"] == {"base": "snmp_cannot_connect"}
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"snmp_community": "public"}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get("sensor.myfirewall_sensor_memory_percent").state == "33"


async def test_options_flow_switches_interface_traffic_off(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry()
    await setup_entry(hass, entry)
    result = await hass.config_entries.options.async_init(entry.entry_id)
    realtime = result["data_schema"].schema["realtime"].schema.schema
    assert "poll_snmp_traffic" in {str(key) for key in realtime}
    polling = {**SNMP_POLLING, "realtime": {**SNMP_POLLING["realtime"], "poll_snmp_traffic": False}}
    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {"snmp_enabled": True, "snmp_protocol": "v2c", "write_access": False, **polling},
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"snmp_community": "public"}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["poll_snmp_traffic"] is False
    assert not entry.runtime_data.snmp.endpoint_enabled("traffic")


async def test_options_flow_skips_snmp_test_when_unchanged(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry()
    await setup_entry(hass, entry)
    snmp_agent.drop_all = True  # a test would fail now
    result = await hass.config_entries.options.async_init(entry.entry_id)
    # an entry from before 1.4 (no snmp_protocol stored) shows v2c
    defaults = {str(key): key.default() for key in result["data_schema"].schema if hasattr(key, "default")}
    assert defaults["snmp_protocol"] == "v2c"
    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {"snmp_enabled": True, "snmp_protocol": "v2c", "write_access": False, **SNMP_POLLING},
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"snmp_community": "public"}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)  # reload with dead agent


async def test_interval_out_of_range_is_rejected(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    from homeassistant.data_entry_flow import InvalidData

    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await hass.config_entries.options.async_init(entry.entry_id)
    bad = {**SNMP_POLLING, "realtime": {**SNMP_POLLING["realtime"], "interval_realtime": 5}}
    with pytest.raises(InvalidData):
        await hass.config_entries.options.async_configure(
            result["flow_id"],
            {"snmp_enabled": False, "snmp_protocol": "v2c", "write_access": False, **bad},
        )


async def test_options_keep_entered_values_after_an_snmp_error(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    """The first form's values survive an error in the credentials step."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await hass.config_entries.options.async_init(entry.entry_id)
    changed = {**SNMP_POLLING, "realtime": {**SNMP_POLLING["realtime"], "interval_realtime": 77}}
    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {"snmp_enabled": True, "snmp_protocol": "v2c", "write_access": False, **changed},
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"snmp_community": "wrong"}
    )
    assert result["errors"] == {"base": "snmp_cannot_connect"}
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"snmp_community": "public"}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options["interval_realtime"] == 77


async def test_options_switch_from_v2c_to_v3_and_keep_the_keys(
    hass: HomeAssistant, xml_api: FakeSophosApi, v3_agent: FakeSnmpAgent
) -> None:
    entry = make_entry()  # v2c, as set up before 1.4
    await setup_entry(hass, entry)
    result = await hass.config_entries.options.async_init(entry.entry_id)
    form = {"snmp_enabled": True, "snmp_protocol": "v3", "write_access": False, **SNMP_POLLING}
    result = await hass.config_entries.options.async_configure(result["flow_id"], form)
    assert result["step_id"] == "snmp_v3"
    # no v3 keys stored yet: leaving them empty is an error
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {**V3_USER, "snmp_v3_auth_key": "", "snmp_v3_priv_key": ""}
    )
    assert result["errors"] == {"base": "snmp_v3_key_missing"}
    result = await hass.config_entries.options.async_configure(result["flow_id"], V3_USER)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["snmp_protocol"] == "v3"
    assert "snmp_community" not in entry.options
    assert hass.states.get("sensor.myfirewall_sensor_memory_percent").state == "33"

    # later: change an interval only; the passwords stay empty and are kept
    result = await hass.config_entries.options.async_init(entry.entry_id)
    result = await hass.config_entries.options.async_configure(result["flow_id"], form)
    assert "authpass1" not in str(result["data_schema"]({"snmp_v3_user": "ha"}))
    # a failed test re-shows what was typed, but never the stored passwords
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"snmp_v3_user": "other", "snmp_v3_auth_protocol": "sha256",
                            "snmp_v3_priv_protocol": "aes"},
    )
    assert result["errors"] == {"base": "snmp_auth_failed"}
    assert "snmp_v3_auth_key" not in _suggested(result)
    assert "authpass1" not in str(result["data_schema"]({"snmp_v3_user": "ha"}))
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"snmp_v3_user": "ha", "snmp_v3_auth_protocol": "sha256",
                            "snmp_v3_priv_protocol": "aes"},
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options["snmp_v3_auth_key"] == "authpass1"
    assert entry.options["snmp_v3_priv_key"] == "privpass1"


async def test_options_switch_from_v3_back_to_v2c(
    hass: HomeAssistant, xml_api: FakeSophosApi, v3_agent: FakeSnmpAgent
) -> None:
    entry = make_entry(snmp_protocol="v3", **V3_USER)
    await setup_entry(hass, entry)
    result = await hass.config_entries.options.async_init(entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {"snmp_enabled": True, "snmp_protocol": "v2c", "write_access": False, **SNMP_POLLING},
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"snmp_community": "public"}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options["snmp_protocol"] == "v2c"
    assert not any(key.startswith("snmp_v3_") for key in entry.options)


async def test_unexpected_snmp_error_is_reported_as_unknown(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The flow's safety net for a bug in the SNMP path. Only reachable by
    injecting an unexpected exception: every real transport, protocol and
    decoding error is a SophosSNMPError."""
    from custom_components.sophos_firewall.snmp_client import SNMPClient

    async def _bug(self: SNMPClient) -> None:
        raise RuntimeError("bug")

    monkeypatch.setattr(SNMPClient, "test_connection", _bug)
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await hass.config_entries.options.async_init(entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {"snmp_enabled": True, "snmp_protocol": "v2c", "write_access": False, **SNMP_POLLING},
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"snmp_community": "public"}
    )
    assert result["errors"] == {"base": "unknown"}
