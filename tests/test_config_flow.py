"""Config, reauth, reconfigure and options flows through Home Assistant's flow manager."""
from __future__ import annotations

from typing import Any
from unittest.mock import patch

import aiohttp
import pytest
from aiohttp.client_reqrep import ConnectionKey
from homeassistant.auth.const import GROUP_ID_ADMIN, GROUP_ID_USER
from homeassistant.config_entries import SOURCE_USER, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType, InvalidData
from homeassistant.helpers import entity_registry as er

from custom_components.sophos_firewall import config_flow, const
from custom_components.sophos_firewall.config_flow import _split_host
from custom_components.sophos_firewall.const import (
    DEFAULT_INTERVAL_OPERATIVE,
    DEFAULT_POLL_SNMP_STATS,
    DEFAULT_POLL_XML_FW_RULES,
    DOMAIN,
    SETUP_GUIDE_URL,
)
from custom_components.sophos_firewall.rights import READ_AREA_OF_TAG
from pytest_homeassistant_custom_component.common import MockConfigEntry

from .conftest import (
    CONNECTION,
    in_sections,
    make_entry,
    page_field,
    setup_entry,
    start_reconfigure,
)
from .fake_snmp import FakeSnmpAgent
from .fake_sophos import CERTIFICATE_SHA256, HOST, PORT, USERNAME, FakeSophosApi
from .setup_pages import to_snmp


INTERVALS: dict[str, Any] = {
    "interval_realtime": 30, "interval_fast": 120, "interval_operative": 600,
    "interval_static": 1800,
}
DATA: dict[str, Any] = {
    "network": {"poll_xml_interfaces": True, "poll_xml_dhcp": True},
    "rules": {"poll_xml_fw_rules": True, "poll_xml_webfilter": True},
    "vpn_wireless": {},
    "system": {"poll_xml_backup": False},
    "intervals": INTERVALS,
}
SNMP_DATA: dict[str, Any] = {
    **DATA,
    "network": {**DATA["network"], "poll_snmp_traffic": True},
    "vpn_wireless": {"poll_snmp_tunnels": True},
    "system": {**DATA["system"], "poll_snmp_stats": True, "poll_snmp_services": True,
               "poll_snmp_health": True, "poll_snmp_ha": False, "poll_snmp_licenses": True},
}


#: What a setup without verification stores: the connection and the pin of
#: the certificate the user confirmed (#151).
PINNED: dict[str, Any] = {**CONNECTION, "certificate_sha256": CERTIFICATE_SHA256}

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
def v3_agent(snmp_agent: FakeSnmpAgent, snmp_waits_for_answers: None) -> FakeSnmpAgent:
    """An SNMPv3 agent; answers are waited for (conftest)."""
    snmp_agent.add_v3_user("ha", "sha256", "authpass1", "aes", "privpass1")
    return snmp_agent


async def _user_step(hass: HomeAssistant, user_input: dict[str, Any] = CONNECTION) -> dict[str, Any]:
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "user"
    result = await hass.config_entries.flow.async_configure(result["flow_id"], user_input)
    return await _to_snmp(hass, await _confirm_certificate(hass, result))


async def _to_snmp(hass: HomeAssistant, result: dict[str, Any]) -> dict[str, Any]:
    """Past the check of what the login may read; an error page stays."""
    if result.get("step_id") != "check_login":
        return result
    return await to_snmp(hass, result)


async def _confirm_certificate(hass: HomeAssistant, result: dict[str, Any]) -> dict[str, Any]:
    """Without verification, setup shows the certificate first (#151): confirm it."""
    if result.get("step_id") != "certificate":
        return result
    return await hass.config_entries.flow.async_configure(result["flow_id"], {})


async def _pick(hass: HomeAssistant, result: dict[str, Any], option: str) -> dict[str, Any]:
    """Choose an entry of the SNMP menu."""
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "snmp"
    return await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": option}
    )


async def _options(hass: HomeAssistant, entry_id: str, *path: str) -> dict[str, Any]:
    """Open Configure and follow menu entries, e.g. ("snmp", "snmp_v2c")."""
    result = await hass.config_entries.options.async_init(entry_id)
    for option in path:
        assert result["type"] is FlowResultType.MENU
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {"next_step_id": option}
        )
    return result


async def _save_and_close(hass: HomeAssistant, result: dict[str, Any]) -> dict[str, Any]:
    """A page's Submit returns to the menu (#128); "Save and close" saves."""
    assert result["type"] is FlowResultType.MENU, result
    return await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "save"}
    )


def _data_keys(result: dict[str, Any]) -> dict[str, set[str]]:
    """The option keys of the data page, by section."""
    return {
        str(name): {str(key) for key in marker.schema.schema}
        for name, marker in result["data_schema"].schema.items()
    }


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
    assert dict(entry.data) == PINNED  # only connection settings in data
    assert result["description"] == "kept_login"
    assert result["description_placeholders"] == {"name": "MyFirewall", "account": USERNAME}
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
    """The entry holds the same option keys the data page edits, so nothing
    depends on a default that only the form knows. With SNMP, that includes
    the SNMP sources; without, they stay out (as before #80)."""
    result = await _pick(hass, await _user_step(hass), snmp)
    if snmp == "snmp_v3":
        result = await hass.config_entries.flow.async_configure(result["flow_id"], V3_USER)
    options = result["result"].options
    await hass.async_block_till_done(wait_background_tasks=True)
    form = await _options(hass, result["result"].entry_id, "data")
    form_keys = set().union(*_data_keys(form).values())
    assert form_keys <= set(options)
    snmp_keys = {key for key in options if key.startswith("poll_snmp_")}
    assert bool(snmp_keys) is (snmp == "snmp_v3")


async def test_what_the_setup_reads_with_a_restricted_login(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Whether it is a full administrator, which is also the connection test,
    then the name of the firewall and what the login may read."""
    result = await _user_step(hass)
    assert result["type"] is FlowResultType.MENU
    assert [tag for op, tag in xml_api.requests] == [
        "User", "AdminSettings", *READ_AREA_OF_TAG,
    ]
    assert {op for op, _tag in xml_api.requests} == {"get"}


async def test_snmp_menu_offers_v3_first(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    result = await _user_step(hass)
    assert result["type"] is FlowResultType.MENU
    assert result["menu_options"] == ["snmp_v3", "snmp_v2c", "no_snmp"]


@pytest.mark.parametrize(
    "break_it",
    [
        lambda api: api.records.__setitem__("AdminSettings", []),   # "No. of records Zero."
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
    assert result["description_placeholders"] == {"name": HOST, "account": USERNAME}


async def test_full_flow_with_snmp_v3(
    hass: HomeAssistant, xml_api: FakeSophosApi, v3_agent: FakeSnmpAgent
) -> None:
    result = await _pick(hass, await _user_step(hass), "snmp_v3")
    assert result["step_id"] == "snmp_v3"
    result = await hass.config_entries.flow.async_configure(result["flow_id"], V3_USER)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["description"] == "kept_login"
    assert result["description_placeholders"] == {"name": "MyFirewall", "account": USERNAME}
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

    if error == "snmp_v3_no_answer":
        # Only the silent cases wait out the timeout, so only they get a short
        # one. The others need the agent's report back within it: engine
        # discovery and the authenticated request, two round trips through an
        # event loop shared with Home Assistant, in a single attempt
        # (conftest's SNMP_RETRIES = 1). 0.3 s is three pysnmp timer ticks; on
        # a busy CI runner that was sometimes too short, and the flow said
        # "no answer" instead of "authentication failed" (main 13.12.2026,
        # #173 15.12.2026).
        monkeypatch.setattr(snmp_client, "SNMP_TIMEOUT", 0.3)
    # The answering cases keep v3_agent's long timeout (conftest's
    # snmp_waits_for_answers) and return as soon as the report arrives.
    # Replies come later than the silent cases' timeout, as on a busy runner:
    # an answer must still count as one.
    v3_agent.reply_delay = 0.35
    result = await _pick(hass, await _user_step(hass), "snmp_v3")
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**V3_USER, **change}
    )
    assert result["errors"] == {"base": error}
    # the re-shown form keeps what was typed, passwords included
    assert _suggested(result) == {k: v for k, v in {**V3_USER, **change}.items() if v}
    v3_agent.reply_delay = 0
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
    assert result["description_placeholders"] == {"name": "MyFirewall", "account": USERNAME}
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
    await to_snmp(hass, result)


async def test_api_not_allowed_names_the_address_and_checks_again(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The most common first problem gets a page of its own; Submit tries again."""
    xml_api.access_code = "534"
    result = await _user_step(hass)
    assert result["step_id"] == "api_blocked"
    assert result["description_placeholders"] == {"host": HOST, "address": "192.0.2.10"}
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["step_id"] == "api_blocked"
    xml_api.access_code = None
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    await to_snmp(hass, result)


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
    result = await start_reconfigure(hass, entry)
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


# ── Host field (#71) ──────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("typed", "expected"),
    [
        ("192.0.2.1", ("192.0.2.1", None)),
        (" fw.example ", ("fw.example", None)),
        ("FW.Example", ("FW.Example", None)),            # a plain host stays as typed
        ("2001:db8::1", ("2001:db8::1", None)),          # bare IPv6
        ("192.0.2.1:4444", ("192.0.2.1", 4444)),
        ("[2001:db8::1]:4444", ("2001:db8::1", 4444)),
        ("https://192.0.2.1:4443/webconsole/webpages/login.jsp", ("192.0.2.1", 4443)),
        ("https://fw.example/", ("fw.example", None)),   # no port: the port field counts
        ("https://admin@fw.example:4444", ("fw.example", 4444)),
        ("fw.example?x=1", ("fw.example", None)),       # query and fragment
        ("fw.example#x", ("fw.example", None)),         # are dropped too
        ("", None),
        ("https://", None),
        ("fw.example:abc", None),
        ("fw.example:99999", None),
        ("fw.example:0", None),
    ],
)
def test_host_field_takes_a_pasted_address(typed: str, expected: tuple[str, int | None] | None) -> None:
    assert _split_host(typed) == expected


async def test_pasted_address_sets_host_and_port(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    result = await _user_step(
        hass, {**CONNECTION, "host": f"https://{HOST}:{PORT}/webconsole/webpages/login.jsp", "port": 443}
    )
    result = await _pick(hass, result, "no_snmp")
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert (result["data"]["host"], result["data"]["port"]) == (HOST, PORT)
    assert result["result"].unique_id == f"{HOST}:{PORT}"


async def test_invalid_host_asks_again_without_a_request(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    result = await _user_step(hass, {**CONNECTION, "host": "https://"})
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"host": "invalid_host"}
    assert xml_api.requests == []


async def test_pasted_address_of_a_configured_firewall_is_refused(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False))
    result = await _user_step(hass, {**CONNECTION, "host": f"{HOST}:{PORT}", "port": 1})
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


@pytest.mark.parametrize("typed", ["https://fw.example:4444", "fw.example:4444", "FW.EXAMPLE"])
async def test_a_firewall_is_found_whatever_the_case_of_its_host(
    hass: HomeAssistant, xml_api: FakeSophosApi, typed: str
) -> None:
    """A pasted URL gives the host in lower case (yarl), a plain host stays as
    typed; DNS ignores case (RFC 4343), so the duplicate check must too."""
    MockConfigEntry(
        domain=DOMAIN, version=2, data={**CONNECTION, "host": "FW.Example", "port": 4444},
        unique_id="FW.Example:4444",
    ).add_to_hass(hass)
    result = await _user_step(hass, {**CONNECTION, "host": typed, "port": 4444})
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


# ── Reconfigure ───────────────────────────────────────────────────────────────


async def test_reconfigure_validates_credentials(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await start_reconfigure(hass, entry)
    assert result["step_id"] == "reconfigure_connection"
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


async def test_reconfigure_keeps_the_password_when_left_empty(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await start_reconfigure(hass, entry)
    without_password = {k: v for k, v in CONNECTION.items() if k != "password"}
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**without_password, "verify_ssl": False}
    )
    assert result["reason"] == "reconfigure_successful"
    assert entry.data["password"] == CONNECTION["password"]


async def test_reconfigure_with_invalid_host_asks_again(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await start_reconfigure(hass, entry)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**CONNECTION, "host": "fw.example:abc"}
    )
    assert result["errors"] == {"host": "invalid_host"}
    assert entry.data["host"] == HOST


async def test_reconfigure_to_another_host_keeps_entities(
    hass: HomeAssistant, xml_api: FakeSophosApi, aioclient_mock
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    registry = er.async_get(hass)
    before = {e.entity_id: e.unique_id for e in er.async_entries_for_config_entry(registry, entry.entry_id)}
    aioclient_mock.post("https://localhost:4444/webconsole/APIController", side_effect=xml_api.handle)

    result = await start_reconfigure(hass, entry)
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
    result = await start_reconfigure(hass, entry)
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
    result = await start_reconfigure(hass, entry)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**CONNECTION, "host": "192.0.2.99"}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


async def test_reconfigure_to_another_entry_in_other_case_is_refused(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    MockConfigEntry(
        domain=DOMAIN, version=2, data={**CONNECTION, "host": "FW.Example"}, unique_id="FW.Example:4444"
    ).add_to_hass(hass)
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await start_reconfigure(hass, entry)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**CONNECTION, "host": "https://fw.example:4444"}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


# ── Options ───────────────────────────────────────────────────────────────────


async def test_options_are_a_menu(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """#71: Configure opens a menu, and SNMP offers the setup's three choices."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id)
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "init"
    assert result["menu_options"] == [
        "write_access", "parental_control", "data", "snmp", "syslog", "netflow", "check", "save",
    ]
    result = await _options(hass, entry.entry_id, "snmp")
    assert result["type"] is FlowResultType.MENU
    assert result["menu_options"] == ["snmp_v3", "snmp_v2c", "no_snmp", "back"]


async def test_options_change_several_pages_and_save_once(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """#128: since #96 each page saved and closed, so a second change meant
    opening Configure again. Now each page returns to the menu, the menu says
    there are unsaved changes, and "Save and close" saves them all at once,
    with one reload."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    before = dict(entry.options)
    result = await _options(hass, entry.entry_id, "write_access")
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"write_access": True}
    )
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "unsaved"
    # Allow changes brings the parental-control page (R12).
    assert result["menu_options"] == [
        "write_access", "parental_control", "data", "snmp", "syslog", "netflow", "check", "save",
    ]
    assert result["description_placeholders"] == {"pages": "Allow changes"}
    assert dict(entry.options) == before  # nothing written yet
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "data"}
    )
    assert result["step_id"] == "data"
    data = {**DATA, "intervals": {**INTERVALS, "interval_fast": 90}}
    result = await hass.config_entries.options.async_configure(result["flow_id"], data)
    assert result["step_id"] == "unsaved"
    assert result["description_placeholders"] == {"pages": "Allow changes, Data and intervals"}
    with patch.object(
        hass.config_entries, "async_reload", wraps=hass.config_entries.async_reload
    ) as reload:
        result = await _save_and_close(hass, result)
        await hass.async_block_till_done(wait_background_tasks=True)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options["write_access"] is True
    assert entry.options["interval_fast"] == 90
    assert reload.call_count == 1
    assert entry.state is ConfigEntryState.LOADED


@pytest.mark.parametrize("page", ["write_access", "data"])
async def test_a_page_submitted_as_it_is_changes_nothing(
    hass: HomeAssistant, xml_api: FakeSophosApi, page: str
) -> None:
    """OK leads back to the menu; an entry without the options stays as it is."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    before = dict(entry.options)
    result = await _options(hass, entry.entry_id, page)
    as_shown = {"write_access": False} if page == "write_access" else DATA
    result = await hass.config_entries.options.async_configure(result["flow_id"], as_shown)
    assert result["step_id"] == "init"
    await _save_and_close(hass, result)
    assert dict(entry.options) == before


async def test_a_page_changed_back_is_not_unsaved(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id)
    for wanted, step in ((True, "unsaved"), (False, "init")):
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {"next_step_id": "write_access"}
        )
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {"write_access": wanted}
        )
        assert result["step_id"] == step


async def test_the_menu_names_changed_pages_in_the_language_of_home_assistant(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    hass.config.language = "de"
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id, "write_access")
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"write_access": True}
    )
    assert result["description_placeholders"] == {"pages": "Änderungen erlauben"}


def test_every_option_belongs_to_a_page() -> None:
    """An option without a page would leave a gap in the list of changes."""
    options = [
        value for name, value in vars(const).items()
        if name.startswith(("CONF_POLL_", "CONF_INTERVAL_", "CONF_SNMP_", "CONF_PARENTAL_", "CONF_SYSLOG_", "CONF_NETFLOW_"))
    ] + [const.CONF_WRITE_ACCESS, const.CONF_ALLOWED_USERS]
    for key in options:
        pages = [p for p, start in config_flow.OPTION_PAGES.items() if key.startswith(start)]
        assert len(pages) == 1, key


async def test_options_page_shows_what_was_changed_in_this_visit(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """A page opened again in the same visit shows the unsaved value."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id, "write_access")
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"write_access": True}
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "write_access"}
    )
    assert result["data_schema"]({})["write_access"] is True


async def test_snmp_menu_leads_back_without_losing_changes(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Review of #132: the SNMP sub-menu had no way back, so someone who
    opened it by mistake with unsaved changes had to pick a version or close
    the dialog and lose them."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id, "write_access")
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"write_access": True}
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "snmp"}
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "back"}
    )
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "unsaved"
    result = await _save_and_close(hass, result)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["write_access"] is True
    assert entry.options["snmp_enabled"] is False


async def test_closing_options_without_saving_changes_nothing(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    before = dict(entry.options)
    result = await _options(hass, entry.entry_id, "write_access")
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"write_access": True}
    )
    hass.config_entries.options.async_abort(result["flow_id"])  # the dialog's ✕
    await hass.async_block_till_done()
    assert dict(entry.options) == before


async def test_save_without_changes_keeps_the_entry_loaded(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    before = dict(entry.options)
    result = await _options(hass, entry.entry_id, "save")
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)
    assert dict(entry.options) == before
    assert entry.state is ConfigEntryState.LOADED


async def test_allow_changes_writes_options_only(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """Regression (A12): v1.0.x wrote data and options → two reloads."""
    entry = make_entry(snmp_enabled=False, options={"interval_realtime": 45})
    await setup_entry(hass, entry)
    data_before = dict(entry.data)
    result = await _options(hass, entry.entry_id, "write_access")
    assert result["step_id"] == "write_access"
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"write_access": True}
    )
    result = await _save_and_close(hass, result)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)
    assert dict(entry.data) == data_before
    assert entry.options["write_access"] is True
    assert entry.options["interval_realtime"] == 45  # the other options stay
    assert entry.state is ConfigEntryState.LOADED
    assert hass.states.get("switch.myfirewall_switch_fwrule_block_guest") is not None


async def test_allow_changes_hides_also_allowed_for_without_candidates(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """#104: with only admins (and system users), there is nobody to list."""
    await hass.auth.async_create_user("Parent", group_ids=[GROUP_ID_ADMIN])
    await hass.auth.async_create_system_user("Voice", group_ids=[GROUP_ID_USER])
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id, "write_access")
    assert list(result["data_schema"].schema) == ["write_access"]
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"write_access": True}
    )
    await _save_and_close(hass, result)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["allowed_users"] == []


async def test_allow_changes_lists_users_without_admin_rights(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """#104: one checkbox per active user without admin rights, by name;
    admins, deactivated and system users are not listed. Saving keeps only
    users that can still be listed, so a deleted one drops out."""
    await hass.auth.async_create_user("Parent", group_ids=[GROUP_ID_ADMIN])
    sam = await hass.auth.async_create_user("sam", group_ids=[GROUP_ID_USER])
    alex = await hass.auth.async_create_user("Alex", group_ids=[GROUP_ID_USER])
    gone = await hass.auth.async_create_user("Guest", group_ids=[GROUP_ID_USER])
    await hass.auth.async_deactivate_user(gone)
    await hass.auth.async_create_system_user("Voice", group_ids=[GROUP_ID_USER])
    entry = make_entry(
        snmp_enabled=False, write_access=True, allowed_users=[sam.id, "deleted-user"]
    )
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id, "write_access")
    key, selector, collapsed = page_field(result, "allowed_users")
    assert collapsed is False  # somebody is ticked
    config = selector.config
    assert config["multiple"] is True and config["mode"] == "list"
    assert [(o["value"], o["label"]) for o in config["options"]] == [
        (alex.id, "Alex"), (sam.id, "sam")
    ]
    assert key.default() == [sam.id]  # the deleted user is not offered
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], in_sections(result, {"write_access": True, "allowed_users": [alex.id, sam.id]})
    )
    await _save_and_close(hass, result)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["allowed_users"] == [alex.id, sam.id]
    assert entry.state is ConfigEntryState.LOADED


async def test_options_flow_tests_snmp_when_enabled(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id, "snmp", "snmp_v2c")
    assert result["step_id"] == "snmp_v2c"
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"snmp_community": "wrong"}
    )
    assert result["errors"] == {"base": "snmp_cannot_connect"}
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"snmp_community": "public"}
    )
    result = await _save_and_close(hass, result)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["snmp_enabled"] is True
    assert hass.states.get("sensor.myfirewall_sensor_memory_percent").state == "33"


async def test_without_snmp_turns_it_off_and_keeps_the_credentials(
    hass: HomeAssistant, xml_api: FakeSophosApi, v3_agent: FakeSnmpAgent
) -> None:
    """As the old "Use SNMP" checkbox did: off, but nothing to retype later."""
    entry = make_entry(snmp_protocol="v3", **V3_USER)
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id, "snmp", "no_snmp")
    result = await _save_and_close(hass, result)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["snmp_enabled"] is False
    assert entry.options["snmp_v3_auth_key"] == "authpass1"
    assert hass.states.get("sensor.myfirewall_sensor_memory_percent") is None


async def test_data_page_groups_by_topic_with_the_intervals_collapsed(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry()
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id, "data")
    sections = result["data_schema"].schema
    assert list(sections) == ["network", "rules", "vpn_wireless", "system", "intervals"]
    # Every source and interval as it comes: nothing to point at (#291).
    assert all(sections[name].options["collapsed"] for name in sections)
    assert _data_keys(result)["intervals"] == set(INTERVALS)


@pytest.mark.parametrize(
    ("option", "value", "opened"),
    [
        ("poll_xml_mac_hosts", True, "rules"),  # off by default
        ("poll_snmp_traffic", False, "network"),  # on by default
        ("interval_static", 3600, "intervals"),
    ],
)
async def test_data_page_opens_the_section_that_differs_from_the_default(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent,
    option: str, value: Any, opened: str,
) -> None:
    """A collapsed section doesn't show what was changed in it (#291)."""
    entry = make_entry(options={option: value})
    await setup_entry(hass, entry)
    sections = (await _options(hass, entry.entry_id, "data"))["data_schema"].schema
    assert [name for name in sections if not sections[name].options["collapsed"]] == [opened]


async def test_an_answer_without_a_section_clears_nothing(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Nobody ticked is an empty list in its section, not a missing section."""
    await hass.auth.async_create_user("Parent", group_ids=[GROUP_ID_ADMIN])  # the owner
    sam = await hass.auth.async_create_user("sam", group_ids=[GROUP_ID_USER])
    entry = make_entry(snmp_enabled=False, write_access=True, allowed_users=[sam.id])
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id, "write_access")
    with pytest.raises(InvalidData):
        await hass.config_entries.options.async_configure(
            result["flow_id"], {"write_access": True}
        )
    assert entry.options["allowed_users"] == [sam.id]
    hass.config_entries.options.async_abort(result["flow_id"])


async def test_data_page_hides_snmp_sources_without_snmp_and_keeps_them(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """SNMP sources appear only with SNMP on (#71); saving the page without
    them keeps what is stored for them."""
    entry = make_entry(snmp_enabled=False, options={"poll_snmp_traffic": False})
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id, "data")
    assert not [
        key for key in set().union(*_data_keys(result).values()) if key.startswith("poll_snmp_")
    ]
    result = await hass.config_entries.options.async_configure(result["flow_id"], DATA)
    result = await _save_and_close(hass, result)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options["poll_snmp_traffic"] is False


async def test_options_flow_switches_interface_traffic_off(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry()
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id, "data")
    assert "poll_snmp_traffic" in _data_keys(result)["network"]
    data = {**SNMP_DATA, "network": {**SNMP_DATA["network"], "poll_snmp_traffic": False}}
    result = await hass.config_entries.options.async_configure(result["flow_id"], data)
    result = await _save_and_close(hass, result)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["poll_snmp_traffic"] is False
    assert entry.options["snmp_community"] == "public"  # SNMP untouched
    assert not entry.runtime_data.snmp.endpoint_enabled("traffic")


async def test_options_flow_skips_snmp_test_when_unchanged(
    hass: HomeAssistant, xml_api: FakeSophosApi, snmp_agent: FakeSnmpAgent
) -> None:
    entry = make_entry()  # from before 1.4: no snmp_protocol stored, so v2c
    await setup_entry(hass, entry)
    snmp_agent.drop_all = True  # a test would fail now
    result = await _options(hass, entry.entry_id, "snmp", "snmp_v2c")
    assert _suggested(result) == {} and result["data_schema"]({})["snmp_community"] == "public"
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"snmp_community": "public"}
    )
    result = await _save_and_close(hass, result)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)  # reload with dead agent


async def test_interval_out_of_range_is_refused_in_the_users_language(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Review of #96: vol.Range answered with Home Assistant's raw English
    text, and the frontend does not stop the value before Submit. The step
    now answers with a translated error, and keeps what was typed."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id, "data")
    assert result["data_schema"].schema["intervals"].options["collapsed"] is True
    bad = {**DATA, "intervals": {**INTERVALS, "interval_realtime": 5}}
    result = await hass.config_entries.options.async_configure(result["flow_id"], bad)
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "interval_out_of_range"}
    # The field to correct is shown, not hidden in a collapsed section (#105 review).
    assert result["data_schema"].schema["intervals"].options["collapsed"] is False
    assert result["description_placeholders"] == {"value": "5", "min": "10", "max": "300"}
    shown = result["data_schema"].schema["intervals"].schema.schema
    assert next(k for k in shown if str(k) == "interval_realtime").default() == 5  # kept
    good = {**DATA, "intervals": {**INTERVALS, "interval_realtime": 45}}
    result = await hass.config_entries.options.async_configure(result["flow_id"], good)
    result = await _save_and_close(hass, result)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options["interval_realtime"] == 45


async def test_intervals_are_stored_as_whole_seconds(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The number field returns a float; the options keep an int, as before."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id, "data")
    data = {**DATA, "intervals": {**INTERVALS, "interval_fast": 180.0}}
    result = await hass.config_entries.options.async_configure(result["flow_id"], data)
    await _save_and_close(hass, result)
    assert entry.options["interval_fast"] == 180
    assert isinstance(entry.options["interval_fast"], int)


async def test_options_switch_from_v2c_to_v3_and_keep_the_keys(
    hass: HomeAssistant, xml_api: FakeSophosApi, v3_agent: FakeSnmpAgent
) -> None:
    entry = make_entry()  # v2c, as set up before 1.4
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id, "snmp", "snmp_v3")
    assert result["step_id"] == "snmp_v3"
    # no v3 keys stored yet: leaving them empty is an error
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {**V3_USER, "snmp_v3_auth_key": "", "snmp_v3_priv_key": ""}
    )
    assert result["errors"] == {"base": "snmp_v3_key_missing"}
    result = await hass.config_entries.options.async_configure(result["flow_id"], V3_USER)
    result = await _save_and_close(hass, result)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["snmp_protocol"] == "v3"
    assert "snmp_community" not in entry.options
    assert hass.states.get("sensor.myfirewall_sensor_memory_percent").state == "33"

    # later: open the v3 page again; the passwords stay empty and are kept
    result = await _options(hass, entry.entry_id, "snmp", "snmp_v3")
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
    result = await _save_and_close(hass, result)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options["snmp_v3_auth_key"] == "authpass1"
    assert entry.options["snmp_v3_priv_key"] == "privpass1"


async def test_options_switch_from_v3_back_to_v2c(
    hass: HomeAssistant, xml_api: FakeSophosApi, v3_agent: FakeSnmpAgent
) -> None:
    entry = make_entry(snmp_protocol="v3", **V3_USER)
    await setup_entry(hass, entry)
    result = await _options(hass, entry.entry_id, "snmp", "snmp_v2c")
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"snmp_community": "public"}
    )
    result = await _save_and_close(hass, result)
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
    result = await _options(hass, entry.entry_id, "snmp", "snmp_v2c")
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"snmp_community": "public"}
    )
    assert result["errors"] == {"base": "unknown"}
