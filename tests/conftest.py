"""Shared fixtures.

Tests run the integration against two fakes that speak the real protocols:

* ``xml_api``    — FakeSophosApi behind Home Assistant's aiohttp test mocker
* ``snmp_agent`` — FakeSnmpAgent, a UDP SNMP agent on 127.0.0.1

Nothing inside the integration is mocked.
"""
from __future__ import annotations

import json
from collections.abc import AsyncGenerator, Generator
from pathlib import Path
from typing import Any
from unittest.mock import PropertyMock, patch

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import section

from custom_components.sophos_firewall import provisioning, setup_flow, sophos_client
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.sophos_client import SophosConnectionError
from pytest_homeassistant_custom_component.common import MockConfigEntry
from pytest_homeassistant_custom_component.test_util.aiohttp import AiohttpClientMocker

from .fake_snmp import FakeSnmpAgent, sophos_mib
from .fake_sophos import CERTIFICATE_SHA256, HOST, PASSWORD, PORT, USERNAME, FakeSophosApi

ENTRY_ID = "sophos_test_entry"
KEYS = "generated-pass1"  # what the setup generates in the tests

STRINGS = json.loads(
    (Path(sophos_client.__file__).parent / "strings.json").read_text(encoding="utf-8")
)

SNMP_MODULE = "custom_components.sophos_firewall.snmp_client"
CONFIG_FLOW_MODULE = "custom_components.sophos_firewall.config_flow"
SETUP_FLOW_MODULE = "custom_components.sophos_firewall.setup_flow"


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations: None) -> None:
    """Load custom_components/ in every test."""


@pytest.fixture(autouse=True)
def storage(hass_storage: dict[str, Any]) -> dict[str, Any]:
    """Home Assistant's .storage in memory: nothing goes from test to test."""
    return hass_storage


@pytest.fixture(autouse=True)
def entry_saved_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(setup_flow, "ENTRY_SAVED_AFTER", 0.01)


@pytest.fixture(autouse=True)
def fast_snmp() -> Generator[None]:
    """Shrink SNMP timeouts so timeout tests take about a second."""
    with (
        patch(f"{SNMP_MODULE}.SNMP_TIMEOUT", 1),
        patch(f"{SNMP_MODULE}.SNMP_RETRIES", 1),
        patch(f"{SNMP_MODULE}.SNMP_OPERATION_BUDGET", 1.5),
    ):
        yield


@pytest.fixture
def snmp_waits_for_answers() -> Generator[None]:
    """A timeout no busy runner reaches, for SNMPv3 tests that get an answer.

    SNMPv3 needs engine discovery and the authenticated request, two round
    trips through the event loop shared with Home Assistant, in one attempt
    (SNMP_RETRIES = 1 above). On the HA 2025.8 CI runner that sometimes took
    longer than fast_snmp's 1 s, and an answer was reported as silence
    (#193, #203 CI, 19.12.2026). An answer ends the wait, so this costs
    nothing on a fast runner.
    """
    with (
        patch(f"{SNMP_MODULE}.SNMP_TIMEOUT", 10),
        patch(f"{SNMP_MODULE}.SNMP_OPERATION_BUDGET", 15),
    ):
        yield


@pytest.fixture(autouse=True)
def own_address() -> Generator[None]:
    """This machine's address towards the firewall: tests open no sockets."""
    with (
        patch(f"{CONFIG_FLOW_MODULE}.own_ipv4", return_value="192.0.2.10"),
        patch(f"{SETUP_FLOW_MODULE}.own_ipv4", return_value="192.0.2.10"),
    ):
        yield


@pytest.fixture(autouse=True)
def reset_unknown_value_log() -> Generator[None]:
    """Unknown ENUM values are logged once per HA process; isolate tests."""
    from custom_components.sophos_firewall import sensor

    sensor._unknown_logged.clear()  # noqa: SLF001
    yield
    sensor._unknown_logged.clear()  # noqa: SLF001


@pytest.fixture
def entity_registry_enabled_by_default() -> Generator[None]:
    """Create entities that are disabled by default as enabled.

    Same fixture as in Home Assistant core's tests/conftest.py (PHCC does not
    ship it). Only for tests that check the *values* of such entities; the
    defaults themselves are checked without it.
    """
    with patch(
        "homeassistant.helpers.entity.Entity.entity_registry_enabled_default",
        return_value=True,
        new_callable=PropertyMock,
    ):
        yield


@pytest.fixture
def xml_api(hass: HomeAssistant, aioclient_mock: AiohttpClientMocker) -> Generator[FakeSophosApi]:
    """A fake XML API answering every request of the integration.

    The integration's dedicated XML session is replaced by one bound to
    Home Assistant's aiohttp test mocker.
    """
    api = FakeSophosApi().register(aioclient_mock)
    # As an account made for Home Assistant: it may not read the admin accounts
    # (599, measured in #233). The ``full_admin`` fixture lifts this.
    api.fail_tags["User"] = "599"

    def create_session(verify_ssl: bool, *, fingerprint: str | None = None) -> Any:
        # As session.create_xml_session: a pin applies only without verification.
        return api.track(
            aioclient_mock.create_session(hass.loop),
            fingerprint=None if verify_ssl else fingerprint,
        )

    async def read_fingerprint(host: str, port: int) -> str:
        api.certificate_reads += 1
        if api.handshake_fails:
            raise SophosConnectionError(f"Cannot reach {host}:{port}")
        return api.certificate_sha256

    async def certificate_verifies(host: str, port: int) -> bool:
        if api.handshake_fails:
            raise SophosConnectionError(f"Cannot reach {host}:{port}")
        return api.certificate_verifies

    with (
        patch(
            "custom_components.sophos_firewall.session.create_xml_session",
            side_effect=create_session,
        ),
        # The TLS handshakes of certificate pinning (#151); tests/test_certificate.py
        # runs the real ones against a real TLS server.
        patch(
            "custom_components.sophos_firewall.certificate.async_read_fingerprint",
            side_effect=read_fingerprint,
        ),
        patch(
            "custom_components.sophos_firewall.certificate.async_certificate_verifies",
            side_effect=certificate_verifies,
        ),
    ):
        yield api


@pytest.fixture
def full_admin(xml_api: FakeSophosApi) -> None:
    """The login may read the admin accounts: setup offers an own account."""
    xml_api.fail_tags.pop("User", None)


@pytest.fixture
async def snmp_agent(socket_enabled: None) -> AsyncGenerator[FakeSnmpAgent]:
    """A fake SNMP agent (virtual appliance) on a free local UDP port."""
    agent = await FakeSnmpAgent(sophos_mib()).start()
    with patch(f"{SNMP_MODULE}.DEFAULT_SNMP_PORT", agent.port):
        yield agent
    agent.stop()


@pytest.fixture
async def hardware_agent(snmp_agent: FakeSnmpAgent) -> FakeSnmpAgent:
    """The fake agent, reporting a hardware appliance (temps, fans, PSUs)."""
    snmp_agent.mib.clear()
    for oid, value in sophos_mib(hardware=True).items():
        snmp_agent.set(oid, value)
    return snmp_agent


CONNECTION: dict[str, Any] = {
    "host": HOST,
    "port": PORT,
    "username": USERNAME,
    "password": PASSWORD,
    "verify_ssl": False,
}


def make_entry(options: dict[str, Any] | None = None, **settings: Any) -> MockConfigEntry:
    """Return a (version 2) config entry for the fake firewall.

    Keyword arguments are options (snmp_enabled=False, write_access=True, …);
    ``options`` adds more, e.g. polling toggles.
    """
    return MockConfigEntry(
        domain=DOMAIN,
        title=HOST,
        unique_id=f"{HOST}:{PORT}",
        entry_id=ENTRY_ID,
        version=2,
        # An entry set up with 1.5.0 or later: without verification it
        # carries the pin of the fake firewall's certificate (#151).
        data={**CONNECTION, "certificate_sha256": CERTIFICATE_SHA256},
        options={
            "snmp_enabled": True,
            "snmp_community": "public",
            "write_access": False,
            **settings,
            **(options or {}),
        },
    )


@pytest.fixture
def no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    """The setup of an account without its pauses, with a known password."""
    monkeypatch.setattr(provisioning, "LOGIN_RETRY_AFTER", 0)
    monkeypatch.setattr(provisioning, "SNMP_RETRY_EVERY", 0)
    monkeypatch.setattr(provisioning, "SNMP_ANSWER_WITHIN", 0)
    monkeypatch.setattr(provisioning, "NETFLOW_ASK_AGAIN", 0)
    monkeypatch.setattr(provisioning, "NETFLOW_STEADY_FOR", 0)
    monkeypatch.setattr(sophos_client, "WRITE_READBACK_INTERVAL", 0)
    monkeypatch.setattr(provisioning, "new_password", lambda: KEYS)
    monkeypatch.setattr(provisioning, "new_snmp_password", lambda: KEYS)


@pytest.fixture
def setup_agent(
    snmp_agent: FakeSnmpAgent, snmp_waits_for_answers: None, xml_api: FakeSophosApi
) -> FakeSnmpAgent:
    """An agent that knows the users the setup creates."""
    for name in ("homeassistant", "homeassistant-2"):
        snmp_agent.add_v3_user(name, "sha256", KEYS, "aes", KEYS)
    snmp_agent.let_in = lambda: xml_api.snmp_open(xml_api.client_address)
    return snmp_agent


async def start_reconfigure(
    hass: HomeAssistant, entry: MockConfigEntry, page: str = "reconfigure_connection"
) -> Any:
    """Open *Reconfigure* and choose ``page`` in its menu."""
    result = await entry.start_reconfigure_flow(hass)
    return await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": page}
    )


def page_field(result: Any, name: str) -> tuple[Any, Any, bool | None]:
    """A field of an options page: its key, its selector, and whether its
    section starts collapsed (None outside a section)."""
    for key, value in result["data_schema"].schema.items():
        if key == name:
            return key, value, None
        if isinstance(value, section):
            for inner, selector in value.schema.schema.items():
                if inner == name:
                    return inner, selector, value.options["collapsed"]
    raise KeyError(name)


def in_sections(result: Any, values: dict[str, Any]) -> dict[str, Any]:
    """What the frontend sends for a page: fields under their section, and
    every section, also a collapsed one. For a menu, ``values`` as they are."""
    if result["type"] != "form":
        return values
    texts = STRINGS["options"]["step"][result["step_id"]]
    sent: dict[str, Any] = {}
    left = dict(values)
    for key, value in result["data_schema"].schema.items():
        # A label in the wrong place shows the key itself on the page.
        labels = texts["sections"][str(key)] if isinstance(value, section) else texts
        fields = value.schema.schema if isinstance(value, section) else (key,)
        assert {str(field) for field in fields} <= set(labels["data"])
        if isinstance(value, section) and str(key) not in values:
            sent[str(key)] = {
                str(inner): left.pop(str(inner))
                for inner in value.schema.schema if str(inner) in left
            }
    return {**left, **sent}


async def setup_entry(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    """Add the entry (if needed) and set it up, incl. the background SNMP refresh."""
    if hass.config_entries.async_get_entry(entry.entry_id) is None:
        entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
