"""Setting up profile, account and SNMP with the one-time admin login (#233)."""
from __future__ import annotations

import string
from typing import Any

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from custom_components.sophos_firewall import provisioning, sophos_client
from custom_components.sophos_firewall.provisioning import (
    AccountLoginError,
    NameTakenError,
    Plan,
    ProfileNotStoredError,
    Provisioner,
    SophosAdminClient,
    free_name,
    new_password,
    survey,
)
from custom_components.sophos_firewall.rights import WriteFunction
from custom_components.sophos_firewall.sophos_client import (
    SophosClient,
    SophosError,
    SophosTimeoutError,
    SophosWriteError,
)

from .fake_sophos import HOST, PASSWORD, PORT, USERNAME, FakeSophosApi

HERE = "192.0.2.10"
PLAN = Plan(
    account="homeassistant", profile="Home Assistant", address=HERE,
    snmp_user="homeassistant", snmp_zone="LAN",
)
MADE = ("User", "AdministrationProfile", "SNMPv3User")


pytestmark = pytest.mark.usefixtures("full_admin")


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(provisioning, "LOGIN_RETRY_AFTER", 0)
    monkeypatch.setattr(provisioning, "SNMP_RETRY_EVERY", 0)
    monkeypatch.setattr(provisioning, "SNMP_ANSWER_WITHIN", 0)
    monkeypatch.setattr(sophos_client, "WRITE_READBACK_INTERVAL", 0)


@pytest.fixture
def admin(hass: HomeAssistant, xml_api: FakeSophosApi) -> SophosAdminClient:
    return SophosAdminClient(async_get_clientsession(hass), HOST, PORT, USERNAME, PASSWORD)


class Agent:
    """Answers like the agent: only with the stored passwords, only if let in."""

    def __init__(self, api: FakeSophosApi) -> None:
        self.api = api
        self.asked = 0

    async def __call__(self, user: str, auth: str, priv: str) -> None:
        self.asked += 1
        record = _record(self.api, "SNMPv3User", user)
        zone = _record(self.api, "Zone", "LAN")
        if (
            self.api.records["SNMPAgentConfiguration"][0]["EnableAgent"] != "true"
            or zone.get("ApplianceAccess", {}).get("OtherServices", {}).get("SNMP") != "Enable"
            or (record["AuthenticationPassword"], record["EncryptionPassword"]) != (auth, priv)
        ):
            raise TimeoutError


def _record(api: FakeSophosApi, tag: str, name: str) -> dict[str, Any]:
    return next(rec for rec in api.records[tag] if rec["Name"] == name)


def _names(api: FakeSophosApi) -> dict[str, list[str]]:
    return {tag: [rec["Name"] for rec in api.records[tag]] for tag in MADE}


def _provisioner(
    hass: HomeAssistant, admin: SophosAdminClient, api: FakeSophosApi, plan: Plan = PLAN
) -> Provisioner:
    return Provisioner(
        admin, plan,
        login=lambda user, password: SophosClient(
            async_get_clientsession(hass), HOST, PORT, user, password
        ),
        ask_snmp=Agent(api),
    )


async def _run(provisioner: Provisioner) -> None:
    await provisioner.create_account()
    await provisioner.check_account()
    await provisioner.set_up_snmp()


# ── Looking first ─────────────────────────────────────────────────────────────


async def test_survey(admin: SophosAdminClient, xml_api: FakeSophosApi) -> None:
    seen = await survey(admin, HERE)
    assert not seen.restricted
    assert seen.accounts == {"admin"}
    assert seen.profiles == {"audit admin"}
    assert seen.snmp_users == {"nagios"}
    assert not seen.agent_on
    assert seen.zone == "LAN"
    assert seen.zone_needs_snmp
    assert not seen.has_wireless
    assert not seen.has_vpn
    assert seen.hostname == "MyFirewall"
    assert not [op for op, _ in xml_api.requests if op != "get"]


@pytest.mark.parametrize(
    ("address", "zone"),
    [("198.51.100.7", "IoT"), ("203.0.113.9", None), ("fd00::1", None), (None, None)],
)
async def test_zone_of_home_assistant(
    admin: SophosAdminClient, address: str | None, zone: str | None
) -> None:
    """From a VLAN, behind another router, over IPv6, unknown."""
    assert (await survey(admin, address)).zone == zone


async def test_survey_survives_what_only_preselects(
    admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    xml_api.broken_gets = {"VPNIPSecConnection", "AdminSettings"}
    seen = await survey(admin, HERE)
    assert not seen.has_vpn
    assert seen.hostname is None


async def test_survey_of_a_restricted_login(
    admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    xml_api.fail_tags["User"] = "599"
    assert (await survey(admin, HERE)).restricted
    assert ("get", "AdministrationProfile") not in xml_api.requests


async def test_a_read_error_is_not_taken_for_a_free_name(
    admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    xml_api.fail_tags["AdministrationProfile"] = "500"
    with pytest.raises(SophosError):
        await survey(admin, HERE)


async def test_free_name(admin: SophosAdminClient, xml_api: FakeSophosApi) -> None:
    xml_api.records["User"].append({"Username": "HomeAssistant", "Name": "x"})
    seen = await survey(admin, HERE)
    assert free_name("homeassistant", seen.accounts, "-") == "homeassistant-2"
    assert free_name("Home Assistant", seen.profiles, " ") == "Home Assistant"


def test_password_has_every_kind() -> None:
    password = new_password()
    assert len(password) == 32
    for kind in (string.ascii_uppercase, string.ascii_lowercase, string.digits, "!#%+-_="):
        assert set(password) & set(kind)
    assert password != new_password()


# ── Creating ──────────────────────────────────────────────────────────────────


async def test_everything_works(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    agent_before = dict(xml_api.records["SNMPAgentConfiguration"][0])
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)

    profile = _record(xml_api, "AdministrationProfile", "Home Assistant")
    assert {k: v for k, v in profile.items() if v == "Read-Only"}.keys() == {
        "Firewall", "Objects", "Network", "WebFilter",
    }
    assert "Read-Write" not in str(profile)
    assert not any(key.startswith("Set") for key in profile["VPN"])
    user = _record(xml_api, "User", "homeassistant")
    assert user["Group"] == "Offene Gruppe"
    assert user["AccessTimePolicy"] == "Immer erlaubt"
    assert user["AdminAccessNodeList"] == {"IPAddress": HERE}
    assert _record(xml_api, "SNMPv3User", "homeassistant")["AuthorizedHostsIpv4"] == HERE
    assert xml_api.records["SNMPAgentConfiguration"] == [{**agent_before, "EnableAgent": "true"}]

    outcome = provisioner.outcome
    assert outcome.missing == ()
    assert outcome.found["FirewallRule"] == 2
    assert outcome.snmp_works
    assert outcome.snmp_error is None
    assert xml_api.peak_in_flight == 1
    for secret in (outcome.password, outcome.auth_password, outcome.priv_password):
        assert secret not in repr(outcome)


async def test_rights_per_function(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    """The wireless item is known only from the firewall's own profiles, or from ours."""
    del xml_api.records["AdministrationProfile"][0]["WirelessProtection"]
    plan = Plan("ha", "HA", HERE, frozenset({
        WriteFunction.RULES, WriteFunction.WIRELESS, WriteFunction.VPN,
    }))
    provisioner = _provisioner(hass, admin, xml_api, plan)
    await _run(provisioner)
    profile = _record(xml_api, "AdministrationProfile", "HA")
    assert profile["Firewall"] == "Read-Write"
    assert profile["Objects"] == "Read-Only"
    assert profile["WirelessProtection"] == {"WirelessProtectionNetworkNetwork": "Read-Write"}
    assert profile["VPN"] == {"ConnectTunnel": "Read-Write", "OtherVPNConfigurations": "None"}
    # Without SNMP nothing of it is touched.
    assert ("get", "SNMPAgentConfiguration") not in xml_api.requests
    assert not provisioner.outcome.snmp_works
    client = SophosClient(
        async_get_clientsession(hass), HOST, PORT, "ha", provisioner.outcome.password
    )
    assert await client.set_firewall_rule_status("Block Guest", True)
    with pytest.raises(SophosWriteError) as err:
        await client.set_web_filter_default_action("Kids", "Allow")
    assert err.value.area == "Web & content filter"


async def test_the_profile_is_read_back(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    before = _names(xml_api)
    xml_api.ignore_sets.add("AdministrationProfile")
    provisioner = _provisioner(hass, admin, xml_api)
    with pytest.raises(ProfileNotStoredError):
        await provisioner.create_account()
    assert await provisioner.undo() == []
    assert _names(xml_api) == before


async def test_a_name_taken_meanwhile_is_left_alone(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    xml_api.records["User"].append({"Username": "homeassistant", "Name": "homeassistant"})
    before = _names(xml_api)
    provisioner = _provisioner(hass, admin, xml_api)
    with pytest.raises(NameTakenError):
        await provisioner.create_account()
    assert await provisioner.undo() == []
    assert _names(xml_api) == before
    assert not [op for op, _ in xml_api.requests if op != "get"]


async def test_somebody_was_faster(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    """502 between our look and our write: the object isn't ours to remove."""
    xml_api.set_codes["User"] = "502"
    provisioner = _provisioner(hass, admin, xml_api)
    with pytest.raises(NameTakenError):
        await provisioner.create_account()
    assert [tag for tag, _ in provisioner.created] == ["AdministrationProfile"]


async def test_refused_account_is_cleaned_up(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    before = _names(xml_api)
    xml_api.reject_sets.add("User")
    provisioner = _provisioner(hass, admin, xml_api)
    with pytest.raises(SophosWriteError):
        await provisioner.create_account()
    assert await provisioner.undo() == []
    assert _names(xml_api) == before


async def test_an_error_for_a_created_record(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    xml_api.lying_sets.add("User")
    provisioner = _provisioner(hass, admin, xml_api)
    await provisioner.create_account()
    await provisioner.check_account()


async def test_timeouts_are_read_back_and_never_resent(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    xml_api.timeout_sets = {
        "User", "AdministrationProfile", "SNMPv3User", "SNMPAgentConfiguration", "Zone",
    }
    before = _names(xml_api)
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)
    assert provisioner.outcome.snmp_works
    for tag in xml_api.timeout_sets:
        assert xml_api.count("set", tag) == 1
    assert await provisioner.undo() == []
    assert _names(xml_api) == before


async def test_a_lost_write_may_have_happened(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    """The answer to the add is lost and it can't be read back: undo still tries."""
    xml_api.timeout_sets = {"AdministrationProfile"}
    xml_api.ignore_sets = {"AdministrationProfile"}
    provisioner = _provisioner(hass, admin, xml_api)
    with pytest.raises(SophosTimeoutError):
        await provisioner.create_account()
    assert provisioner.created == [("AdministrationProfile", "Home Assistant")]


async def test_account_seen_from_another_address(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    xml_api.client_address = "192.0.2.99"
    before = _names(xml_api)
    provisioner = _provisioner(hass, admin, xml_api)
    await provisioner.create_account()
    with pytest.raises(AccountLoginError):
        await provisioner.check_account()
    # Not more: the firewall can block an address after failed logins.
    assert [op for op, _ in xml_api.requests].count("login") == provisioning.LOGIN_ATTEMPTS
    assert await provisioner.undo() == []
    assert _names(xml_api) == before


async def test_missing_right_is_named(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    provisioner = _provisioner(hass, admin, xml_api)
    await provisioner.create_account()
    xml_api.fail_tags = {"IPHost": "599", "MACHost": "599"}
    await provisioner.check_account()
    assert provisioner.outcome.missing == ("Objects",)
    assert "IPHost" not in provisioner.outcome.found


# ── SNMP ──────────────────────────────────────────────────────────────────────


async def test_snmp_failure_keeps_the_account_and_can_be_repeated(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    provisioner = _provisioner(hass, admin, xml_api)
    xml_api.reject_sets.add("Zone")
    await _run(provisioner)
    assert provisioner.outcome.snmp_error is not None
    assert not provisioner.outcome.snmp_works
    xml_api.reject_sets.clear()
    await provisioner.set_up_snmp()
    assert provisioner.outcome.snmp_works
    assert provisioner.outcome.snmp_error is None
    assert xml_api.count("set", "SNMPv3User") == 1
    assert xml_api.count("set", "SNMPAgentConfiguration") == 1


async def test_agent_that_never_answers(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    """The zone stays as it is unless the user allowed the change."""
    plan = Plan("homeassistant", "Home Assistant", HERE, snmp_user="homeassistant")
    provisioner = _provisioner(hass, admin, xml_api, plan)
    await _run(provisioner)
    assert provisioner.outcome.snmp_error == "TimeoutError"
    assert ("set", "Zone") not in xml_api.requests


async def test_snmp_name_taken(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    plan = Plan("homeassistant", "Home Assistant", HERE, snmp_user="nagios")
    provisioner = _provisioner(hass, admin, xml_api, plan)
    await _run(provisioner)
    assert provisioner.outcome.snmp_error == "nagios"
    await provisioner.undo()
    assert [rec["Name"] for rec in xml_api.records["SNMPv3User"]] == ["nagios"]


async def test_undo_takes_back_only_what_was_changed(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    """An agent and a zone that were on before stay on."""
    xml_api.records["SNMPAgentConfiguration"][0]["EnableAgent"] = "true"
    _record(xml_api, "Zone", "LAN")["ApplianceAccess"] = {"OtherServices": {"SNMP": "Enable"}}
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)
    assert provisioner.outcome.snmp_works
    assert await provisioner.undo() == []
    assert not {("set", "Zone"), ("set", "SNMPAgentConfiguration")} & set(xml_api.requests)
    assert xml_api.records["SNMPAgentConfiguration"][0]["EnableAgent"] == "true"


async def test_undo_after_everything(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    before = _names(xml_api)
    _record(xml_api, "Zone", "LAN")["ApplianceAccess"] = {"AdminServices": {"HTTPS": "Enable"}}
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)
    assert await provisioner.undo() == []
    assert _names(xml_api) == before
    assert xml_api.records["SNMPAgentConfiguration"][0]["EnableAgent"] == "false"
    assert _record(xml_api, "Zone", "LAN")["ApplianceAccess"] == {
        "AdminServices": {"HTTPS": "Enable"}, "OtherServices": {"SNMP": "Disable"},
    }


async def test_undo_names_what_is_left(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)
    xml_api.reject_removes.add("User")
    xml_api.reject_sets = {"Zone", "SNMPAgentConfiguration"}
    left = await provisioner.undo()
    assert left == [
        # The profile is in use as long as the account is there.
        ("User", "homeassistant"), ("AdministrationProfile", "Home Assistant"),
        ("SNMPAgentConfiguration", ""), ("Zone", "LAN"),
    ]
    xml_api.reject_removes.clear()
    xml_api.reject_sets.clear()
    assert await provisioner.undo() == []


async def test_older_firmware(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    """Field names up to SFOS 21 (Ansible collection; not measured)."""
    xml_api.api_version = "2105.1"
    agent = xml_api.records["SNMPAgentConfiguration"][0]
    del agent["EnableAgent"]
    agent["Configuration"] = "Disable"
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)
    user = xml_api.records["SNMPv3User"][-1]
    assert user["AuthorizedHosts"] == HERE
    assert user["AcceptQueries"] == "Enable"
    assert agent["Configuration"] == "Disable"  # the old dict; the new record below
    assert xml_api.records["SNMPAgentConfiguration"][0]["Configuration"] == "Enable"
