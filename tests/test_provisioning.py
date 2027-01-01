"""Setting up profile, account and SNMP with the one-time admin login (#233)."""
from __future__ import annotations

import string
from typing import Any
from xml.etree import ElementTree as ET

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from custom_components.sophos_firewall import provisioning, sophos_client
from custom_components.sophos_firewall.provisioning import (
    AGENT_PLACEHOLDERS,
    AccountLoginError,
    AddressNotStoredError,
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
    SophosConnectionError,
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
    assert "WAN" not in seen.zones_without_snmp  # never offered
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
    assert provisioner.touched == [("AdministrationProfile", "Home Assistant")]
    # Not there now, but nobody knows: it is named, not forgotten.
    assert await provisioner.undo() == [("AdministrationProfile", "Home Assistant")]


@pytest.mark.parametrize(
    "lost", [SophosTimeoutError("no answer"), SophosConnectionError("cut off")]
)
async def test_an_account_that_appears_during_the_undo(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi,
    monkeypatch: pytest.MonkeyPatch, lost: SophosError,
) -> None:
    before = _names(xml_api)
    post, late, undoing, reads = admin._post, [], False, 0  # noqa: SLF001

    async def slow(xml: str, label: str = "request", **kwargs: Any) -> Any:
        nonlocal reads
        if label == "Add User":
            late.append(xml)
            raise lost
        if label == "Get User" and undoing:
            reads += 1
            if reads == 3:
                await post(late[0], **kwargs)
        return await post(xml, label, **kwargs)

    monkeypatch.setattr(admin, "_post", slow)
    provisioner = _provisioner(hass, admin, xml_api)
    with pytest.raises(SophosConnectionError):
        await provisioner.create_account()
    undoing = True
    assert await provisioner.undo() == []
    assert reads > 3
    assert _names(xml_api) == before


async def test_undo_goes_on_after_a_surprise(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)
    remove = admin.remove

    async def surprise(tag: str, name: str) -> None:
        if tag == "SNMPv3User":
            raise RuntimeError("not one of ours")
        await remove(tag, name)

    monkeypatch.setattr(admin, "remove", surprise)
    assert await provisioner.undo() == [("SNMPv3User", "homeassistant")]


async def test_everything_is_noted_before_it_is_sent(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    """So a stop of Home Assistant in between loses nothing."""
    noted: list[list[tuple[str, str]]] = []

    async def note(objects: list[tuple[str, str]]) -> None:
        noted.append(objects)
        for tag, name in objects[:1]:  # the newest is not there yet, or gone
            if name and len(noted) <= 3:
                assert name not in [r["Name"] for r in xml_api.records[tag]]

    provisioner = _provisioner(hass, admin, xml_api)
    provisioner._note = note  # noqa: SLF001
    await _run(provisioner)
    assert noted[-1] == provisioner.touched == [
        ("SNMPv3User", "homeassistant"), ("User", "homeassistant"),
        ("AdministrationProfile", "Home Assistant"), ("SNMPAgentConfiguration", ""),
        ("Zone", "LAN"),
    ]


async def test_an_account_open_to_every_address_is_refused(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = provisioning._user_body  # noqa: SLF001
    monkeypatch.setattr(
        provisioning, "_user_body",
        lambda *args: body(*args).replace("SelectedNodes", "AnyNode"),
    )
    provisioner = _provisioner(hass, admin, xml_api)
    with pytest.raises(AddressNotStoredError):
        await provisioner.create_account()
    assert await provisioner.undo() == []


def test_a_type_missing_in_the_answer_is_no_free_name() -> None:
    root = ET.fromstring("<Response><Login/></Response>")
    with pytest.raises(SophosError):
        SophosAdminClient._strict(root, "User")  # noqa: SLF001
    assert SophosAdminClient._strict(root, "WirelessNetworks") == []  # noqa: SLF001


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


async def test_agent_that_answers_only_after_a_while(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The normal case: a new agent answers 5 to 10 s after it was switched on."""
    monkeypatch.setattr(provisioning, "SNMP_ANSWER_WITHIN", 60)
    agent, asked = Agent(xml_api), 0

    async def starting(user: str, auth: str, priv: str) -> None:
        nonlocal asked
        asked += 1
        if asked < 3:
            raise TimeoutError
        await agent(user, auth, priv)

    provisioner = Provisioner(
        admin, PLAN,
        login=lambda user, password: SophosClient(
            async_get_clientsession(hass), HOST, PORT, user, password
        ),
        ask_snmp=starting,
    )
    await _run(provisioner)
    assert asked == 3
    assert provisioner.outcome.snmp_works
    assert provisioner.outcome.snmp_error is None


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
    """Somebody else's SNMP user is never taken for ours, nor removed."""
    plan = Plan("homeassistant", "Home Assistant", HERE, snmp_user="nagios", snmp_zone="LAN")
    provisioner = _provisioner(hass, admin, xml_api, plan)
    await _run(provisioner)
    assert provisioner.outcome.snmp_works
    assert provisioner.plan.snmp_user == "nagios-2"
    await provisioner.undo()
    assert [rec["Name"] for rec in xml_api.records["SNMPv3User"]] == ["nagios"]


async def test_snmp_name_taken_at_the_last_moment(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    """502 whatever the name is: a few names, then the reason."""
    xml_api.set_codes["SNMPv3User"] = "502"
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)
    assert provisioner.outcome.snmp_error == "homeassistant-3"
    assert xml_api.count("set", "SNMPv3User") == provisioning.NAME_ATTEMPTS
    assert ("SNMPv3User", "homeassistant") not in provisioner.touched
    xml_api.set_codes.clear()
    await provisioner.set_up_snmp()
    assert provisioner.outcome.snmp_works


async def test_refused_snmp_user_is_tried_again(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    xml_api.reject_sets.add("SNMPv3User")
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)
    assert provisioner.outcome.snmp_error
    xml_api.reject_sets.clear()
    await provisioner.set_up_snmp()
    assert provisioner.outcome.snmp_works


def _snmp_in(api: FakeSophosApi, zone: str) -> str | None:
    access = _record(api, "Zone", zone).get("ApplianceAccess", {})
    value: str | None = access.get("OtherServices", {}).get("SNMP")
    return value


async def test_the_wrong_zone_is_closed_again(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    plan = Plan(
        "homeassistant", "Home Assistant", HERE, snmp_user="homeassistant", snmp_zone="IoT"
    )
    provisioner = _provisioner(hass, admin, xml_api, plan)
    await _run(provisioner)
    assert not provisioner.outcome.snmp_works
    assert _snmp_in(xml_api, "IoT") == "Enable"
    provisioner.allow_zone("LAN")
    await provisioner.set_up_snmp()
    assert provisioner.outcome.snmp_works
    assert (_snmp_in(xml_api, "IoT"), _snmp_in(xml_api, "LAN")) == ("Disable", "Enable")
    assert await provisioner.undo() == []
    assert _snmp_in(xml_api, "LAN") == "Disable"


async def test_two_zones_that_stay_are_both_named(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)
    xml_api.reject_sets.add("Zone")
    provisioner.allow_zone("IoT")
    await provisioner.set_up_snmp()
    assert provisioner.outcome.snmp_error  # LAN could not be closed
    assert ("Zone", "LAN") in await provisioner.undo()


async def test_going_on_without_snmp_leaves_nothing_of_it(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)
    xml_api.reject_removes.add("SNMPv3User")
    await provisioner.take_back_snmp()
    assert provisioner.plan.snmp_user is None
    assert xml_api.records["SNMPAgentConfiguration"][0]["EnableAgent"] == "false"
    assert _snmp_in(xml_api, "LAN") == "Disable"
    assert "homeassistant" in _names(xml_api)["User"]
    # It is not the account's, so somebody has to be told.
    assert provisioner.leftovers == [("SNMPv3User", "homeassistant")]


async def test_an_agent_switched_on_by_hand_stays_on(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    """Our write was refused, so what is on afterwards isn't ours."""
    xml_api.reject_sets = {"SNMPAgentConfiguration"}
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)
    xml_api.reject_sets = {"Zone"}
    xml_api.records["SNMPAgentConfiguration"][0]["EnableAgent"] = "true"
    await provisioner.set_up_snmp()
    xml_api.reject_sets = set()
    _record(xml_api, "Zone", "LAN")["ApplianceAccess"] = {"OtherServices": {"SNMP": "Enable"}}
    await provisioner.set_up_snmp()
    assert provisioner.outcome.snmp_works
    assert await provisioner.undo() == []
    assert xml_api.records["SNMPAgentConfiguration"][0]["EnableAgent"] == "true"
    assert _snmp_in(xml_api, "LAN") == "Enable"


async def test_an_agent_that_switches_late(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """After a timeout the change shows up a few reads later (#46)."""
    post, late, reads = admin._post, [], 0  # noqa: SLF001

    async def slow(xml: str, label: str = "request", **kwargs: Any) -> Any:
        nonlocal reads
        if label == "Set SNMPAgentConfiguration" and not late:
            late.append(xml)
            raise SophosTimeoutError("no answer")
        if label == "Get SNMPAgentConfiguration" and late:
            reads += 1
            if reads == 3:
                await post(late[0], **kwargs)
        return await post(xml, label, **kwargs)

    monkeypatch.setattr(admin, "_post", slow)
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)
    assert provisioner.outcome.snmp_works, provisioner.outcome.snmp_error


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


@pytest.mark.parametrize("empty", [
    ("Name", "Location", "ContactPerson"),  # factory XGS, SFOS 21.5, #300
    ("Location",),
])
async def test_the_agent_of_a_factory_firewall(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi,
    empty: tuple[str, ...],
) -> None:
    """Empty mandatory fields are filled in, what is there stays."""
    before = dict(xml_api.records["SNMPAgentConfiguration"][0])
    xml_api.records["SNMPAgentConfiguration"][0] |= dict.fromkeys(empty, "")
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)
    assert provisioner.outcome.snmp_error is None
    filled = {field: AGENT_PLACEHOLDERS[field] for field in empty}
    assert xml_api.records["SNMPAgentConfiguration"] == [
        {**before, **filled, "EnableAgent": "true"}
    ]
    # They stay when it is undone: the firewall takes no empty ones.
    assert await provisioner.undo() == []
    assert xml_api.records["SNMPAgentConfiguration"] == [
        {**before, **filled, "EnableAgent": "false"}
    ]


async def test_zones_no_home_assistant_can_be_in(
    admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    """The factory XGS had only these two left without SNMP (#303)."""
    xml_api.records["Zone"] += [{"Name": "LOCAL"}, {"Name": "Discover"}]
    seen = await survey(admin, "203.0.113.9")  # in no zone of the firewall
    assert seen.zone is None
    assert "LAN" in seen.zones_to_offer
    assert not {"LOCAL", "Discover", "WAN"} & set(seen.zones_to_offer)


async def test_agent_fields_the_firewall_left_out(
    hass: HomeAssistant, admin: SophosAdminClient, xml_api: FakeSophosApi
) -> None:
    """The same when the record comes without the empty fields."""
    del xml_api.records["SNMPAgentConfiguration"][0]["ContactPerson"]
    provisioner = _provisioner(hass, admin, xml_api)
    await _run(provisioner)
    assert provisioner.outcome.snmp_error is None
    assert (
        xml_api.records["SNMPAgentConfiguration"][0]["ContactPerson"]
        == AGENT_PLACEHOLDERS["ContactPerson"]
    )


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
