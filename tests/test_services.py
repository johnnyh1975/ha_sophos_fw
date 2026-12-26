"""Actions: block/unblock a site (URL group) or a device (IP host group)."""
from __future__ import annotations

import asyncio
import copy
import logging
from typing import Any
from unittest.mock import patch

import pytest
import voluptuous as vol
from homeassistant.auth.const import GROUP_ID_ADMIN, GROUP_ID_USER
from homeassistant.core import Context, HomeAssistant
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir

from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.issues import deprecated_typed_fields, issue_id

from .conftest import ENTRY_ID, make_entry, setup_entry
from .fake_sophos import FakeSophosApi


async def _call(hass: HomeAssistant, service: str, **data: Any) -> dict[str, Any]:
    response = await hass.services.async_call(
        DOMAIN, service, {"config_entry_id": ENTRY_ID, **data},
        blocking=True, return_response=True,
    )
    assert isinstance(response, dict)
    return response


def _group(xml_api: FakeSophosApi, tag: str, name: str) -> dict[str, Any]:
    return next(r for r in xml_api.records[tag] if r["Name"] == name)


@pytest.fixture
async def writable(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))


# ── Sites ─────────────────────────────────────────────────────────────────────


@pytest.mark.usefixtures("writable")
async def test_block_url_adds_the_domain_and_keeps_the_group(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    before = copy.deepcopy(_group(xml_api, "WebFilterURLGroup", "HA Blocked Sites"))
    response = await _call(
        hass, "block_url", url_group="HA Blocked Sites", url="https://www.Tiktok.com/foryou"
    )
    assert response == {"changed": True}
    group = _group(xml_api, "WebFilterURLGroup", "HA Blocked Sites")
    assert group == {**before, "URLlist": {"URL": ["games.example", "video.example", "www.tiktok.com"]}}
    assert xml_api.set_operations[-1] == "update"


@pytest.mark.usefixtures("writable")
async def test_block_url_twice_writes_once(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    assert (await _call(hass, "block_url", url_group="HA Blocked Sites", url="games.example")) == {
        "changed": False
    }
    assert ("set", "WebFilterURLGroup") not in xml_api.requests


@pytest.mark.usefixtures("writable")
async def test_block_url_in_an_empty_group(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """An empty group has no URLlist element (Sophos SDK, Ansible)."""
    await _call(hass, "block_url", url_group="Empty Group", url="a.example")
    assert _group(xml_api, "WebFilterURLGroup", "Empty Group")["URLlist"] == {"URL": "a.example"}


@pytest.mark.usefixtures("writable")
async def test_unblock_url(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    assert (await _call(hass, "unblock_url", url_group="HA Blocked Sites", url="GAMES.example")) == {
        "changed": True
    }
    assert _group(xml_api, "WebFilterURLGroup", "HA Blocked Sites")["URLlist"] == {
        "URL": "video.example"
    }
    assert (await _call(hass, "unblock_url", url_group="HA Blocked Sites", url="x.example")) == {
        "changed": False
    }


@pytest.mark.usefixtures("writable")
async def test_built_in_url_group_is_refused(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "block_url", url_group="Built-in Group", url="a.example")
    assert err.value.translation_key == "group_not_editable"
    assert ("set", "WebFilterURLGroup") not in xml_api.requests


@pytest.mark.usefixtures("writable")
async def test_unknown_url_group(hass: HomeAssistant) -> None:
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "block_url", url_group="Nope", url="a.example")
    assert err.value.translation_key == "group_not_found"


@pytest.mark.usefixtures("writable")
@pytest.mark.parametrize(
    "url",
    ["*.example.com", "example", "exa mple.com", "a" * 251 + ".com", "-a.com", "a-.com", "a_b.com"],
)
async def test_invalid_domain_is_rejected(hass: HomeAssistant, url: str) -> None:
    import voluptuous as vol

    with pytest.raises(vol.Invalid):
        await _call(hass, "block_url", url_group="HA Blocked Sites", url=url)


# ── Devices ───────────────────────────────────────────────────────────────────


@pytest.mark.usefixtures("writable")
async def test_block_device_creates_the_host_and_joins_the_group(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    response = await _call(
        hass, "block_device", host_group="Empty Devices", ip_address="192.0.2.77",
        host_name="Kids tablet",
    )
    assert response == {"changed": True, "host": "Kids tablet"}
    host = _group(xml_api, "IPHost", "Kids tablet")
    assert host["HostType"] == "IP" and host["IPAddress"] == "192.0.2.77"
    group = _group(xml_api, "IPHostGroup", "Empty Devices")
    assert group == {"Name": "Empty Devices", "Description": "", "HostList": {"Host": "Kids tablet"},
                     "IPFamily": "IPv4"}


@pytest.mark.usefixtures("writable")
async def test_block_device_reuses_an_existing_host(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    hosts = len(xml_api.records["IPHost"])
    response = await _call(hass, "block_device", host_group="Empty Devices", ip_address="192.0.2.50")
    assert response == {"changed": True, "host": "nas"}
    assert len(xml_api.records["IPHost"]) == hosts
    # already a member: nothing to write
    assert (await _call(hass, "block_device", host_group="HA Blocked Devices",
                        ip_address="192.0.2.50"))["changed"] is False


@pytest.mark.usefixtures("writable")
async def test_default_host_name(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    response = await _call(hass, "block_device", host_group="Empty Devices", ip_address="192.0.2.9")
    assert response["host"] == "HA 192.0.2.9"


@pytest.mark.usefixtures("writable")
async def test_unblock_device_keeps_the_host(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    before = copy.deepcopy(_group(xml_api, "IPHostGroup", "HA Blocked Devices"))
    response = await _call(
        hass, "unblock_device", host_group="HA Blocked Devices", ip_address="192.0.2.50"
    )
    assert response == {"changed": True, "hosts": ["nas"]}
    group = _group(xml_api, "IPHostGroup", "HA Blocked Devices")
    assert group == {k: v for k, v in before.items() if k != "HostList"}  # empty: no HostList
    assert any(h["Name"] == "nas" for h in xml_api.records["IPHost"])
    assert (await _call(hass, "unblock_device", host_group="HA Blocked Devices",
                        ip_address="192.0.2.199")) == {"changed": False, "hosts": []}


@pytest.mark.usefixtures("writable")
async def test_ipv6_group_is_refused(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "block_device", host_group="V6 Devices", ip_address="192.0.2.50")
    assert err.value.translation_key == "write_failed"
    assert ("set", "IPHostGroup") not in xml_api.requests


# ── Preconditions ─────────────────────────────────────────────────────────────


async def test_actions_need_write_access(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False))
    with pytest.raises(ServiceValidationError) as err:
        await _call(hass, "block_url", url_group="HA Blocked Sites", url="a.example")
    assert err.value.translation_key == "write_access_disabled"
    assert not [r for r in xml_api.requests if r[0] == "set"]


async def test_unknown_entry(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    with pytest.raises(ServiceValidationError) as err:
        await hass.services.async_call(
            DOMAIN, "block_url",
            {"config_entry_id": "nope", "url_group": "HA Blocked Sites", "url": "a.example"},
            blocking=True, return_response=True,
        )
    assert err.value.translation_key == "entry_not_found"


async def test_entry_not_loaded(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = make_entry(snmp_enabled=False, write_access=True)
    await setup_entry(hass, entry)
    await hass.config_entries.async_unload(entry.entry_id)
    with pytest.raises(ServiceValidationError) as err:
        await _call(hass, "block_url", url_group="HA Blocked Sites", url="a.example")
    assert err.value.translation_key == "entry_not_loaded"


_EVERY_ACTION = [
    ("block_url", {"url_group": "HA Blocked Sites", "url": "a.example"}),
    ("unblock_url", {"url_group": "HA Blocked Sites", "url": "a.example"}),
    ("block_device", {"host_group": "HA Blocked Devices", "ip_address": "192.0.2.77"}),
    ("unblock_device", {"host_group": "HA Blocked Devices", "ip_address": "192.0.2.77"}),
    ("add_to_rule", {"rule": "Block Guest", "network": "Shelly Plug"}),
    ("remove_from_rule", {"rule": "Block Guest", "network": "Shelly Plug"}),
    ("create_mac_host", {"mac": "02:00:5E:10:00:09"}),
    ("create_mac_host_from_device", {"device": "any-device"}),
]


# hass_owner_user: Home Assistant makes its first user the owner, and an
# owner is always an admin; a real install has one before anyone else.
@pytest.mark.usefixtures("hass_owner_user", "writable")
@pytest.mark.parametrize(("service", "data"), _EVERY_ACTION)
async def test_actions_need_an_admin(
    hass: HomeAssistant, xml_api: FakeSophosApi, service: str, data: dict[str, str]
) -> None:
    """A user without admin rights must not change the firewall, for
    instance lift the block on their own device."""
    user = await hass.auth.async_create_user("Kid", group_ids=[GROUP_ID_USER])
    with pytest.raises(ServiceValidationError) as err:
        await hass.services.async_call(
            DOMAIN, service, {"config_entry_id": ENTRY_ID, **data},
            blocking=True, return_response=True, context=Context(user_id=user.id),
        )
    assert err.value.translation_key == "admin_required"
    assert not [r for r in xml_api.requests if r[0] == "set"]


@pytest.mark.usefixtures("hass_owner_user")
@pytest.mark.parametrize(("service", "data"), _EVERY_ACTION[:6])
async def test_allowed_user_may_call_actions(
    hass: HomeAssistant, xml_api: FakeSophosApi, service: str, data: dict[str, str]
) -> None:
    """#104: a user without admin rights whom an admin chose under
    *Allow changes → Also allowed for* gets past the check. The MAC host
    actions need a real device or MAC and are covered by the shared check."""
    user = await hass.auth.async_create_user("Sam", group_ids=[GROUP_ID_USER])
    await setup_entry(
        hass, make_entry(snmp_enabled=False, write_access=True, allowed_users=[user.id])
    )
    response = await hass.services.async_call(
        DOMAIN, service, {"config_entry_id": ENTRY_ID, **data},
        blocking=True, return_response=True, context=Context(user_id=user.id),
    )
    assert "changed" in response


@pytest.mark.usefixtures("hass_owner_user")
async def test_allowed_user_may_create_mac_hosts(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Review of #166: the two MAC host actions go through the same check;
    this keeps them covered if their registration changes."""
    user = await hass.auth.async_create_user("Sam", group_ids=[GROUP_ID_USER])
    await setup_entry(
        hass, make_entry(snmp_enabled=False, write_access=True, allowed_users=[user.id])
    )
    device_id = _other_device(hass, "02:00:5e:10:00:0a")
    for service, data in (
        ("create_mac_host", {"mac": "02:00:5E:10:00:09"}),
        ("create_mac_host_from_device", {"device": device_id}),
    ):
        response = await hass.services.async_call(
            DOMAIN, service, {"config_entry_id": ENTRY_ID, **data},
            blocking=True, return_response=True, context=Context(user_id=user.id),
        )
        assert response is not None and response["changed"] is True, service


@pytest.mark.usefixtures("hass_owner_user")
async def test_allowed_user_list_is_per_firewall(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Someone allowed on one firewall is not allowed on another, and an
    unknown entry gets the same refusal as a known one."""
    user = await hass.auth.async_create_user("Sam", group_ids=[GROUP_ID_USER])
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    data = {"url_group": "HA Blocked Sites", "url": "a.example"}
    for entry_id in (ENTRY_ID, "no-such-entry"):
        with pytest.raises(ServiceValidationError) as err:
            await hass.services.async_call(
                DOMAIN, "block_url", {"config_entry_id": entry_id, **data},
                blocking=True, return_response=True, context=Context(user_id=user.id),
            )
        assert err.value.translation_key == "admin_required"
    assert not [r for r in xml_api.requests if r[0] == "set"]


@pytest.mark.usefixtures("hass_owner_user")
async def test_allowed_user_who_is_deactivated_or_a_system_user_is_refused(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The options page lists neither, but a stored ID may still point at one."""
    inactive = await hass.auth.async_create_user("Sam", group_ids=[GROUP_ID_USER])
    await hass.auth.async_deactivate_user(inactive)
    system = await hass.auth.async_create_system_user("Voice", group_ids=[GROUP_ID_USER])
    await setup_entry(
        hass,
        make_entry(snmp_enabled=False, write_access=True, allowed_users=[inactive.id, system.id]),
    )
    data = {"url_group": "HA Blocked Sites", "url": "a.example"}
    for user in (inactive, system):
        with pytest.raises(ServiceValidationError) as err:
            await hass.services.async_call(
                DOMAIN, "block_url", {"config_entry_id": ENTRY_ID, **data},
                blocking=True, return_response=True, context=Context(user_id=user.id),
            )
        assert err.value.translation_key == "admin_required"
    assert not [r for r in xml_api.requests if r[0] == "set"]


@pytest.mark.usefixtures("writable")
async def test_deleted_allowed_user_is_refused(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "allowed_users": ["deleted-user"]}
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    with pytest.raises(ServiceValidationError) as err:
        await hass.services.async_call(
            DOMAIN, "block_url",
            {"config_entry_id": ENTRY_ID, "url_group": "HA Blocked Sites", "url": "a.example"},
            blocking=True, return_response=True, context=Context(user_id="deleted-user"),
        )
    assert err.value.translation_key == "admin_required"


@pytest.mark.usefixtures("hass_owner_user", "writable")
async def test_automation_may_call_actions(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """An automation's context carries no user, even when a non-admin
    started it (automation.trigger makes a new Context with only a parent)."""
    response = await hass.services.async_call(
        DOMAIN, "block_url",
        {"config_entry_id": ENTRY_ID, "url_group": "HA Blocked Sites", "url": "a.example"},
        blocking=True, return_response=True, context=Context(parent_id="automation-run"),
    )
    assert response == {"changed": True}


@pytest.mark.usefixtures("writable")
async def test_unknown_user_is_refused(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    with pytest.raises(ServiceValidationError) as err:
        await hass.services.async_call(
            DOMAIN, "block_url",
            {"config_entry_id": ENTRY_ID, "url_group": "HA Blocked Sites", "url": "a.example"},
            blocking=True, return_response=True, context=Context(user_id="deleted-user"),
        )
    assert err.value.translation_key == "admin_required"


@pytest.mark.usefixtures("hass_owner_user", "writable")
async def test_admin_may_call_actions(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    user = await hass.auth.async_create_user("Parent", group_ids=[GROUP_ID_ADMIN])
    response = await hass.services.async_call(
        DOMAIN, "block_url",
        {"config_entry_id": ENTRY_ID, "url_group": "HA Blocked Sites", "url": "a.example"},
        blocking=True, return_response=True, context=Context(user_id=user.id),
    )
    assert response == {"changed": True}


@pytest.mark.usefixtures("writable")
async def test_full_group_is_reported(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    xml_api.set_codes["WebFilterURLGroup"] = "523"
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "block_url", url_group="HA Blocked Sites", url="a.example")
    assert err.value.translation_key == "group_full"


@pytest.mark.usefixtures("writable")
@pytest.mark.parametrize(
    "data",
    [
        {"ip_address": "not-an-ip"},
        {"ip_address": "fe80::1"},
        {"ip_address": "192.0.2.1", "host_name": "#bad"},
        {"ip_address": "192.0.2.1", "host_name": "a,b"},
        {"ip_address": "192.0.2.1", "host_name": "a\nb"},
        {"ip_address": "192.0.2.1", "host_name": "a\x00b"},
    ],
)
async def test_invalid_device_input(hass: HomeAssistant, data: dict[str, str]) -> None:
    import voluptuous as vol

    with pytest.raises(vol.Invalid):
        await _call(hass, "block_device", host_group="Empty Devices", **data)


@pytest.mark.usefixtures("writable")
@pytest.mark.parametrize(
    ("url", "domain"),
    [
        ("https://www.example.com/a?b=1", "www.example.com"),
        ("example.com?x", "example.com"),
        ("example.com#top", "example.com"),
        ("example.com.", "example.com"),
    ],
)
async def test_url_is_reduced_to_the_domain(
    hass: HomeAssistant, xml_api: FakeSophosApi, url: str, domain: str
) -> None:
    await _call(hass, "block_url", url_group="Empty Group", url=url)
    assert _group(xml_api, "WebFilterURLGroup", "Empty Group")["URLlist"] == {"URL": domain}


# ── Review findings 1.2.0 ─────────────────────────────────────────────────────


@pytest.mark.usefixtures("writable")
async def test_parallel_block_device_creates_one_host(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Review: find and add ran outside the request slot, so two calls for
    the same address both added the host and the second failed with 502."""
    xml_api.delay = 0.01
    results = await asyncio.gather(
        _call(hass, "block_device", host_group="Empty Devices", ip_address="192.0.2.88"),
        _call(hass, "block_device", host_group="Empty Devices", ip_address="192.0.2.88"),
    )
    assert sorted(r["changed"] for r in results) == [False, True]
    assert {r["host"] for r in results} == {"HA 192.0.2.88"}
    assert xml_api.count("set", "IPHost") == 1


@pytest.mark.usefixtures("writable")
async def test_unknown_group_leaves_no_new_host(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Review: the host was created before the group was checked."""
    hosts = copy.deepcopy(xml_api.records["IPHost"])
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "block_device", host_group="Nope", ip_address="192.0.2.99")
    assert err.value.translation_key == "group_not_found"
    assert xml_api.records["IPHost"] == hosts


@pytest.mark.usefixtures("writable")
async def test_host_name_taken_names_the_host(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """"nas" is used by 192.0.2.50: SFOS answers 502 (same name exists)."""
    with pytest.raises(HomeAssistantError) as err:
        await _call(
            hass, "block_device", host_group="Empty Devices", ip_address="192.0.2.99",
            host_name="nas",
        )
    assert err.value.translation_key == "host_name_taken"
    assert err.value.translation_placeholders["name"] == "nas"
    assert ("set", "IPHostGroup") not in xml_api.requests


@pytest.mark.usefixtures("writable")
async def test_unblock_removes_every_host_with_the_address(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Review: only the first host with that address was looked at."""
    xml_api.records["IPHost"].insert(
        0, {"Name": "nas-old", "IPFamily": "IPv4", "HostType": "IP", "IPAddress": "192.0.2.50"}
    )
    _group(xml_api, "IPHostGroup", "HA Blocked Devices")["HostList"] = {"Host": ["nas", "nas-old"]}
    response = await _call(
        hass, "unblock_device", host_group="HA Blocked Devices", ip_address="192.0.2.50"
    )
    assert response == {"changed": True, "hosts": ["nas", "nas-old"]}
    assert "HostList" not in _group(xml_api, "IPHostGroup", "HA Blocked Devices")


@pytest.mark.usefixtures("writable")
@pytest.mark.parametrize(
    ("service", "tag", "data"),
    [
        ("unblock_device", "IPHostGroup", {"host_group": "HA Blocked Devices", "ip_address": "192.0.2.50"}),
        ("block_device", "IPHostGroup", {"host_group": "Empty Devices", "ip_address": "192.0.2.50"}),
        ("unblock_url", "WebFilterURLGroup", {"url_group": "HA Blocked Sites", "url": "games.example"}),
        ("block_url", "WebFilterURLGroup", {"url_group": "HA Blocked Sites", "url": "new.example"}),
    ],
)
async def test_change_not_applied_is_an_error(
    hass: HomeAssistant, xml_api: FakeSophosApi, service: str, tag: str, data: dict[str, str]
) -> None:
    """Review: if SFOS answered 200 but kept the old list (e.g. an update
    without HostList merged instead of replaced), the action said
    changed: true. The group is now read back."""
    xml_api.ignore_sets.add(tag)
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, service, **data)
    assert err.value.translation_key == "write_not_applied"


@pytest.mark.usefixtures("writable")
async def test_failed_read_back_keeps_the_confirmed_write(
    hass: HomeAssistant, xml_api: FakeSophosApi, caplog: pytest.LogCaptureFixture
) -> None:
    xml_api.break_gets_after_set.add("WebFilterURLGroup")
    with caplog.at_level(logging.WARNING):
        response = await _call(hass, "block_url", url_group="HA Blocked Sites", url="n.example")
    assert response == {"changed": True}
    assert "Could not read WebFilterURLGroup" in caplog.text


# ── Rule source networks (ported from ha-sophos, guards field-proven there) ───


def _rule(xml_api: FakeSophosApi, name: str) -> dict[str, Any]:
    return _group(xml_api, "FirewallRule", name)


@pytest.mark.usefixtures("writable")
async def test_add_to_rule_keeps_the_rest_of_the_rule(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    before = copy.deepcopy(_rule(xml_api, "Block Guest"))
    response = await _call(hass, "add_to_rule", rule="Block Guest", network="Shelly Plug")
    assert response == {"changed": True, "networks": {"Shelly Plug": True}}
    after = _rule(xml_api, "Block Guest")
    expected = copy.deepcopy(before)
    expected["NetworkPolicy"]["SourceNetworks"]["Network"].append("Shelly Plug")
    assert after == expected


@pytest.mark.usefixtures("writable")
async def test_add_to_rule_twice_writes_once(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    response = await _call(hass, "add_to_rule", rule="Block Guest", network="Kids Tablet")
    assert response == {"changed": False, "networks": {"Kids Tablet": False}}
    assert ("set", "FirewallRule") not in xml_api.requests


@pytest.mark.usefixtures("writable")
async def test_add_to_a_rule_with_source_any_is_refused(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The rule would match only the new object afterwards."""
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "add_to_rule", rule="Allow LAN to IoT", network="Kids Tablet")
    assert err.value.translation_key == "source_any"
    assert err.value.translation_placeholders["network"] == "Kids Tablet"
    assert ("set", "FirewallRule") not in xml_api.requests


@pytest.mark.usefixtures("writable")
async def test_remove_from_rule(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    response = await _call(hass, "remove_from_rule", rule="Block Guest", network="Kids Tablet")
    assert response == {"changed": True, "networks": {"Kids Tablet": True}}
    assert _rule(xml_api, "Block Guest")["NetworkPolicy"]["SourceNetworks"] == {"Network": "Guest Devices"}
    response = await _call(hass, "remove_from_rule", rule="Block Guest", network="Kids Tablet")
    assert response["changed"] is False


@pytest.mark.usefixtures("writable")
async def test_removing_the_last_source_is_refused(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The rule would match "Any" afterwards."""
    await _call(hass, "remove_from_rule", rule="Block Guest", network="Kids Tablet")
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "remove_from_rule", rule="Block Guest", network="Guest Devices")
    assert err.value.translation_key == "last_source"
    assert _rule(xml_api, "Block Guest")["NetworkPolicy"]["SourceNetworks"] == {"Network": "Guest Devices"}


@pytest.mark.usefixtures("writable")
async def test_rule_with_user_policy(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """User rules keep their sources in UserPolicy (ha-sophos `_policy`)."""
    xml_api.records["FirewallRule"].append(
        {"Name": "Kids users", "Description": "", "IPFamily": "IPv4", "Status": "Enable",
         "Position": "Bottom", "PolicyType": "User",
         "UserPolicy": {"Action": "Drop", "SourceZones": {"Zone": "LAN"},
                        "Schedule": "All The Time", "SourceNetworks": {"Network": "Kids Devices"}}}
    )
    await _call(hass, "add_to_rule", rule="Kids users", network="Kids Tablet")
    assert _rule(xml_api, "Kids users")["UserPolicy"]["SourceNetworks"] == {
        "Network": ["Kids Devices", "Kids Tablet"]
    }


@pytest.mark.usefixtures("writable")
async def test_unknown_rule(hass: HomeAssistant) -> None:
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "add_to_rule", rule="Nope", network="Kids Tablet")
    assert err.value.translation_key == "group_not_found"
    assert err.value.translation_placeholders["name"] == "Nope"


@pytest.mark.usefixtures("writable")
async def test_rule_change_not_applied_is_an_error(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    xml_api.ignore_sets.add("FirewallRule")
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "add_to_rule", rule="Block Guest", network="Shelly Plug")
    assert err.value.translation_key == "write_not_applied"


async def test_rule_actions_need_write_access(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False))
    with pytest.raises(ServiceValidationError) as err:
        await _call(hass, "add_to_rule", rule="Block Guest", network="Shelly Plug")
    assert err.value.translation_key == "write_access_disabled"


@pytest.mark.usefixtures("writable")
async def test_remove_from_a_rule_with_source_any_changes_nothing(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    response = await _call(hass, "remove_from_rule", rule="Allow LAN to IoT", network="Kids Tablet")
    assert response["changed"] is False
    assert ("set", "FirewallRule") not in xml_api.requests


@pytest.mark.usefixtures("writable")
async def test_rule_without_policy_block_is_refused(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Pre-SFOS-18 rules have no NetworkPolicy/UserPolicy; never guess a shape."""
    xml_api.records["FirewallRule"].append(
        {"Name": "Old", "Description": "", "IPFamily": "IPv4", "Status": "Enable",
         "Position": "Bottom", "PolicyType": "Network", "Action": "Accept"}
    )
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "add_to_rule", rule="Old", network="Kids Tablet")
    assert err.value.translation_key == "write_failed"
    assert ("set", "FirewallRule") not in xml_api.requests


# ── Rule actions with pickers (#52) ───────────────────────────────────────────


def _entity_id(hass: HomeAssistant, unique_suffix: str) -> str:
    reg = er.async_get(hass)
    entity_id = reg.async_get_entity_id("switch", DOMAIN, f"{ENTRY_ID}_{unique_suffix}")
    assert entity_id is not None
    return entity_id


def _device_id(hass: HomeAssistant, identifier: str) -> str:
    for device in dr.async_entries_for_config_entry(dr.async_get(hass), ENTRY_ID):
        if (DOMAIN, identifier) in device.identifiers:
            return device.id
    raise AssertionError(identifier)


async def test_picked_rule_switch_uses_the_exact_rule_name(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """The entity_id is slugified ("kinder_gerate"); the unique_id keeps the name."""
    rule = copy.deepcopy(_rule(xml_api, "Block Guest"))
    rule["Name"] = "Kinder Geräte"
    xml_api.records["FirewallRule"].append(rule)
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    entity_id = _entity_id(hass, "switch_fwrule_Kinder Geräte")
    response = await _call(hass, "add_to_rule", rule_entity=entity_id, network="Shelly Plug")
    assert response["changed"] is True
    assert "Shelly Plug" in _rule(xml_api, "Kinder Geräte")["NetworkPolicy"]["SourceNetworks"]["Network"]


async def test_picked_mac_host_device(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(
        hass, make_entry(snmp_enabled=False, write_access=True, poll_xml_mac_hosts=True)
    )
    device_id = _device_id(hass, f"{ENTRY_ID}_machost_Shelly Plug")
    response = await _call(hass, "add_to_rule", rule="Block Guest", network_device=device_id)
    assert response == {"changed": True, "networks": {"Shelly Plug": True}}
    response = await _call(hass, "remove_from_rule", rule="Block Guest", network_device=device_id)
    assert response == {"changed": True, "networks": {"Shelly Plug": True}}


@pytest.mark.usefixtures("writable")
@pytest.mark.parametrize(
    "data",
    [
        {"network": "Kids Tablet"},
        {"rule": "Block Guest"},
        {"rule": "Block Guest", "rule_entity": "switch.x", "network": "Kids Tablet"},
        {"rule": "Block Guest", "network": "Kids Tablet", "network_device": "abc"},
    ],
)
async def test_rule_and_network_need_exactly_one_of_each(
    hass: HomeAssistant, xml_api: FakeSophosApi, data: dict[str, str]
) -> None:
    with pytest.raises(vol.Invalid):
        await _call(hass, "add_to_rule", **data)
    assert ("set", "FirewallRule") not in xml_api.requests


@pytest.mark.usefixtures("writable")
async def test_picked_switch_must_be_a_rule_switch(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    web_filter = next(
        e.entity_id
        for e in er.async_entries_for_config_entry(er.async_get(hass), ENTRY_ID)
        if e.unique_id.startswith(f"{ENTRY_ID}_switch_webfilter_")
    )
    for entity_id in (web_filter, "switch.not_registered"):
        with pytest.raises(ServiceValidationError) as err:
            await _call(hass, "add_to_rule", rule_entity=entity_id, network="Kids Tablet")
        assert err.value.translation_key == "not_a_rule_switch"
    assert ("set", "FirewallRule") not in xml_api.requests


@pytest.mark.usefixtures("writable")
async def test_picked_device_must_be_a_mac_host(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    firewall = _device_id(hass, ENTRY_ID)
    for device_id in (firewall, "no-such-device"):
        with pytest.raises(ServiceValidationError) as err:
            await _call(hass, "add_to_rule", rule="Block Guest", network_device=device_id)
        assert err.value.translation_key == "not_a_mac_host_device"
    assert ("set", "FirewallRule") not in xml_api.requests


# ── Create a MAC host (#52) ───────────────────────────────────────────────────


def _mac_host(xml_api: FakeSophosApi, name: str) -> dict[str, Any]:
    return _group(xml_api, "MACHost", name)


def _other_device(hass: HomeAssistant, *macs: str, name: str | None = "Tablet") -> str:
    """A device of another integration with these MAC connections."""
    from pytest_homeassistant_custom_component.common import MockConfigEntry

    other = MockConfigEntry(domain="other")
    other.add_to_hass(hass)
    device = dr.async_get(hass).async_get_or_create(
        config_entry_id=other.entry_id, name=name,
        identifiers={("other", "-".join(macs) or "none")},
        connections={(dr.CONNECTION_NETWORK_MAC, mac) for mac in macs},
    )
    return device.id


@pytest.mark.usefixtures("writable")
async def test_create_mac_host_by_address(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """Sent uppercase with colons, the format SFOS stores (#49)."""
    response = await _call(
        hass, "create_mac_host", mac="02-00-5e-10-00-09", name="Kids Laptop"
    )
    assert response == {"changed": True, "host": "Kids Laptop"}
    assert _mac_host(xml_api, "Kids Laptop") == {
        "Name": "Kids Laptop", "Description": "Created by Home Assistant",
        "Type": "MACAddress", "MACAddress": "02:00:5E:10:00:09",
    }
    assert xml_api.set_operations[-1] == "add"


@pytest.mark.usefixtures("writable")
async def test_create_mac_host_default_name(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    response = await _call(hass, "create_mac_host", mac="02:00:5e:10:00:09")
    assert response == {"changed": True, "host": "HA 02:00:5E:10:00:09"}


@pytest.mark.usefixtures("writable")
async def test_create_mac_host_returns_the_existing_host(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """SFOS accepts a second host with the same MAC (#52): we must not send one.
    "Shelly Plug" is stored in lowercase; the comparison ignores case."""
    response = await _call(hass, "create_mac_host", mac="02:00:5E:10:00:02", name="Plug 2")
    assert response == {"changed": False, "host": "Shelly Plug"}
    assert ("set", "MACHost") not in xml_api.requests


@pytest.mark.usefixtures("writable")
@pytest.mark.parametrize("data", [{}, {"mac": "02:00:5E:10:00:09", "device": "abc"}])
async def test_create_mac_host_from_device_invalid_input(
    hass: HomeAssistant, xml_api: FakeSophosApi, data: dict[str, str]
) -> None:
    with pytest.raises(vol.Invalid):
        await _call(hass, "create_mac_host_from_device", **data)


@pytest.mark.usefixtures("writable")
async def test_create_mac_host_compares_the_type_case_blind(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """SFOS spells some values differently from its docs (#47: "MACLIST")."""
    _mac_host(xml_api, "Shelly Plug")["Type"] = "MACADDRESS"
    response = await _call(hass, "create_mac_host", mac="02:00:5E:10:00:02")
    assert response == {"changed": False, "host": "Shelly Plug"}
    assert ("set", "MACHost") not in xml_api.requests


@pytest.mark.usefixtures("writable")
async def test_create_mac_host_ignores_mac_lists(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """02:00:5E:10:00:03 is only in the list "Kids Devices", not a host of its own."""
    response = await _call(hass, "create_mac_host", mac="02:00:5E:10:00:03", name="Kids Phone")
    assert response == {"changed": True, "host": "Kids Phone"}


@pytest.mark.usefixtures("writable")
@pytest.mark.parametrize("name", ["nas", "Kids Tablet"])
async def test_create_mac_host_name_taken(
    hass: HomeAssistant, xml_api: FakeSophosApi, name: str
) -> None:
    """IP and MAC hosts share one namespace: SFOS answers 502 (field data, #52)."""
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "create_mac_host", mac="02:00:5E:10:00:09", name=name)
    assert err.value.translation_key == "mac_host_name_taken"
    assert err.value.translation_placeholders == {"name": name}


@pytest.mark.usefixtures("writable")
async def test_create_mac_host_other_failure(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    xml_api.reject_sets.add("MACHost")
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "create_mac_host", mac="02:00:5E:10:00:09")
    assert err.value.translation_key == "write_failed"


@pytest.mark.usefixtures("writable")
@pytest.mark.parametrize(
    ("service", "data", "tag", "area"),
    [
        ("block_url", {"url_group": "HA Blocked Sites", "url": "new.example"},
         "WebFilterURLGroup", "Web & content filter"),
        ("create_mac_host", {"mac": "02:00:5E:10:00:09"}, "MACHost", "Objects"),
    ],
)
async def test_write_without_the_right_names_the_area(
    hass: HomeAssistant, xml_api: FakeSophosApi,
    service: str, data: dict[str, str], tag: str, area: str,
) -> None:
    """A refused write (599) says which area needs Read-write (#233)."""
    xml_api.set_codes[tag] = "599"
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, service, **data)
    assert err.value.translation_key == "write_not_allowed"
    assert err.value.translation_placeholders is not None
    assert err.value.translation_placeholders["area"] == area


@pytest.mark.usefixtures("writable")
async def test_create_mac_host_without_the_right_to_read(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """A refused read is not "no host yet": nothing is created on that basis."""
    xml_api.fail_tags["MACHost"] = "599"
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "create_mac_host", mac="02:00:5E:10:00:01")
    assert "Objects" in str(err.value.translation_placeholders)
    assert ("set", "MACHost") not in xml_api.requests


@pytest.mark.usefixtures("writable")
async def test_create_mac_host_read_failure(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    xml_api.broken_gets.add("MACHost")
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "create_mac_host", mac="02:00:5E:10:00:09")
    assert err.value.translation_key == "write_failed"
    assert ("set", "MACHost") not in xml_api.requests


@pytest.mark.usefixtures("writable")
async def test_create_mac_host_from_a_device(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """The user-set name comes first."""
    device_id = _other_device(hass, "02:00:5e:10:00:09")
    dr.async_get(hass).async_update_device(device_id, name_by_user="Kids Laptop")
    response = await _call(hass, "create_mac_host_from_device", device=device_id)
    assert response == {"changed": True, "host": "Kids Laptop"}
    assert _mac_host(xml_api, "Kids Laptop")["MACAddress"] == "02:00:5E:10:00:09"


@pytest.mark.usefixtures("writable")
async def test_create_mac_host_from_a_device_name_and_override(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    device_id = _other_device(hass, "02:00:5e:10:00:09", name=" Tablet ")
    assert await _call(hass, "create_mac_host_from_device", device=device_id) == {
        "changed": True, "host": "Tablet"
    }
    device_id = _other_device(hass, "02:00:5e:10:00:0a")
    dr.async_get(hass).async_update_device(device_id, name=None)  # no name at all
    assert await _call(hass, "create_mac_host_from_device", device=device_id) == {
        "changed": True, "host": "HA 02:00:5E:10:00:0A"
    }
    device_id = _other_device(hass, "02:00:5e:10:00:0b", name="a,b")
    assert await _call(hass, "create_mac_host_from_device", device=device_id, name="Given") == {
        "changed": True, "host": "Given"
    }


@pytest.mark.usefixtures("writable")
@pytest.mark.parametrize(
    ("macs", "name", "key"),
    [
        ((), "Tablet", "device_no_mac"),
        (("02:00:5e:10:00:09", "02:00:5e:10:00:0a"), "Tablet", "device_several_macs"),
        (("not-a-mac",), "Tablet", "device_no_mac"),
        (("02:00:5e:10:00:09",), "a,b", "device_name_invalid"),
        (("02:00:5e:10:00:09",), "x" * 61, "device_name_invalid"),
    ],
)
async def test_create_mac_host_unusable_device(
    hass: HomeAssistant, xml_api: FakeSophosApi, macs: tuple[str, ...], name: str, key: str
) -> None:
    device_id = _other_device(hass, *macs, name=name)
    with pytest.raises(ServiceValidationError) as err:
        await _call(hass, "create_mac_host_from_device", device=device_id)
    assert err.value.translation_key == key
    assert ("set", "MACHost") not in xml_api.requests


@pytest.mark.usefixtures("writable")
async def test_create_mac_host_unknown_device(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    with pytest.raises(ServiceValidationError) as err:
        await _call(hass, "create_mac_host_from_device", device="no-such-device")
    assert err.value.translation_key == "device_not_found"


@pytest.mark.usefixtures("writable")
@pytest.mark.parametrize(
    "data",
    [
        {},
        {"mac": "02:00:5E:10:00:09", "device": "abc"},
        {"device": "abc"},
        {"mac": "02:00:5E:10:00"},
        {"mac": "02:00-5E:10:00:09"},
        {"mac": "020005E10009"},
        {"mac": "02:00:5E:10:00:09", "name": "a,b"},
        {"mac": "02:00:5E:10:00:09", "name": "x" * 61},
        {"mac": "02:00:5E:10:00:09", "name": "a\nb"},
        {"mac": "02:00:5E:10:00:09", "name": " "},
    ],
)
async def test_create_mac_host_invalid_input(
    hass: HomeAssistant, xml_api: FakeSophosApi, data: dict[str, str]
) -> None:
    with pytest.raises(vol.Invalid):
        await _call(hass, "create_mac_host", **data)
    assert ("set", "MACHost") not in xml_api.requests


async def test_create_mac_host_name_of_60_characters(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False, write_access=True))
    name = "x" * 60
    assert (await _call(hass, "create_mac_host", mac="02:00:5E:10:00:09", name=name))["host"] == name


async def test_create_mac_host_device_appears_right_away(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """MAC hosts are polled every 30 min: the action re-reads them at once."""
    await setup_entry(
        hass, make_entry(snmp_enabled=False, write_access=True, poll_xml_mac_hosts=True)
    )
    await _call(hass, "create_mac_host", mac="02:00:5E:10:00:09", name="Kids Laptop")
    await hass.async_block_till_done()
    assert _device_id(hass, f"{ENTRY_ID}_machost_Kids Laptop")


@pytest.mark.usefixtures("writable")
async def test_create_mac_host_without_the_mac_hosts_option(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Without the option nothing re-reads the MAC hosts."""
    gets = xml_api.count("get", "MACHost")
    await _call(hass, "create_mac_host", mac="02:00:5E:10:00:09")
    await hass.async_block_till_done()
    assert xml_api.count("get", "MACHost") == gets + 1  # only the duplicate check


# ── Several devices in one write (#165) ───────────────────────────────────────


@pytest.fixture
async def mac_hosts(hass: HomeAssistant, xml_api: FakeSophosApi) -> dict[str, str]:
    """Write access and MAC host devices: name → device id."""
    await setup_entry(
        hass, make_entry(snmp_enabled=False, write_access=True, poll_xml_mac_hosts=True)
    )
    return {
        name: _device_id(hass, f"{ENTRY_ID}_machost_{name}")
        for name in ("Kids Tablet", "Shelly Plug", "Kids Devices")
    }


def _sources(xml_api: FakeSophosApi, rule: str) -> list[str]:
    networks = _rule(xml_api, rule)["NetworkPolicy"].get("SourceNetworks", {}).get("Network", [])
    return [networks] if isinstance(networks, str) else list(networks)


async def test_several_devices_go_into_one_write(
    hass: HomeAssistant, xml_api: FakeSophosApi, mac_hosts: dict[str, str]
) -> None:
    """A MAC host and a MAC list, one of them already there: one read-modify-
    write, and the response says which one had to change."""
    before = xml_api.count("set", "FirewallRule")
    response = await _call(
        hass, "add_to_rule", rule="Block Guest",
        network_device=[mac_hosts["Kids Tablet"], mac_hosts["Shelly Plug"], mac_hosts["Kids Devices"]],
    )
    assert response == {
        "changed": True,
        "networks": {"Kids Tablet": False, "Shelly Plug": True, "Kids Devices": True},
    }
    assert xml_api.count("set", "FirewallRule") == before + 1
    assert _sources(xml_api, "Block Guest") == [
        "Guest Devices", "Kids Tablet", "Shelly Plug", "Kids Devices"
    ]

    response = await _call(
        hass, "remove_from_rule", rule="Block Guest",
        network_device=[mac_hosts["Shelly Plug"], mac_hosts["Kids Devices"]],
    )
    assert response["networks"] == {"Shelly Plug": True, "Kids Devices": True}
    assert xml_api.count("set", "FirewallRule") == before + 2
    assert _sources(xml_api, "Block Guest") == ["Guest Devices", "Kids Tablet"]


async def test_the_same_device_twice_counts_once(
    hass: HomeAssistant, xml_api: FakeSophosApi, mac_hosts: dict[str, str]
) -> None:
    shelly = mac_hosts["Shelly Plug"]
    response = await _call(hass, "add_to_rule", rule="Block Guest", network_device=[shelly, shelly])
    assert response == {"changed": True, "networks": {"Shelly Plug": True}}
    assert _sources(xml_api, "Block Guest").count("Shelly Plug") == 1


async def test_all_present_writes_nothing(
    hass: HomeAssistant, xml_api: FakeSophosApi, mac_hosts: dict[str, str]
) -> None:
    await _call(hass, "add_to_rule", rule="Block Guest", network_device=[mac_hosts["Shelly Plug"]])
    before = xml_api.count("set", "FirewallRule")
    response = await _call(
        hass, "add_to_rule", rule="Block Guest",
        network_device=[mac_hosts["Kids Tablet"], mac_hosts["Shelly Plug"]],
    )
    assert response["changed"] is False
    assert xml_api.count("set", "FirewallRule") == before


async def test_source_any_refuses_all_of_them(
    hass: HomeAssistant, xml_api: FakeSophosApi, mac_hosts: dict[str, str]
) -> None:
    with pytest.raises(HomeAssistantError) as err:
        await _call(
            hass, "add_to_rule", rule="Allow LAN to IoT",
            network_device=[mac_hosts["Kids Tablet"], mac_hosts["Shelly Plug"]],
        )
    assert err.value.translation_key == "source_any"
    assert err.value.translation_placeholders["network"] == "Kids Tablet, Shelly Plug"
    assert ("set", "FirewallRule") not in xml_api.requests


async def test_removing_every_remaining_source_is_refused(
    hass: HomeAssistant, xml_api: FakeSophosApi, mac_hosts: dict[str, str]
) -> None:
    """Removing every source the rule has, here together with a device that
    is not in it, would leave "Any": refused, nothing written."""
    _rule(xml_api, "Block Guest")["NetworkPolicy"]["SourceNetworks"] = {
        "Network": ["Kids Tablet", "Shelly Plug"]
    }
    with pytest.raises(HomeAssistantError) as err:
        await _call(
            hass, "remove_from_rule", rule="Block Guest",
            network_device=[mac_hosts["Kids Tablet"], mac_hosts["Shelly Plug"], mac_hosts["Kids Devices"]],
        )
    assert err.value.translation_key == "last_source"
    assert _sources(xml_api, "Block Guest") == ["Kids Tablet", "Shelly Plug"]


async def test_one_unknown_device_refuses_the_call_before_any_write(
    hass: HomeAssistant, xml_api: FakeSophosApi, mac_hosts: dict[str, str]
) -> None:
    sets = xml_api.count("set", "FirewallRule")
    with pytest.raises(ServiceValidationError) as err:
        await _call(
            hass, "add_to_rule", rule="Block Guest",
            network_device=[mac_hosts["Shelly Plug"], "no-such-device"],
        )
    assert err.value.translation_key == "not_a_mac_host_device"
    assert xml_api.count("set", "FirewallRule") == sets
    assert "Shelly Plug" not in _sources(xml_api, "Block Guest")


async def test_several_devices_after_a_write_timeout_are_read_back(
    hass: HomeAssistant, xml_api: FakeSophosApi, mac_hosts: dict[str, str]
) -> None:
    """The firewall applied the write but its reply came too late: the read-
    back sees every network and the call succeeds, without a second write."""
    xml_api.timeout_sets.add("FirewallRule")
    with patch("custom_components.sophos_firewall.sophos_client.WRITE_READBACK_INTERVAL", 0):
        response = await _call(
            hass, "add_to_rule", rule="Block Guest",
            network_device=[mac_hosts["Shelly Plug"], mac_hosts["Kids Devices"]],
        )
    assert response["changed"] is True
    assert xml_api.count("set", "FirewallRule") == 1
    assert _sources(xml_api, "Block Guest")[-2:] == ["Shelly Plug", "Kids Devices"]


# ── Typed names are deprecated (#165) ─────────────────────────────────────────


@pytest.mark.usefixtures("writable")
async def test_typed_names_still_work_with_a_warning(
    hass: HomeAssistant, xml_api: FakeSophosApi, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        await _call(hass, "add_to_rule", rule="Block Guest", network="Shelly Plug")
    issue = _typed_issue(hass, "add_to_rule")
    assert issue is not None
    assert issue.severity is ir.IssueSeverity.WARNING
    assert issue.translation_key == "deprecated_typed_fields"
    assert issue.translation_placeholders["action"] == "add_to_rule"
    assert 'typed "rule" and "network" is deprecated' in caplog.text


def _typed_issue(hass: HomeAssistant, action: str) -> ir.IssueEntry | None:
    entry = hass.config_entries.async_get_entry(ENTRY_ID)
    assert entry is not None
    return ir.async_get(hass).async_get_issue(
        DOMAIN, issue_id(deprecated_typed_fields(action), entry)
    )


@pytest.mark.usefixtures("writable")
async def test_typed_names_get_one_notice_per_action(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Each action names itself; one shared issue showed whichever ran last (#173 review)."""
    await _call(hass, "add_to_rule", rule="Block Guest", network="Shelly Plug")
    await _call(hass, "remove_from_rule", rule="Block Guest", network="Shelly Plug")
    added, removed = _typed_issue(hass, "add_to_rule"), _typed_issue(hass, "remove_from_rule")
    assert added is not None and removed is not None
    assert added.translation_placeholders["action"] == "add_to_rule"
    assert removed.translation_placeholders["action"] == "remove_from_rule"


@pytest.mark.usefixtures("writable")
async def test_typed_names_are_logged_once_per_action(
    hass: HomeAssistant, xml_api: FakeSophosApi, caplog: pytest.LogCaptureFixture
) -> None:
    """An automation running every few minutes must not fill the log (#173 review)."""
    with caplog.at_level(logging.WARNING):
        for _ in range(3):
            await _call(hass, "add_to_rule", rule="Block Guest", network="Shelly Plug")
        await _call(hass, "remove_from_rule", rule="Block Guest", network="Shelly Plug")
    assert caplog.text.count("add_to_rule with a typed") == 1
    assert caplog.text.count("remove_from_rule with a typed") == 1


@pytest.mark.usefixtures("writable")
async def test_an_ignored_typed_names_notice_stays_ignored(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """What the notice's text promises: HA keeps it ignored when it is raised again."""
    await _call(hass, "add_to_rule", rule="Block Guest", network="Shelly Plug")
    issue = _typed_issue(hass, "add_to_rule")
    assert issue is not None
    ir.async_get(hass).async_ignore(DOMAIN, issue.issue_id, True)
    await _call(hass, "add_to_rule", rule="Block Guest", network="Shelly Plug")
    issue = _typed_issue(hass, "add_to_rule")
    assert issue is not None
    assert issue.dismissed_version is not None


async def test_picked_rule_and_devices_raise_no_warning(
    hass: HomeAssistant, xml_api: FakeSophosApi, mac_hosts: dict[str, str]
) -> None:
    entity_id = _entity_id(hass, "switch_fwrule_Block Guest")
    await _call(hass, "add_to_rule", rule_entity=entity_id, network_device=[mac_hosts["Shelly Plug"]])
    assert not ir.async_get(hass).issues
