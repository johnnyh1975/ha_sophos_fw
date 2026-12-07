"""Actions: block/unblock a site (URL group) or a device (IP host group)."""
from __future__ import annotations

import asyncio
import copy
import logging
from typing import Any

import pytest
import voluptuous as vol
from homeassistant.auth.const import GROUP_ID_ADMIN, GROUP_ID_USER
from homeassistant.core import Context, HomeAssistant
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er

from custom_components.sophos_firewall.const import DOMAIN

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
    assert response == {"changed": True}
    after = _rule(xml_api, "Block Guest")
    expected = copy.deepcopy(before)
    expected["NetworkPolicy"]["SourceNetworks"]["Network"].append("Shelly Plug")
    assert after == expected


@pytest.mark.usefixtures("writable")
async def test_add_to_rule_twice_writes_once(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    response = await _call(hass, "add_to_rule", rule="Block Guest", network="Kids Tablet")
    assert response == {"changed": False}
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
    assert response == {"changed": True}
    assert _rule(xml_api, "Block Guest")["NetworkPolicy"]["SourceNetworks"] == {"Network": "Guest Devices"}
    assert (await _call(hass, "remove_from_rule", rule="Block Guest", network="Kids Tablet")) == {
        "changed": False
    }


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
    assert (await _call(hass, "remove_from_rule", rule="Allow LAN to IoT", network="Kids Tablet")) == {
        "changed": False
    }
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
    assert response == {"changed": True}
    assert "Shelly Plug" in _rule(xml_api, "Kinder Geräte")["NetworkPolicy"]["SourceNetworks"]["Network"]


async def test_picked_mac_host_device(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(
        hass, make_entry(snmp_enabled=False, write_access=True, poll_xml_mac_hosts=True)
    )
    device_id = _device_id(hass, f"{ENTRY_ID}_machost_Shelly Plug")
    response = await _call(hass, "add_to_rule", rule="Block Guest", network_device=device_id)
    assert response == {"changed": True}
    response = await _call(hass, "remove_from_rule", rule="Block Guest", network_device=device_id)
    assert response == {"changed": True}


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
