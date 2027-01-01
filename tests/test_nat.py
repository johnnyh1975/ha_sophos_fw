"""Port forwards from the NAT rules, read-only (#67 step 1).

The fake answers with all 17 NAT rules of a real firewall (SFVH, SFOS
22.0.1 MR-1, tests/fixtures/nat_rules_sfos_22_0_1.xml). What they hold:

* SERVER_A1: forward for SVC_A1 and SVC_A2, loopback for SVC_A1, both on
* SERVER_B1: forward and loopback for SVC_B, both off
* npm:       forward and loopback for HTTP, and for HTTPS, all on
* HASSIO:    forward and loopback for HTTPS, both off
* reflexive rules, the default SNAT rule and SFOS's linked MTA rule
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import replace
from typing import Any

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er

from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.diagnostics import async_get_config_entry_diagnostics
from custom_components.sophos_firewall.models import NatRule
from custom_components.sophos_firewall.nat import (
    KIND_FORWARD,
    KIND_LINKED,
    KIND_LOOPBACK,
    KIND_OTHER,
    KIND_SOURCE,
    ExposedService,
    exposed_services,
    forwarded_servers,
    forwards_to_bring_along,
    nat_items,
    write_order,
)
from custom_components.sophos_firewall.sophos_client import parse_nat_rule

from .conftest import ENTRY_ID, make_entry, setup_entry
from .fake_sophos import DEFAULT_RECORDS, FakeSophosApi

NAT = {"poll_xml_nat_rules": True}

SERVER_A = "192.0.2.117-SERVER_A1"
SERVER_B = "192.0.2.34-SERVER_B1"


def _rules() -> list[NatRule]:
    rules = [parse_nat_rule(record) for record in DEFAULT_RECORDS["NATRule"]]
    assert None not in rules
    return [rule for rule in rules if rule is not None]


def _device(hass: HomeAssistant) -> dr.DeviceEntry | None:
    for device in dr.async_entries_for_config_entry(dr.async_get(hass), ENTRY_ID):
        if (DOMAIN, f"{ENTRY_ID}_port_forwards") in device.identifiers:
            return device
    return None


def _entity_id(hass: HomeAssistant, domain: str, suffix: str) -> str | None:
    return er.async_get(hass).async_get_entity_id(domain, DOMAIN, f"{ENTRY_ID}_{suffix}")


def _forward(hass: HomeAssistant, server: str, service: str) -> str | None:
    return _entity_id(hass, "binary_sensor", ExposedService(server, service, ()).unique_suffix)


async def _refresh(hass: HomeAssistant, entry: Any) -> None:
    xml = entry.runtime_data.xml
    xml.invalidate("nat_rules")
    await xml.async_refresh()
    await hass.async_block_till_done()


# ── Classification and grouping ───────────────────────────────────────────────


def test_rules_of_the_capture_are_classified() -> None:
    """5 forwards, 5 loopback, 6 source-only, 1 linked (field data, #67)."""
    rules = {rule.name: rule.kind for rule in _rules()}
    assert Counter(rules.values()) == {
        KIND_FORWARD: 5, KIND_LOOPBACK: 5, KIND_SOURCE: 6, KIND_LINKED: 1,
    }
    assert rules["Auto added NAT rule for MTA"] == KIND_LINKED
    assert rules["Default SNAT IPv4"] == KIND_SOURCE
    assert rules["Reflexive_NAT#15_DNAT to 192.0.2.117-SERVER_A1_171"] == KIND_SOURCE


def test_capture_exposes_six_services_four_open() -> None:
    exposed = {(item.server, item.service): item.is_open for item in exposed_services(_rules()).values()}
    assert exposed == {
        (SERVER_A, "SVC_A1"): True,
        (SERVER_A, "SVC_A2"): True,
        (SERVER_B, "SVC_B"): False,
        ("npm", "HTTP"): True,
        ("npm", "HTTPS"): True,
        ("HASSIO", "HTTPS"): False,
    }


def test_loopback_rule_alone_keeps_a_service_open() -> None:
    """With the forward off the server stayed reachable from outside (#67)."""
    rules = [
        NatRule("fwd", False, KIND_FORWARD, translated_destination="srv", services=("HTTPS",)),
        NatRule("loop", True, KIND_LOOPBACK, translated_destination="srv", services=("HTTPS",)),
    ]
    [item] = exposed_services(rules).values()
    assert item.is_open


@pytest.mark.parametrize(
    ("record", "kind"),
    [
        pytest.param({"Name": "bare"}, KIND_OTHER, id="no-fields"),
        pytest.param(
            {"Name": "fwd", "TranslatedDestination": "srv"}, KIND_FORWARD, id="no-source-field",
        ),
        pytest.param(
            {"Name": "l", "LinkedFirewallrule": "Some rule", "TranslatedDestination": "srv"},
            KIND_LINKED, id="linked-first",
        ),
        pytest.param(
            {"Name": "n", "LinkedFirewallrule": "None", "TranslatedSource": "MASQ"},
            KIND_SOURCE, id="not-linked",
        ),
    ],
)
def test_parser_accepts_missing_tags(record: dict[str, Any], kind: str) -> None:
    rule = parse_nat_rule(record)
    assert rule is not None
    assert rule.kind == kind
    assert rule.services == ()
    assert rule.inbound_interfaces == ()


def test_record_without_name_is_skipped() -> None:
    assert parse_nat_rule({"Status": "Enable"}) is None


def test_forward_without_services_exposes_any() -> None:
    rule = NatRule("fwd", True, KIND_FORWARD, translated_destination="srv")
    assert [(i.server, i.service) for i in exposed_services([rule]).values()] == [("srv", "Any")]


def test_unique_suffix_is_unambiguous() -> None:
    assert ExposedService("a_b", "c", ()).unique_suffix != ExposedService("a", "b_c", ()).unique_suffix


def test_never_fetched_is_none() -> None:
    assert nat_items(None) is None
    assert nat_items({}) == {}


# ── Entities and device ───────────────────────────────────────────────────────


async def test_nothing_without_the_option(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(snmp_enabled=False))
    assert xml_api.count("get", "NATRule") == 0
    assert _device(hass) is None
    assert _entity_id(hass, "sensor", "nat_open_forwards") is None
    assert _forward(hass, "npm", "HTTPS") is None


async def test_forwards_on_a_device_of_their_own(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    await setup_entry(hass, make_entry(NAT, snmp_enabled=False))
    device = _device(hass)
    assert device is not None
    firewall = next(
        d for d in dr.async_entries_for_config_entry(dr.async_get(hass), ENTRY_ID)
        if (DOMAIN, ENTRY_ID) in d.identifiers
    )
    assert device.via_device_id == firewall.id
    assert device.name == "Ports"  # from translation_key

    states = {
        (server, service): hass.states.get(entity_id).state  # type: ignore[union-attr]
        for server, service in [
            (SERVER_A, "SVC_A1"), (SERVER_A, "SVC_A2"), (SERVER_B, "SVC_B"),
            ("npm", "HTTP"), ("npm", "HTTPS"), ("HASSIO", "HTTPS"),
        ]
        if (entity_id := _forward(hass, server, service))
    }
    assert states == {
        (SERVER_A, "SVC_A1"): "on", (SERVER_A, "SVC_A2"): "on", (SERVER_B, "SVC_B"): "off",
        ("npm", "HTTP"): "on", ("npm", "HTTPS"): "on", ("HASSIO", "HTTPS"): "off",
    }
    registry = er.async_get(hass)
    on_device = er.async_entries_for_device(registry, device.id)
    assert len(on_device) == 7  # six forwards and the count

    entity_id = _entity_id(hass, "sensor", "nat_open_forwards")
    assert entity_id is not None
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == "4"
    assert state.attributes["open"] == [
        f"{SERVER_A} · SVC_A1", f"{SERVER_A} · SVC_A2", "npm · HTTP", "npm · HTTPS",
    ]

    forward = hass.states.get(_forward(hass, "HASSIO", "HTTPS") or "")
    assert forward is not None
    assert forward.attributes["rules"] == [
        {"name": "Home Asistant", "kind": KIND_FORWARD, "enabled": False},
        {"name": "Loopback_NAT#3_Home Asistant", "kind": KIND_LOOPBACK, "enabled": False},
    ]
    # a rule made by hand, without the wizard, has no inbound interface
    assert forward.attributes["inbound_interfaces"] == []
    wizard = hass.states.get(_forward(hass, "npm", "HTTPS") or "")
    assert wizard is not None
    assert wizard.attributes["inbound_interfaces"] == ["Port2"]


async def test_state_follows_the_rules(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """SVC_A2 is forwarded only by the forward rule, SVC_A1 also by the loopback rule."""
    entry = make_entry(NAT, snmp_enabled=False)
    await setup_entry(hass, entry)
    xml_api.records["NATRule"][0]["Status"] = "Disable"  # the SERVER_A1 forward
    await _refresh(hass, entry)
    assert hass.states.get(_forward(hass, SERVER_A, "SVC_A2") or "").state == "off"  # type: ignore[union-attr]
    assert hass.states.get(_forward(hass, SERVER_A, "SVC_A1") or "").state == "on"  # type: ignore[union-attr]
    assert hass.states.get(_entity_id(hass, "sensor", "nat_open_forwards") or "").state == "3"  # type: ignore[union-attr]


@pytest.mark.parametrize("status", [None, "Enabled"])
async def test_a_status_we_do_not_know_is_not_closed(
    hass: HomeAssistant, xml_api: FakeSophosApi, status: str | None
) -> None:
    """Missing, or a word SFOS has not been seen to send (invented here)."""
    entry = make_entry(NAT, snmp_enabled=False)
    await setup_entry(hass, entry)
    forward = xml_api.records["NATRule"][0]  # the SERVER_A1 forward
    if status is None:
        del forward["Status"]
    else:
        forward["Status"] = status
    await _refresh(hass, entry)
    states = {
        service: hass.states.get(_forward(hass, SERVER_A, service) or "").state  # type: ignore[union-attr]
        for service in ("SVC_A1", "SVC_A2")
    }
    # SVC_A1 is open through its loopback rule whatever the forward does.
    assert states == {"SVC_A1": "on", "SVC_A2": "unknown"}
    count = hass.states.get(_entity_id(hass, "sensor", "nat_open_forwards") or "")
    assert count is not None
    assert count.state == "unknown"
    assert f"{SERVER_A} · SVC_A1" in count.attributes["open"]
    assert f"{SERVER_A} · SVC_A2" not in count.attributes["open"]


async def test_switching_the_option_off_removes_device_and_entities(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    entry = make_entry(NAT, snmp_enabled=False)
    await setup_entry(hass, entry)
    assert _device(hass) is not None
    hass.config_entries.async_update_entry(entry, options={**entry.options, "poll_xml_nat_rules": False})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _device(hass) is None
    assert _entity_id(hass, "sensor", "nat_open_forwards") is None
    assert _forward(hass, "npm", "HTTPS") is None


async def test_diagnostics_redact_the_servers(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    entry = make_entry(NAT, snmp_enabled=False)
    await setup_entry(hass, entry)
    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    rules = diagnostics["xml"]["data"]["nat_rules"]
    assert isinstance(rules, list)  # not keyed by rule name
    assert len(rules) == 17
    assert {rule["translated_destination"] for rule in rules} <= {"**REDACTED**", None}
    assert {rule["name"] for rule in rules} == {"**REDACTED**"}
    # What a bug report needs stays: 5 forwards, 5 loopbacks, 6 source, 1 linked.
    assert sorted(rule["kind"] for rule in rules).count(KIND_FORWARD) == 5
    assert all("services" in rule and "inbound_interfaces" in rule for rule in rules)
    # The wizard names a rule after its server (#106 review): no rule name,
    # and no server, may appear anywhere in the diagnostics.
    text = repr(diagnostics)
    for record in DEFAULT_RECORDS["NATRule"]:
        assert record["Name"] not in text
    assert SERVER_A not in text
    assert SERVER_B not in text



async def test_diagnostics_replace_service_names_consistently(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """User-made service names say what runs on the network (#106 review).
    They become placeholders, the same one for the same service, so a
    report still shows which forward and loopback share a service."""
    entry = make_entry(NAT, snmp_enabled=False)
    await setup_entry(hass, entry)
    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    shaped = diagnostics["xml"]["data"]["nat_rules"]
    names = {name for rule in _rules() for name in rule.services}
    assert names  # the capture has user-made services (SVC_A1, SVC_A2, SVC_B ...)
    text = repr(diagnostics)
    for name in names:
        assert f"'{name}'" not in text
    # Same service, same placeholder: the pairing survives the redaction.
    seen = {}
    for original, rule in zip(_rules(), shaped, strict=True):
        assert all(re.fullmatch(r"service_\d+", s) for s in rule["services"])
        for name, placeholder in zip(original.services, rule["services"], strict=True):
            assert seen.setdefault(name, placeholder) == placeholder
    assert len(set(seen.values())) == len(names)
    assert {rule["translated_service"] for rule in shaped} <= {"Original", None} | {
        f"service_{i}" for i in range(1, 50)
    }


def test_one_server_per_translated_destination() -> None:
    """The unit of a switch (#67, step 2): all forwards and loopback rules
    to a server, whatever their services."""
    servers = {item.server: item for item in forwarded_servers(_rules()).values()}
    assert sorted(servers) == sorted([SERVER_A, SERVER_B, "npm", "HASSIO"])
    assert [(r.kind, r.enabled) for r in servers[SERVER_A].rules] == [
        (KIND_FORWARD, True), (KIND_LOOPBACK, True),
    ]
    assert servers[SERVER_A].services == ("SVC_A1", "SVC_A2")
    assert servers[SERVER_A].is_open and not servers[SERVER_B].is_open
    assert len(servers["npm"].rules) == 4  # two forwards, two loopback rules


def test_forwards_close_first_and_open_last() -> None:
    npm = next(item for item in forwarded_servers(_rules()).values() if item.server == "npm")
    closing = write_order(npm.rules, opening=False)
    opening = write_order(npm.rules, opening=True)
    kinds = {rule.name: rule.kind for rule in npm.rules}
    assert [kinds[name] for name in closing] == [KIND_FORWARD] * 2 + [KIND_LOOPBACK] * 2
    assert [kinds[name] for name in opening] == [KIND_LOOPBACK] * 2 + [KIND_FORWARD] * 2


# ── Which forwards come along when loopback rules are enabled (#67) ──────────


def _pair(
    forward_services: tuple[str, ...], loopback_services: tuple[str, ...], *,
    forward: dict[str, Any] | None = None, loopback: dict[str, Any] | None = None,
) -> tuple[NatRule, NatRule]:
    common = {"translated_destination": "srv", "destinations": ("#Port2",)}
    return (
        NatRule("fwd", False, KIND_FORWARD, services=forward_services, **{**common, **(forward or {})}),
        NatRule("loop", False, KIND_LOOPBACK, services=loopback_services, **{**common, **(loopback or {})}),
    )


@pytest.mark.parametrize(
    ("forward_services", "loopback_services", "along"),
    [
        pytest.param(("HTTPS",), ("HTTPS",), True, id="same-service"),
        pytest.param(("HTTPS",), (), True, id="loopback-any-covers-all"),
        pytest.param((), (), True, id="any-with-any"),
        pytest.param((), ("HTTPS",), False, id="forward-any-needs-loopback-any"),
        pytest.param(("SVC_A1", "SVC_A2"), ("SVC_A1",), False, id="forward-opens-more"),
        pytest.param(("HTTP",), ("HTTP", "HTTPS"), True, id="loopback-opens-more"),
    ],
)
def test_a_forward_comes_along_only_if_it_opens_nothing_more(
    forward_services: tuple[str, ...], loopback_services: tuple[str, ...], along: bool
) -> None:
    forward, loopback = _pair(forward_services, loopback_services)
    assert forwards_to_bring_along([forward, loopback], [loopback]) == ([forward] if along else [])


@pytest.mark.parametrize(
    ("forward", "loopback"),
    [
        pytest.param({"destinations": ("HASSIO_Public_IP",)}, {}, id="other-destination"),
        pytest.param({"destinations": ()}, {}, id="destination-any-vs-one"),
        pytest.param({"sources": ("Kids",)}, {}, id="other-source"),
        pytest.param({"enabled": None}, {}, id="status-unknown"),
        pytest.param({"enabled": True}, {}, id="on-already"),
    ],
)
def test_in_doubt_the_forward_stays_off(
    forward: dict[str, Any], loopback: dict[str, Any]
) -> None:
    enabled = forward.pop("enabled", False)
    fwd, loop = _pair(("HTTPS",), ("HTTPS",), forward=forward, loopback=loopback)
    fwd = replace(fwd, enabled=enabled)
    assert forwards_to_bring_along([fwd, loop], [loop]) == []


@pytest.mark.parametrize(
    ("forward_interfaces", "loopback_interfaces", "along"),
    [
        pytest.param(("Port2",), (), True, id="loopback-any-interface"),
        pytest.param(("Port2",), ("Port1",), False, id="loopback-lan-only"),
        pytest.param((), ("Port1",), False, id="forward-any-interface"),
        pytest.param(("Port1",), ("Port1", "Port3"), True, id="forward-within-loopback"),
    ],
)
def test_inbound_interfaces_of_the_loopback_limit_the_forward(
    forward_interfaces: tuple[str, ...], loopback_interfaces: tuple[str, ...], along: bool
) -> None:
    forward, loopback = _pair(
        ("HTTPS",), ("HTTPS",),
        forward={"inbound_interfaces": forward_interfaces},
        loopback={"inbound_interfaces": loopback_interfaces},
    )
    assert forwards_to_bring_along([forward, loopback], [loopback]) == ([forward] if along else [])


@pytest.mark.parametrize(
    ("forward", "loopback", "along"),
    [
        pytest.param({"translated_service": None}, {"translated_service": "Original"}, True,
                     id="missing-is-original"),
        pytest.param({"translated_service": "HTTPS_8443"}, {}, False, id="other-translated"),
        pytest.param({"ip_family": "IPv6"}, {"ip_family": "IPv4"}, False, id="other-family"),
        pytest.param({"ip_family": None}, {"ip_family": "IPv4"}, False, id="family-unknown"),
    ],
)
def test_translated_service_and_ip_family_must_match(
    forward: dict[str, Any], loopback: dict[str, Any], along: bool
) -> None:
    fwd, loop = _pair(("HTTPS",), ("HTTPS",), forward=forward, loopback=loopback)
    assert forwards_to_bring_along([fwd, loop], [loop]) == ([fwd] if along else [])


def test_networks_compare_as_sets_and_several_loopbacks_add_up() -> None:
    fwd = NatRule(
        "fwd", False, KIND_FORWARD, translated_destination="srv",
        services=("HTTP", "HTTPS"), destinations=("a", "b"),
    )
    loops = [
        NatRule("l1", False, KIND_LOOPBACK, services=("HTTP",), destinations=("b", "a")),
        NatRule("l2", False, KIND_LOOPBACK, services=("HTTPS",), destinations=("a", "b")),
    ]
    assert forwards_to_bring_along([fwd, *loops], loops) == [fwd]
    assert forwards_to_bring_along([fwd, *loops], loops[:1]) == []


def test_without_a_loopback_rule_nothing_comes_along() -> None:
    """A remembered forward never pulls its loopback rule in (#67)."""
    forward, loopback = _pair(("HTTPS",), ("HTTPS",))
    assert forwards_to_bring_along([forward, loopback], [forward]) == []


def test_parser_reads_the_networks_of_the_capture() -> None:
    rules = {rule.name: rule for rule in _rules()}
    assert rules["Home Asistant"].destinations == ("HASSIO_Public_IP",)
    assert rules["Loopback_NAT#3_Home Asistant"].destinations == ("#Port2",)
    assert rules["Reflexive_NAT#6_DNAT to NPM_1686373527680"].sources == ("npm", "HASSIO")
    forwards = [r for r in rules.values() if r.kind in (KIND_FORWARD, KIND_LOOPBACK)]
    assert all(r.sources == () for r in forwards)  # none has source networks


async def test_diagnostics_replace_network_names_consistently(
    hass: HomeAssistant, xml_api: FakeSophosApi
) -> None:
    """Network objects are named after their address and server; the same
    one keeps the same placeholder, so a report shows which rules match."""
    entry = make_entry(NAT, snmp_enabled=False)
    await setup_entry(hass, entry)
    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    shaped = diagnostics["xml"]["data"]["nat_rules"]
    text = repr(diagnostics)
    for name in ("HASSIO_Public_IP", "#Port2", SERVER_A):
        assert f"'{name}'" not in text
    seen: dict[str, str] = {}
    for original, rule in zip(_rules(), shaped, strict=True):
        for field in ("destinations", "sources"):
            assert all(re.fullmatch(r"network_\d+", n) for n in rule[field])
            for name, placeholder in zip(getattr(original, field), rule[field], strict=True):
                assert seen.setdefault(name, placeholder) == placeholder
    assert len(set(seen.values())) == len(seen) > 1
