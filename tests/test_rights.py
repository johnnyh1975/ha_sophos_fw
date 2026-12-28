"""The table of rights (rights.py): complete, and used for every write."""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from custom_components.sophos_firewall import const, sophos_client
from custom_components.sophos_firewall.rights import (
    FUNCTION_OF_TAG,
    READ_AREA_OF_TAG,
    READ_AREAS,
    WRITE_AREA,
    WriteFunction,
    read_label,
    write_label,
)
from custom_components.sophos_firewall.sophos_client import SophosClient, SophosWriteError

from .fake_sophos import HOST, PASSWORD, PORT, USERNAME, FakeSophosApi


def test_every_written_type_has_an_area() -> None:
    """A new write must say which right it needs, or its 599 names no area."""
    source = Path(sophos_client.__file__).read_text(encoding="utf-8")
    names = {
        *re.findall(r"<Set operation=\"\w+\"><{?(\w+)", source),
        *re.findall(r"self\._(?:modify_record(?:_held)?|update_field)\(\s*(\w+),", source),
        # Writes that build several records into one <Set> (NAT rules, #67).
        *re.findall(r"\btag, target = (\w+),", source),
    } - {"tag"}
    written = {getattr(const, name, name) for name in names}
    assert {"WirelessNetworkStatus", "MACHost", "WebFilterURLGroup", "NATRule"} <= written
    assert written == set(FUNCTION_OF_TAG)
    assert set(WRITE_AREA) == set(FUNCTION_OF_TAG.values()) == set(WriteFunction)


def test_the_read_areas_cover_every_type() -> None:
    assert set(READ_AREA_OF_TAG.values()) == set(READ_AREAS)


def test_an_unknown_type_is_named_itself() -> None:
    assert read_label("NewType") == "NewType"
    assert write_label("NewType") == "NewType"


@pytest.mark.parametrize(
    ("tag", "area"),
    [
        ("WirelessNetworkStatus", "Wireless protection > Wireless networks"),
        ("VPNIPSecConnection", "VPN > Connect tunnel"),
    ],
)
async def test_switching_without_the_right(
    hass: HomeAssistant, xml_api: FakeSophosApi, tag: str, area: str
) -> None:
    client = SophosClient(async_get_clientsession(hass), HOST, PORT, USERNAME, PASSWORD)
    xml_api.set_codes[tag] = "599"
    with pytest.raises(SophosWriteError) as err:
        if tag == "VPNIPSecConnection":
            await client.set_ipsec_connection_active("Azure_VPN", True)
        else:
            await client.set_wireless_network_status("wlnet1", False)
    assert err.value.code == "599"
    assert err.value.area == area
