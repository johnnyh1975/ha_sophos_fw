"""Switching NAT rules on and off in the client (#67, step 2).

The records come from a real firewall (SFVH, SFOS 22.0.1 MR-1,
tests/fixtures/nat_rules_sfos_22_0_1.xml). How SFOS answers a <Set> with
several NAT rules was measured on the same firewall (#67): one <NATRule> per
record, each with its own <Status>, no names, only <Status> changed.
"""
from __future__ import annotations

import copy
import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator
from typing import Any

import aiohttp
import pytest
from homeassistant.core import HomeAssistant
from pytest_homeassistant_custom_component.test_util.aiohttp import AiohttpClientMocker

from custom_components.sophos_firewall.const import XML_MAX_RECORDS_PER_SET
from custom_components.sophos_firewall.sophos_client import (
    SophosAPIError,
    SophosClient,
    SophosConnectionError,
    SophosWriteError,
)

from .fake_sophos import HOST, PASSWORD, PORT, USERNAME, FakeSophosApi

A1_FORWARD = "DNAT to 192.0.2.117-SERVER_A1_1715405686548"
A1_LOOPBACK = "Loopback_NAT#15_DNAT to 192.0.2.117-SERVER_A1_1715"
A1_REFLEXIVE = "Reflexive_NAT#15_DNAT to 192.0.2.117-SERVER_A1_171"
NPM = [
    "DNAT to NPM_1690983513991", "Loopback_NAT#9_DNAT to NPM_1690983513991",
    "DNAT to HASSIO_1686373527680", "Loopback_NAT#6_DNAT to HASSIO_1686373527680",
]


@pytest.fixture
async def session(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> AsyncGenerator[aiohttp.ClientSession]:
    session = aioclient_mock.create_session(hass.loop)
    yield session
    await session.close()


@pytest.fixture
def client(session: aiohttp.ClientSession, xml_api: FakeSophosApi) -> SophosClient:
    return SophosClient(session, HOST, PORT, USERNAME, PASSWORD)


@pytest.fixture
def no_readback_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "custom_components.sophos_firewall.sophos_client.WRITE_READBACK_INTERVAL", 0
    )


def _rule(xml_api: FakeSophosApi, name: str) -> dict[str, Any]:
    return next(r for r in xml_api.records["NATRule"] if r["Name"] == name)


async def test_a_forward_and_its_loopback_rule_go_in_one_set(
    client: SophosClient, xml_api: FakeSophosApi
) -> None:
    before = copy.deepcopy(xml_api.records["NATRule"])
    written = await client.set_nat_rules_status(lambda _: [A1_FORWARD, A1_LOOPBACK], False)
    assert written == [A1_FORWARD, A1_LOOPBACK]
    assert xml_api.set_operations == ["update"]  # one <Set>, two records
    assert xml_api.count("set", "NATRule") == 2
    after = xml_api.records["NATRule"]
    assert [r["Name"] for r in after] == [r["Name"] for r in before]  # order kept
    for old, new in zip(before, after, strict=True):
        if old["Name"] in (A1_FORWARD, A1_LOOPBACK):
            assert new == {**old, "Status": "Disable"}  # only the status changed
        else:
            assert new == old
    assert _rule(xml_api, A1_REFLEXIVE)["Status"] == "Enable"


async def test_rules_that_already_have_the_target_are_not_written(
    client: SophosClient, xml_api: FakeSophosApi
) -> None:
    assert await client.set_nat_rules_status(lambda _: [A1_FORWARD, A1_LOOPBACK], True) == []
    assert xml_api.count("set", "NATRule") == 0


async def test_more_rules_than_one_set_takes_are_split(
    client: SophosClient, xml_api: FakeSophosApi
) -> None:
    names = [*NPM, A1_FORWARD, A1_LOOPBACK]
    assert len(names) > XML_MAX_RECORDS_PER_SET
    sets: list[int] = []
    answer = xml_api._answer  # noqa: SLF001

    def count(url: Any, data: Any) -> Any:
        request = ET.fromstring(data["reqxml"])
        if (elem := request.find("Set")) is not None:
            sets.append(len(elem))
        return answer(url, data)

    xml_api._answer = count  # type: ignore[method-assign]  # noqa: SLF001
    assert await client.set_nat_rules_status(lambda _: names, False) == names
    assert sets == [XML_MAX_RECORDS_PER_SET, len(names) - XML_MAX_RECORDS_PER_SET]
    assert all(_rule(xml_api, name)["Status"] == "Disable" for name in names)


async def test_the_rules_are_picked_from_the_read_inside_the_slot(
    client: SophosClient, xml_api: FakeSophosApi
) -> None:
    """Not from a poll that may be minutes old (review of #286): ``pick``
    sees the rules as the firewall has them now, and a name it gives that
    isn't there any more is left out."""
    seen: list[str] = []

    def pick(rules: Any) -> list[str]:
        seen.extend(rules)
        return [A1_FORWARD, "No such rule"]

    xml_api.records["NATRule"].append({**_rule(xml_api, A1_FORWARD), "Name": "Added just now"})
    assert await client.set_nat_rules_status(pick, False) == [A1_FORWARD]
    assert "Added just now" in seen and len(seen) == 18
    assert _rule(xml_api, A1_FORWARD)["Status"] == "Disable"


async def test_a_refused_record_says_what_changed(
    client: SophosClient, xml_api: FakeSophosApi
) -> None:
    xml_api.reject_records.add(A1_LOOPBACK)
    with pytest.raises(SophosWriteError) as err:
        await client.set_nat_rules_status(lambda _: [A1_FORWARD, A1_LOOPBACK], False)
    assert err.value.partial is not None
    assert err.value.partial.changed == (A1_FORWARD,)
    assert err.value.partial.unchanged == (A1_LOOPBACK,)


async def test_a_refused_set_is_an_error(client: SophosClient, xml_api: FakeSophosApi) -> None:
    xml_api.reject_sets.add("NATRule")
    with pytest.raises(SophosWriteError, match="code 500"):
        await client.set_nat_rules_status(lambda _: [A1_FORWARD, A1_LOOPBACK], False)


async def test_a_change_that_does_not_show_up_is_an_error(
    client: SophosClient, xml_api: FakeSophosApi
) -> None:
    xml_api.ignore_sets.add("NATRule")  # answers 200, changes nothing
    with pytest.raises(SophosWriteError, match="not applied") as err:
        await client.set_nat_rules_status(lambda _: [A1_FORWARD, A1_LOOPBACK], False)
    assert err.value.partial is not None
    assert err.value.partial.unchanged == (A1_FORWARD, A1_LOOPBACK)


@pytest.mark.usefixtures("no_readback_wait")
async def test_a_timed_out_set_is_read_back_not_sent_again(
    client: SophosClient, xml_api: FakeSophosApi
) -> None:
    xml_api.timeout_sets.add("NATRule")
    assert await client.set_nat_rules_status(lambda _: [A1_FORWARD, A1_LOOPBACK], False) == [
        A1_FORWARD, A1_LOOPBACK,
    ]
    assert len(xml_api.set_operations) == 1
    assert _rule(xml_api, A1_LOOPBACK)["Status"] == "Disable"


@pytest.mark.usefixtures("no_readback_wait")
async def test_a_timed_out_set_that_never_shows_up_is_a_timeout(
    client: SophosClient, xml_api: FakeSophosApi
) -> None:
    xml_api.timeout_sets.add("NATRule")
    xml_api.ignore_sets.add("NATRule")
    with pytest.raises(SophosConnectionError, match="Timeout"):
        await client.set_nat_rules_status(lambda _: [A1_FORWARD], False)
    assert len(xml_api.set_operations) == 1


def _answer(*statuses: str) -> ET.Element:
    body = "".join(
        f'<NATRule transactionid=""><Status code="{code}">text</Status></NATRule>'
        if code else '<NATRule transactionid=""/>'
        for code in statuses
    )
    return ET.fromstring(f"<Response>{body}</Response>")


@pytest.mark.parametrize(
    ("statuses", "error"),
    [
        (("200", "500"), SophosWriteError),   # a refused second record
        (("200", "599"), SophosWriteError),   # no right for the second
        (("200",), SophosAPIError),           # one answer for two records
        (("200", ""), SophosAPIError),        # an answer without a status
    ],
)
def test_every_record_needs_its_own_success(
    client: SophosClient, statuses: tuple[str, ...], error: type[Exception]
) -> None:
    """``_confirm`` looks at the first status only (review by johnnyh1975, #67)."""
    with pytest.raises(error):
        client._confirm_each(_answer(*statuses), "Set NATRule", "NATRule", 2)  # noqa: SLF001


def test_two_successes_confirm_two_records(client: SophosClient) -> None:
    client._confirm_each(_answer("200", "200"), "Set NATRule", "NATRule", 2)  # noqa: SLF001


def test_no_right_names_the_area(client: SophosClient) -> None:
    with pytest.raises(SophosWriteError) as err:
        client._confirm_each(_answer("599", "599"), "Set NATRule", "NATRule", 2)  # noqa: SLF001
    assert err.value.area == "Rules and policies"
