"""Port forwards: which services the NAT rules expose, and on which servers (#67).

Read-only (step 1 of #67). The rules come from ``<Get><NATRule/></Get>``;
field names and shapes from a real firewall (SFVH, SFOS 22.0.1 MR-1,
API 2200.1, 17 rules, #67) and the Sophos API documentation "Add/Edit NAT
policy" (SFOS 22.0).

A rule's kind follows from its translation fields (checked against all 17
rules of that capture: 5 forwards, 5 loopback, 6 source-only, 1 linked):

* ``linked``: ``LinkedFirewallrule`` set (not "None"); checked first. A
  linked NAT rule is source NAT only: "LinkedNAT rule is only possible for
  SNAT (source translation) configuration, not for Destination translation
  (DNAT)" (Sophos Community, "Understanding new decoupled NAT and firewall
  changes in v18",
  https://community.sophos.com/sophos-xg-firewall/f/recommended-reads/116102/sophos-firewall-understanding-new-decoupled-nat-and-firewall-changes-in-v18).
  So it never exposes a server.
* ``forward``: the destination is translated, the source is not.
* ``loopback``: destination and source are translated. SFOS creates one per
  forward; it has no inbound interface and also forwards traffic from the
  internet: with the forward off, the server stayed reachable from outside
  (field test #67). So a loopback rule exposes its server like a forward.
* ``source``: only the source is translated (reflexive rules, SNAT).
* ``other``: nothing translated.

A missing ``Translated…`` field counts as "Original".

Known limitation: a DNAT that redirects traffic inside the LAN (DNS to an
internal resolver, say) also counts as a forward. The inbound interface can
be empty (the "Home Asistant" rule of the capture) and the NAT record has no
zones, so neither tells it apart (#106 review; no field data of such a rule).

What is exposed is a server (the translated destination, a host object)
and a service (the original service, which is what arrives from outside;
``TranslatedService`` is only shown). It is open while at least one enabled
forward or loopback rule translates that service to that server, and
unknown while none is known to be on but one has an unknown status. Original
destinations are not compared for that: a forward and its loopback rule can
differ there (#67). They are compared when opening a server brings a forward
back along with its loopback rules (``forwards_to_bring_along``).
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from homeassistant.config_entries import ConfigEntry

from .const import DOMAIN
from .models import NatRule

KIND_LINKED = "linked"
KIND_FORWARD = "forward"
KIND_LOOPBACK = "loopback"
KIND_SOURCE = "source"
KIND_OTHER = "other"

#: Kinds that let traffic from outside reach a server.
_EXPOSING = (KIND_FORWARD, KIND_LOOPBACK)

#: OriginalServices empty: the rule applies to every service.
ANY_SERVICE = "Any"


def classify_nat_rule(
    linked_rule: str | None, translated_destination: str | None, translated_source: str | None
) -> str:
    """The kind of a NAT rule; see the module docstring."""
    if linked_rule and linked_rule.lower() != "none":
        return KIND_LINKED
    destination = (translated_destination or "Original").lower() != "original"
    source = (translated_source or "Original").lower() != "original"
    if destination:
        return KIND_LOOPBACK if source else KIND_FORWARD
    return KIND_SOURCE if source else KIND_OTHER


def _any_enabled(rules: Iterable[NatRule]) -> bool | None:
    """Whether at least one rule is on; None when none is known to be on but
    the status of one is unknown, so a forward that may be open is never
    called closed."""
    states = {rule.enabled for rule in rules}
    if True in states:
        return True
    return None if None in states else False


@dataclass(frozen=True, slots=True)
class ExposedService:
    """A server and a service the NAT rules forward to it."""

    server: str
    service: str
    rules: tuple[NatRule, ...]

    @property
    def is_open(self) -> bool | None:
        return _any_enabled(self.rules)

    @property
    def unique_suffix(self) -> str:
        """``natfwd_`` + the length of the server name + both names.

        The length makes the split unambiguous whatever characters the
        object names contain: "a_b" + "c" and "a" + "b_c" stay apart. Which
        characters SFOS forbids in host and service names is not
        documented for these objects (#67).
        """
        return f"natfwd_{len(self.server)}:{self.server}_{self.service}"


def exposed_services(rules: Iterable[NatRule]) -> dict[str, ExposedService]:
    """Every server and service a forward or loopback rule exposes, by unique suffix."""
    grouped: dict[tuple[str, str], list[NatRule]] = {}
    for rule in rules:
        if rule.kind not in _EXPOSING or not rule.translated_destination:
            continue
        for service in rule.services or (ANY_SERVICE,):
            grouped.setdefault((rule.translated_destination, service), []).append(rule)
    exposed = (
        ExposedService(server, service, tuple(found))
        for (server, service), found in sorted(grouped.items())
    )
    return {item.unique_suffix: item for item in exposed}


def nat_items(data_rules: Mapping[str, NatRule] | None) -> dict[str, ExposedService] | None:
    """For DynamicFamily: None while the rules were never fetched."""
    return None if data_rules is None else exposed_services(data_rules.values())


@dataclass(frozen=True, slots=True)
class ForwardedServer:
    """A server with every forward and loopback rule that translates to it.

    The unit of a port-forward switch: one per server, all its services
    together (agreed in #67), because a rule can carry several services and
    closing one service alone would mean editing ``OriginalServices``.
    """

    server: str
    rules: tuple[NatRule, ...]

    @property
    def is_open(self) -> bool | None:
        return _any_enabled(self.rules)

    @property
    def services(self) -> tuple[str, ...]:
        return tuple(sorted({s for rule in self.rules for s in (rule.services or (ANY_SERVICE,))}))

    @property
    def unique_suffix(self) -> str:
        return f"natsrv_{self.server}"


def forwarded_servers(rules: Iterable[NatRule]) -> dict[str, ForwardedServer]:
    """Every server a forward or loopback rule translates to, by unique suffix."""
    grouped: dict[str, list[NatRule]] = {}
    for rule in rules:
        if rule.kind in _EXPOSING and rule.translated_destination:
            grouped.setdefault(rule.translated_destination, []).append(rule)
    servers = (ForwardedServer(server, tuple(found)) for server, found in sorted(grouped.items()))
    return {item.unique_suffix: item for item in servers}


def write_order(rules: Iterable[NatRule], *, opening: bool) -> list[str]:
    """The rule names in the order to write them: forwards first when
    closing, last when opening (#67).

    Only matters if SFOS applies the records of one <Set> in order, or when
    they need more than one <Set> (XML_MAX_RECORDS_PER_SET). Either way the
    read-back after the write decides what the switch shows.
    """
    forwards = sorted(r.name for r in rules if r.kind == KIND_FORWARD)
    loopbacks = sorted(r.name for r in rules if r.kind == KIND_LOOPBACK)
    return loopbacks + forwards if opening else forwards + loopbacks


def _translated_service(rule: NatRule) -> str:
    """A missing TranslatedService counts as "Original", like the others."""
    return (rule.translated_service or "Original").lower()


def forwards_to_bring_along(
    rules: Iterable[NatRule], enabling: Iterable[NatRule]
) -> list[NatRule]:
    """The forwards that opening ``enabling`` brings back too (#67).

    Enabling a loopback rule alone opens the server from outside anyway (its
    source translation hides the client's address), so a disabled forward
    comes along, but only if it opens nothing that the loopback rules being
    enabled don't open already (johnnyh1975, #67):

    * the same original destination and source networks as those loopback
      rules (compared as sets; empty means any);
    * the same translated service ("Original" when missing) and IP family:
      otherwise the forward reaches another port, or the server over the
      other protocol (#322 review);
    * its inbound interfaces among the loopback rule's, if that names any: a
      loopback rule limited to the inside (e.g. Port1) must not bring back a
      forward from the WAN port (#322 review). The wizard's loopback rules
      name none (recording in #67), so its pairs still come back;
    * every service of the forward is among their services taken together;
      a loopback rule for any service covers every forward, and a forward for
      any service needs a loopback rule for any service.

    In doubt the forward stays off: a forward whose status is unknown, or one
    that matches no loopback rule. A remembered forward never pulls its
    loopback rule in; that may be off on purpose (#67).
    """
    chosen = list(enabling)
    names = {rule.name for rule in chosen}
    loopbacks = [rule for rule in chosen if rule.kind == KIND_LOOPBACK]
    along = []
    for forward in rules:
        if forward.kind != KIND_FORWARD or forward.enabled is not False or forward.name in names:
            continue
        matching = [
            loop for loop in loopbacks
            if set(loop.destinations) == set(forward.destinations)
            and set(loop.sources) == set(forward.sources)
            and _translated_service(loop) == _translated_service(forward)
            and loop.ip_family == forward.ip_family
            and (
                not loop.inbound_interfaces
                or bool(forward.inbound_interfaces)
                and set(forward.inbound_interfaces) <= set(loop.inbound_interfaces)
            )
        ]
        if not matching:
            continue
        if any(not loop.services for loop in matching):
            along.append(forward)  # a loopback rule for any service
        elif forward.services and set(forward.services) <= {
            service for loop in matching for service in loop.services
        }:
            along.append(forward)
    return along


def port_forward_signal(entry: ConfigEntry, server: str) -> str:
    """Dispatcher signal: the port-forward switch of ``server`` was added or
    its timer changed (its select and "Closes at" sensor follow it)."""
    return f"{DOMAIN}_port_forward_{entry.entry_id}_{server}"
