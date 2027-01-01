# Sophos Firewall — Home Assistant Integration

[![HACS Default](https://img.shields.io/badge/HACS-Default-41BDF5.svg)](https://github.com/hacs/integration)
[![Version](https://img.shields.io/badge/Version-1.6.0b1-green)](https://github.com/johnnyh1975/ha_sophos_fw/releases)
[![HA Version](https://img.shields.io/badge/HA-2025.8%2B-blue)](https://www.home-assistant.io)
[![Quality Scale](https://img.shields.io/badge/Quality_Scale-Platinum_(self--assessment)-blueviolet)](custom_components/sophos_firewall/quality_scale.yaml)
[![Validate](https://github.com/johnnyh1975/ha_sophos_fw/actions/workflows/validate.yml/badge.svg)](https://github.com/johnnyh1975/ha_sophos_fw/actions/workflows/validate.yml)
[![Typing](https://github.com/johnnyh1975/ha_sophos_fw/actions/workflows/typing.yml/badge.svg)](https://github.com/johnnyh1975/ha_sophos_fw/actions/workflows/typing.yml)

> **Help a household see, run and configure its Sophos firewall from Home
> Assistant, and so make its network safer.**

**Your Sophos Firewall in Home Assistant, locally.** Interfaces and traffic,
rules, VPN connections, services, licenses and hardware of a firewall running
Sophos Firewall OS (SFOS), read over its XML API and SNMP, without the cloud
and without Sophos Fusion (formerly Sophos Central). If you allow it, Home Assistant also switches
rules and blocks sites and devices.

**[Install](#installation)** · **[User guide](docs/USER_GUIDE.md)** ·
**[Reference](docs/REFERENCE.md)** · **[Upgrade notes](docs/UPGRADING.md)**

<img src="docs/images/device-page.png" alt="The firewall's device page: sensors, rule and web filter switches, last boot" width="420" align="right">

## Why this integration

- **Everything the firewall tells, nothing made up.** Link state and traffic
  per interface, CPU, RAM and disk, the 21 services, licenses with their
  expiry, IPsec connections, DHCP servers, web filter policies, the port
  forwards on your firewall, and on XGS hardware temperatures, fans and power
  supplies. When a source fails, its
  entities become *unavailable*; they never show a substitute value such as 0.
- **Changes only when you allow them, and only by the people you choose.**
  Writing is off until you turn on *Allow changes*. Then Home Assistant
  administrators, the people you list under *Also allowed for*, and
  automations can switch a rule or run an action.
- **Writes the firewall's way.** A change reads the whole object, changes one
  value and writes the whole object back, as the API requires. It counts only
  when the firewall confirms it, and after a timeout the integration reads the
  object back instead of sending the change again.
- **Block a site or a device.** Actions put a domain into a URL group, a
  device into an IP host group or a MAC host into a rule; two blueprints block
  a device on a schedule or with a switch on a dashboard.
- **Built for a slow API.** The firewall answers XML requests one at a time,
  each in several seconds. The integration sends one request at a time and
  polls each kind of data as often as it changes, from 30 seconds to
  30 minutes.
- **Your language.** The interface in English, German, Spanish, French,
  Italian, Dutch, Polish and Portuguese.
- **Tested like the real thing.** The tests talk to a simulated XML API and a
  real SNMP agent that answer as SFOS does; `mypy --strict` and at least 95 %
  coverage in every module, checked in CI. The "Platinum" rating is a
  self-assessment, rule by rule in
  [`quality_scale.yaml`](custom_components/sophos_firewall/quality_scale.yaml):
  nobody reviews the Quality Scale for custom integrations.

How it compares with the integrations for OPNsense, pfSense, OpenWrt,
UniFi, FRITZ!Box and others:
[comparison](docs/comparison-other-integrations.md).

<br clear="right">

## Supported firewalls

| | Works |
|---|---|
| SFVH (virtual appliance), SFOS 22.0.1 to 22.0.3 | Everything except the hardware values, which a virtual appliance does not have; tested in the field (API version 2200.1) |
| XGS hardware | Everything; temperatures, fans and power supplies are built from the Sophos MIB and tested with test data, not yet on real hardware |
| SFOS 23.0 | Expected to work: the XML API documentation shows no change to the objects the integration uses. Not tested |
| SFOS 21.5 | Expected to work: according to Sophos, the XML API and the MIB have the same structure there. Only single requests were tried: an SNMP agent with empty name, location and contact refused to be turned on, so the setup fills them in now |
| SFOS 20.0 and 21.0 | As 21.5, but past their end of life at Sophos (no more security fixes); please update the firewall |
| SFOS 19.x and older | Past their end of life at Sophos. May work, not tested; interface on/off and creating hosts may not work, because the XML API documentation lists the fields used for them only from 20.0 on |
| Home Assistant | 2025.8 or newer; tested in CI with 2025.8.3 and 2026.10.2 |

Which firmware versions Sophos still supports, and until when, is in Sophos'
[retirement calendar](https://support.sophos.com/support/s/article/KBA-000003353).

Not supported: the older Sophos UTM (SG), and Sophos Fusion (formerly Sophos Central). Some parts are
marked ⚗️ in the documentation: built from Sophos documentation, the MIB or
the Sophos SDK, but not yet checked on a real firewall. If you have one with
access points, PoE or IPsec connections, an
[issue](https://github.com/johnnyh1975/ha_sophos_fw/issues) with what you see
is very welcome.

## Installation

Needs **Home Assistant 2025.8** or newer, and the firewall's API turned on for
Home Assistant ([before you start](docs/USER_GUIDE.md#1-before-you-start)).

**Home Assistant 2026.11 and newer** (the Marketplace replaced HACS,
[release announcement](https://www.home-assistant.io/blog/2026/11/04/release-202611/)):

1. Settings → **Marketplace** → search for **Sophos Firewall** and install it.
   If it does not show up, choose **Add from link** and enter
   `johnnyh1975/ha_sophos_fw`.
2. Restart Home Assistant if it asks you to.

**Home Assistant 2025.8 to 2026.10:** search for **Sophos Firewall** in
[HACS](https://hacs.xyz/) and download it, then restart Home Assistant. If it
does not show up, add `https://github.com/johnnyh1975/ha_sophos_fw` under
HACS → ⋮ → *Custom repositories*, type *Integration*.

**Betas** are offered only when you switch them on for this integration:
*Include pre-releases* in the Marketplace, *Show beta versions* in HACS.

**By hand:** unpack `sophos_firewall.zip` from the
[current release](https://github.com/johnnyh1975/ha_sophos_fw/releases) into
`config/custom_components/sophos_firewall/`, so that `manifest.json` is in that
folder, and restart Home Assistant.

## Setup

1. **[Prepare the firewall](docs/USER_GUIDE.md#1-before-you-start):** API
   access for Home Assistant's address, and an administrator at hand.
2. **[Add the firewall](docs/USER_GUIDE.md#2-add-the-firewall):** Settings →
   Devices & services → *Add integration* → **Sophos Firewall**. Enter its
   address and the administrator. Home Assistant creates its own account with
   only the rights it needs, sets up SNMPv3 and forgets the administrator.
3. **[Find your way around](docs/USER_GUIDE.md#3-find-your-way-around):** the
   device, its sensors and the entities that start disabled.
4. **[Tailor it](docs/USER_GUIDE.md#4-tailor-it-in-the-options):** under
   *Configure*, allow changes, and choose which data is read and how often.
5. **[Block sites and devices](docs/USER_GUIDE.md#5-block-sites-and-devices)**
   and **[automate it](docs/USER_GUIDE.md#6-automations)**.

## Documentation

| Document | Read it when |
|---|---|
| **[User guide](docs/USER_GUIDE.md)** | You set up and use the integration: step by step, with screenshots. Start here. |
| [Reference](docs/REFERENCE.md) | You look up an entity, an option, an action, how often data is read, or a limitation. |
| [Upgrade notes](docs/UPGRADING.md) | You update and want to know whether you have to do something. |
| [Release notes](release-notes/) | You want to know what changed in a version. |
| [Comparison](docs/comparison-other-integrations.md) | You want to know how other firewall and router integrations do it. |
| [Top 25 blocked connections](docs/top25_blocked_connections.md) | You want a dashboard of blocked connections, through syslog and without this integration. |
| [Contributing](CONTRIBUTING.md) | You report a problem, translate or change code. |
| [Security](SECURITY.md) | You found a vulnerability, or want to know what the integration talks to. |

## Your data

The integration talks only to the firewall you set up, on your network. A
diagnostics download leaves out passwords, user names, the SNMP credentials,
the address, the firewall's hostname and serial number, and the DHCP leases'
details; the names of rules, policies and interfaces stay, so check the file
before you post it. [Details](docs/REFERENCE.md#diagnostics).

## Help and contributing

- A question or a problem:
  [open an issue](https://github.com/johnnyh1975/ha_sophos_fw/issues) with a
  debug log ([how](docs/USER_GUIDE.md#debug-log-and-diagnostics)).
- A vulnerability: report it privately, as [SECURITY.md](SECURITY.md) says.
- Code, tests and translations: [CONTRIBUTING.md](CONTRIBUTING.md).

Maintained by [@johnnyh1975](https://github.com/johnnyh1975) and
[@hdcoffeeboy](https://github.com/hdcoffeeboy).

## License

MIT. Use at your own risk: with *Allow changes* on, Home Assistant changes the
firewall's running configuration.

## Trademarks

This is an independent, unofficial project. It is not affiliated with,
endorsed by or supported by Sophos. **Sophos** and **Sophos Firewall** are
trademarks of Sophos Ltd. **Home Assistant** is a trademark of the Open Home
Foundation. Product names are used to identify the products this integration
works with.
