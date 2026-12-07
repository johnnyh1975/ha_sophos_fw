# Sophos Firewall — Home Assistant Integration

[![HACS Custom](https://img.shields.io/badge/HACS-Custom-orange.svg)](https://github.com/hacs/integration)
[![Version](https://img.shields.io/badge/Version-1.4.0b2-green)](https://github.com/johnnyh1975/ha_sophos_fw/releases)
[![HA Version](https://img.shields.io/badge/HA-2025.8%2B-blue)](https://www.home-assistant.io)
[![Quality Scale](https://img.shields.io/badge/Quality_Scale-Platinum_(self--assessment)-blueviolet)](custom_components/sophos_firewall/quality_scale.yaml)
[![Validate](https://github.com/johnnyh1975/ha_sophos_fw/actions/workflows/validate.yml/badge.svg)](https://github.com/johnnyh1975/ha_sophos_fw/actions/workflows/validate.yml)
[![Typing](https://github.com/johnnyh1975/ha_sophos_fw/actions/workflows/typing.yml/badge.svg)](https://github.com/johnnyh1975/ha_sophos_fw/actions/workflows/typing.yml)

Custom integration for firewalls running **Sophos Firewall OS (SFOS)**, that is the Sophos XGS hardware and the SFVH virtual appliance. It reads the firewall's state locally over the **XML API** and optionally over **SNMP**, without the cloud and without Sophos Central. With write access enabled, it can also switch firewall rules, web filters, wireless networks and IPsec connections, and block sites and devices through actions.

The "Platinum" rating is a **self-assessment**: nobody reviews the Quality Scale for custom integrations. Which rule is met by what is listed rule by rule in [`quality_scale.yaml`](custom_components/sophos_firewall/quality_scale.yaml). The CI checks can be verified: `mypy --strict` and at least 95 % test coverage in every module.

## Contents

- [What the integration does](#what-the-integration-does)
- [Supported devices](#supported-devices)
- [Requirements on the firewall](#requirements-on-the-firewall)
- [Installation](#installation)
- [Setup](#setup)
- [Options](#options)
- [Entities](#entities)
- [Actions: block a site or device, change rules](#actions-block-a-site-or-device-change-rules)
- [How and when data is updated](#how-and-when-data-is-updated)
- [Use cases](#use-cases)
- [Examples](#examples)
- [Known limitations](#known-limitations)
- [Troubleshooting](#troubleshooting)
- [Removal](#removal)
- [Technical details](#technical-details)
- [Changes](#changes)
- [License](#license)

---

## What the integration does

| Area | Source | What you get |
|---|---|---|
| Interfaces | XML + SNMP | Link state of each port (with SNMP), on/off, zone, IP assignment, MTU |
| Traffic | SNMP | Received/sent in Mbit/s per interface, data transferred |
| System | SNMP | CPU (total and per core), RAM, disk, swap, last boot |
| Services | SNMP | Summary sensor with the number of running services, optionally each of the 21 services individually |
| Licenses | SNMP | Summary sensor with the number of valid licenses and the earliest expiry date, optionally each license individually |
| IPsec VPN | SNMP | Connection status of each IPsec connection; with write access, enable/disable ⚗️ |
| High availability | SNMP | Cluster active, role of this node and of the peer |
| Hardware | SNMP | CPU/NPU temperature, fans, power supplies (XGS hardware only) |
| Counters | SNMP | HTTP, SMTP, IMAP, POP3, FTP connections, captive portal users |
| DHCP | XML | Status of each DHCP server with its static leases |
| Web filter | XML | Default action (Allow/Deny) |
| Firewall rules | XML | Active/inactive state of each rule, switchable with write access |
| Backup | XML | Backup frequency |
| Wireless | XML + SNMP | Wireless networks on/off ⚗️, access points connected and number of clients ⚗️ |
| PoE | SNMP | Power per PoE port ⚗️ |
| MAC hosts | XML | Each MAC host object of the firewall as its own device, linked to the device of another integration with the same MAC (e.g. UniFi, Shelly) |
| Actions | XML | Block/unblock site (URL group), block/unblock device (IP host group), add/remove host objects to/from rules, with write access |
| Repairs | — | Notices under *Settings → Repairs* when the firewall denies API access or SNMP does not answer |

Without SNMP, the XML features remain: interfaces (on/off only), firewall rules, DHCP, web filter, backup, wireless networks, MAC hosts and the actions.

⚗️ **Untested:** built from Sophos documentation, the MIB and the Sophos SDK, but not checked on a real firewall, because none with access points, PoE or IPsec was available. Entities are only created when the firewall delivers data. Feedback through an [issue](https://github.com/johnnyh1975/ha_sophos_fw/issues) is very welcome.

---

## Supported devices

| Device / version | Status |
|---|---|
| SFVH (virtual appliance), SFOS 22.0.2 MR-2 | ✅ tested in the field (API version 2200.1) |
| XGS hardware | ⚠️ Temperatures, fans and power supplies are implemented from the Sophos MIB and checked with test data, but not on real hardware |
| SFOS 20.x / 21.x | ⚠️ not tested; according to Sophos documentation, the XML API and MIB have the same structure there |
| Home Assistant | 2025.8 or newer; tested in CI with 2025.8.3 and 2026.10.2 |

Not supported: the older Sophos UTM (SG) and cloud management through Sophos Central.

---

## Requirements on the firewall

The menu paths are those of the English SFOS 22 interface.

### XML API (required)

1. **Backup & firmware → API:** enable "API configuration" and enter the Home Assistant IP address under "Allowed IP address". If this is missing, the firewall answers with status 532 or 534 (or HTTP 403); the integration then shows a repair notice.
2. **Administration → Device access:** allow HTTPS for the zone that Home Assistant is in. The API runs on the port of the web admin console, usually 4444.
3. **User:** a dedicated administrator for Home Assistant with a read-only profile is recommended. If Home Assistant is to switch things or use the actions, the profile needs write permission for the affected areas: firewall rules, web filter (including URL groups), hosts and services (IP hosts and groups), wireless, VPN.

### SNMP (optional, recommended)

The integration speaks **SNMPv3** (recommended) or SNMPv2c. SNMPv3 checks a user and password and encrypts the traffic; SNMPv2c sends the community name in clear text, so anyone on the network path can read it.

1. **Administration → SNMP:** enable the SNMP agent, then either
   - **SNMPv3:** create an SNMPv3 user. The firewall offers the authentication algorithms MD5, SHA256 and SHA512 and the encryption algorithms AES, DES and None; SHA256 or SHA512 with AES is the safe choice. There is no authorized host to enter: SFOS keeps that field inactive for SNMPv3 users, and the Sophos online-help correction says the list applies to traps only ([Sophos Community](https://community.sophos.com/product-documentation/i/feedback/snmpv3-online-help-correction); seen on SFOS 22.0.3 MR-3). Access is limited by the user's credentials and by *Device access* (step 2); or
   - **SNMPv2c:** create a community under "SNMPv1/v2c". The community name is the community string. Enter the Home Assistant IP as the authorized host and allow queries.
2. **Administration → Device access:** allow SNMP for the Home Assistant zone.

User names, passwords and the community name must be entered exactly as on the firewall; they are case-sensitive.

---

## Installation

### Via HACS (recommended)

1. Search for "Sophos Firewall" in HACS and download it.
2. Restart Home Assistant.

If the integration does not show up in your HACS search, add the repository by hand: HACS → ⋮ → *Custom repositories* → `https://github.com/johnnyh1975/ha_sophos_fw`, type *Integration*. Then continue as above.

### Manual

1. Unpack `sophos_firewall.zip` from the [current release](https://github.com/johnnyh1975/ha_sophos_fw/releases) into `config/custom_components/sophos_firewall/`, so that `manifest.json` is in that folder.
2. Restart Home Assistant.

---

## Setup

*Settings → Devices & services → Add integration → "Sophos Firewall"*

### Step 1: Connection

| Field | Meaning |
|---|---|
| Host | IP address or hostname of the firewall |
| API port | Port of the web admin console, default 4444 |
| Username, Password | the administrator from the requirements |
| Verify TLS certificate | leave off with the firewall's self-signed certificate; turn on if the firewall uses a certificate that Home Assistant trusts |

The connection is checked immediately. Wrong credentials, an unreachable firewall and denied API access are reported directly in the form.

### Step 2: SNMP (optional)

SNMP adds system values, traffic, services, licenses, VPN, hardware and cluster data. Pick one:

- **SNMPv3 (recommended)**: checks a user and password and encrypts the traffic.
- **SNMPv2c**: sends the community name in clear text.
- **Without SNMP**: only the XML API. You can add SNMP later under *Configure*.

SNMPv3 and SNMPv2c ask for the credentials of that version:

| Field | Meaning |
|---|---|
| User name, authentication algorithm and password | SNMPv3: the user as set up on the firewall (default algorithm SHA256) |
| Encryption algorithm and password | SNMPv3: AES (default), DES or None; with None there is no encryption password |
| Community string | SNMPv2c: the name of the community on the firewall |

The agent is queried before the entry is created. A wrong SNMPv3 user name or authentication password or algorithm is reported as such. A wrong encryption password or algorithm is not: the firewall does not answer at all, which looks like an agent that cannot be reached, so that message names both causes.

### After setup

The entry is named after the firewall's hostname (the IP address if the hostname can't be read). A short message confirms the connection and the SNMP version.

Setup does not ask about write access and polling. A new firewall starts with **changes off** and the default intervals and data sources, which suit most installations. Change both under *Configure* (see [Options](#options)).

### Changing settings later

- **Connection** (host, port, credentials, TLS verification): *⋮ → Reconfigure*. Entities and their history are kept.
- **Password rejected:** Home Assistant starts re-authentication by itself.
- **Everything else:** *Configure* (options).

---

## Options

*Settings → Devices & services → Sophos Firewall → Configure* opens a menu with three pages. Each page saves on its own; everything else stays as it is.

### SNMP

The same three choices as in [step 2](#step-2-snmp-optional) of the setup:

- **SNMPv3** or **SNMPv2c** opens the credentials for that version. Password fields stay empty: leave them empty to keep the stored passwords. Changed settings are tested before saving. Installs from before 1.4 use SNMPv2c until you choose SNMPv3 here.
- **Without SNMP** turns SNMP off at once. The SNMP entities are removed; the credentials stay stored, so turning SNMP on again needs no retyping.

### Allow changes

Off by default. Creates switches for firewall rules, web filter policies, wireless networks and IPsec connections, and enables the [actions](#actions-block-a-site-or-device-change-rules). Without it, read-only sensors show the state of the rules and wireless networks instead.

**Who can make changes.** Only Home Assistant administrators can use the switches and actions that change the firewall. A user without admin rights who tries gets the message "Only a Home Assistant administrator can change the firewall". Automations still work, also when someone without admin rights starts one, for example with a button. A script runs with the rights of the person who started it.

What this does not cover:

- **Any user can run any automation** (`automation.trigger`, also from the automation's page), and Home Assistant then skips its conditions. So a non-admin can run an automation that lifts a block, and the firewall change goes through. An automation that lifts a block should either work out the state it sets, as the [blueprints for blocking by MAC](blueprints/automation/sophos_firewall/) do, or refuse manual runs with a check at the top of its actions. A manual run has no trigger platform:
  ```yaml
  actions:
    - condition: template   # refuse manual runs (automation.trigger)
      value_template: "{{ trigger.platform is not none }}"
    - action: sophos_firewall.remove_from_rule
      # ...
  ```
- **A helper that drives a block can be toggled by every user who sees it.** That is the point of *Block a device with a switch*: the automation reacts to the helper, and the admin check doesn't cover the helper. For a device a child shouldn't control, use the schedule blueprint, or keep the helper off the child's dashboards.
- **Calls that carry no Home Assistant user are not checked**, such as from Apple Home through the HomeKit Bridge, or from most voice satellites. Leave the switches out of such bridges if that matters to you. Voice over IP calls run as a user without admin rights and are refused.

### Data and intervals

What is read from the firewall, by topic. The SNMP sources appear only with SNMP on; what is stored for them stays while SNMP is off. The intervals are in the collapsed section at the end.

| Option | Default | Meaning |
|---|---|---|
| **Network**: Interfaces | on | On/off and (with SNMP) link state of the interfaces; also decides for which interfaces the traffic rates are enabled by default |
| Interface traffic (SNMP) | on | Rates and data volumes per interface |
| DHCP servers | on | Status and static leases |
| PoE power (SNMP) | on | Power per PoE port ⚗️ |
| **Rules and web filter**: Firewall rules | on | Active/inactive state of each rule |
| Web filter policies | on | Default action of each policy |
| MAC hosts | off | each MAC host object as its own device; one more XML request per run |
| **VPN and wireless**: IPsec VPN connections (SNMP) | on | one sensor per IPsec connection |
| Wireless networks | off | On/off of the wireless networks; one more XML request per run ⚗️ |
| Access points (SNMP) | on | Connection and clients of the Sophos access points ⚗️ |
| **System**: System statistics (SNMP) | on | CPU, RAM, disk, swap, last boot, counters, captive portal users |
| Services (SNMP) | on | Status of the 21 services |
| Hardware health (SNMP) | on | Temperatures, fans, power supplies; stops by itself on virtual appliances (after three queries without hardware values) |
| High-availability cluster (SNMP) | off | only useful with a high-availability pair |
| Subscriptions (SNMP) | on | Status and expiry date of the license modules |
| Backup schedule | off | Backup frequency |

**Polling intervals** (seconds). Each source has a fixed interval; the label names the sources it covers.

| Interval for | Default | Range |
|---|---|---|
| Interfaces, traffic, statistics, services | 30 s | 10–300 s; the base interval, the others are checked on its runs |
| VPN, high availability, access points, PoE | 120 s | 60–600 s |
| Firewall rules, wireless networks, hardware health | 600 s | 60–3600 s; a switch toggled in Home Assistant is re-read at once |
| DHCP, web filter, backup, MAC hosts, subscriptions | 1800 s | 300–86400 s; hostname, model and firmware are also read at this interval |

If you turn off a data source or SNMP as a whole, the related entities disappear; if you turn it back on, they are created again. If SNMP is only temporarily unavailable at startup, the entities are kept.

---

## Entities

Entity IDs start with the firewall's hostname, here `myfirewall` for the firewall "MyFirewall". A suffix such as `porta` stands for the object in question. The names in the table are the English display names.

**Default:** *on* = enabled, *off* = disabled when first created; can be enabled with one click under *Entities*. This only applies to newly created entities; existing ones keep their state. **Diagnostic** or **Configuration** = category on the device page.

### From the XML API

| Entity (example ID) | Name | Default | Note |
|---|---|---|---|
| `binary_sensor.myfirewall_iface_porta` | Interface PortA | on | Connected/Disconnected: with SNMP the real link state (IF-MIB `ifOperStatus`), without SNMP only whether the port is enabled; a disabled port is always "Disconnected". Attributes `zone`, `ipv4_assignment`, `speed`, `mtu`, `enabled`, `link_source` (`snmp`/`switch`), `oper_status` |
| `binary_sensor.myfirewall_fwrule_<rule>` | Rule … | off, Diagnostic | only without write access; attributes `action`, `policy_type`, `ip_family` |
| `switch.myfirewall_switch_fwrule_<rule>` | Rule … | on, Configuration | only with write access |
| `switch.myfirewall_switch_webfilter_<policy>` | Web filter … | on, Configuration | only with write access; on = Allow |
| `sensor.myfirewall_dhcp_leases_<server>` | DHCP leases … | on | Active/Inactive; attributes `server_name`, `interface`, `default_lease_time` and `max_lease_time` (minutes), `lease_count`, `leases` (each with `HostName`, `MACAddress`, `IPAddress`) |
| `sensor.myfirewall_sensor_web_filter_default_action` | Web filter default action | on | Allow/Deny, from the policy with "default" in its name, otherwise from the first one |
| `sensor.myfirewall_sensor_backup_frequency` | Backup frequency | off, Diagnostic | Never/Daily/Weekly/Monthly; only with the "Backup schedule" option |
| `sensor.<host>_mac_address` | MAC address | on, Diagnostic | only with the "MAC hosts" option; on the MAC host's device (e.g. `sensor.kids_tablet_mac_address`). Attributes `sophos_name`, `description`, `mac_addresses` |
| `sensor.<host>_mac_addresses` | MAC addresses | on, Diagnostic | as above, for a MAC list; state = number of addresses |
| `binary_sensor.myfirewall_wlan_wlnet1` | Wireless … | on | ⚗️ only without write access and with the "Wireless networks" option; attributes `ssid`, `interface` |
| `switch.myfirewall_switch_wlan_wlnet1` | Wireless … | on, Configuration | ⚗️ only with write access and the "Wireless networks" option; e.g. guest wireless on/off |

#### MAC hosts as devices

With the "MAC hosts" option, each MAC host object of the firewall becomes its own device under the firewall, named like the object.

- **Linking:** A host with exactly one MAC carries it as a connection. From Home Assistant 2026.8 on, it stays its own device and appears under "Linked devices" on the device of another integration with the same MAC (e.g. UniFi, Shelly, ESPHome), and vice versa. Before 2026.8, Home Assistant merges both into one device.
- **MAC lists** stand for several devices and therefore get no connection.
- **Without address:** A MAC host without an address gets no device.
- **Cleanup:** If a host disappears from the firewall, the integration removes its device. If you turn the option off, all MAC host devices disappear.

### From SNMP

| Entity (example ID) | Name | Default | Note |
|---|---|---|---|
| `sensor.myfirewall_sensor_cpu_usage` | CPU usage | on | average of all cores, % |
| `sensor.myfirewall_sensor_cpu_core_1` | CPU core 1 | off | per core, % |
| `sensor.myfirewall_sensor_memory_percent` | RAM usage | on | % |
| `sensor.myfirewall_sensor_disk_percent` | Disk usage | on | % |
| `sensor.myfirewall_sensor_swap_percent` | Swap usage | off | % |
| `sensor.myfirewall_sensor_uptime` | Last boot | on, Diagnostic | time of the last boot |
| `sensor.myfirewall_traffic_rx_rate_portb` | Interface PortB received | on* | Mbit/s |
| `sensor.myfirewall_traffic_tx_rate_portb` | Interface PortB sent | on* | Mbit/s |
| `sensor.myfirewall_traffic_rx_bytes_portb` | Interface PortB received total | off | GB, increasing counter |
| `sensor.myfirewall_traffic_tx_bytes_portb` | Interface PortB sent total | off | GB, increasing counter |
| `sensor.myfirewall_sensor_services_summary` | Services | on | number of running services; attributes `total`, `running`, `stopped` (all not running), `details` |
| `sensor.myfirewall_service_ips` | Service IPS | off, Diagnostic | Running/Stopped/…/Unregistered, for each of the 21 services |
| `sensor.myfirewall_sensor_licenses_summary` | Licenses | on | number of valid licenses; attributes `total`, `ok`, `problem` (all others, including modules never licensed), `next_expiry` (earliest date, even a past one), `details` |
| `sensor.myfirewall_license_base_fw` | License Base Firewall | off, Diagnostic | Subscribed/Evaluating/Expired/…; attribute `expiry_date` |
| `binary_sensor.myfirewall_vpn_1` | VPN … | on | IPsec connection connected; attributes `partially_active`, `activated`, `tunnels_configured` |
| `switch.myfirewall_switch_ipsec_1` | IPsec … | on, Configuration | ⚗️ only with write access and SNMP; enable/disable the connection (state from SNMP, switched over the XML API) |
| `binary_sensor.myfirewall_ap_<name>` | Access point … | on | ⚗️ connected to the firewall; attributes `model`, `ip_address`, `clients` |
| `sensor.myfirewall_ap_clients_<name>` | Access point … clients | on | ⚗️ number of connected clients |
| `sensor.myfirewall_poe_<port>` | PoE … | on | ⚗️ W; attributes `enabled`, `limit_w` |
| `binary_sensor.myfirewall_ha_enabled` | High availability · Status | on, Diagnostic | only with the "High-availability cluster" option |
| `sensor.myfirewall_ha_current_state` | High availability · Role (this node) | on | Primary/Auxiliary/Standalone/Ready/Faulty/Not applicable; only with the same option |
| `sensor.myfirewall_ha_peer_state` | High availability · Role (peer) | off, Diagnostic | as above |
| `sensor.myfirewall_sensor_http_hits` | HTTP connections | on | increasing counter |
| `sensor.myfirewall_sensor_smtp_hits` etc. | SMTP, IMAP, POP3, FTP connections | off | increasing counters |
| `sensor.myfirewall_sensor_live_users` | Active captive portal users | on | |
| `sensor.myfirewall_sensor_ips_version` | IPS signature version | off, Diagnostic | |
| `sensor.myfirewall_sensor_webcat_version` | Web category version | off, Diagnostic | omitted if the firewall reports no version |
| `sensor.myfirewall_sensor_cpu_temperature` | CPU temperature | on, Diagnostic | hardware only; likewise the NPU temperature |
| `sensor.myfirewall_sensor_fan_1` | Fan fan 1 | off, Diagnostic | hardware only, rpm |
| `binary_sensor.myfirewall_psu_psu_1` | System · PSU psu 1 | on, Diagnostic | hardware only |

\* **Traffic:** The rates are enabled for the interfaces that the XML API knows as interfaces, that is the ports such as PortA and PortB. VLANs (e.g. PortA.30), wireless networks and tunnel interfaces are created disabled. Internal helper interfaces of the firewall (`lo`, `dummy0`, `ipsec0`, `sit0`, `ip6tnl0`, `gre0`, `gretap0`, `erspan0`, `ifb0`, `dfq`, `spq` and similar) get no entities at all. "Received" and "sent" count from the firewall's point of view: on the WAN port, "received" is your download; on the LAN port, it is "sent".

Temperature, fan and power supply entities are only created once the firewall reports values. They do not exist on the virtual appliance.

---

## Actions: block a site or device, change rules

Three pairs of actions change who is in a group or rule on the firewall. They do not create rules or groups; you set those up once yourself. All six need the "Allow changes" option, can be called only by an administrator or an automation (see [Allow changes](#allow-changes)), and return `changed` (`true` if something was actually changed). After each change, the action reads the group or rule from the firewall again and reports an error if the change did not arrive there.

**Block site** (`sophos_firewall.block_url` / `unblock_url`)
1. On the firewall, under *Web → URL groups*, create your own URL group, e.g. "HA Blocked Sites". Built-in groups cannot be changed.
2. In the web filter policy of the affected devices, set the group to "Block".
3. The action adds or removes a domain. According to Sophos, subdomains are included; SFOS does not accept paths, wildcards (`*.`) or regular expressions. The action strips an `https://`, a path, `?…` or `#…`. The action does not accept domains with an underscore or umlauts.

**Block device** (`sophos_firewall.block_device` / `unblock_device`)
1. On the firewall, under *Hosts and services → IP host group*, create an IPv4 group, e.g. "HA Blocked Devices".
2. Create a firewall rule with this group as the source and the action "Drop" or "Reject", at the top of the rule list.
3. `block_device` adds the device to the group by its IPv4 address. If an IP host with this address already exists, it is used; otherwise the action creates one (name "HA" plus the address, e.g. "HA 192.0.2.50", or `host_name`). The response names the host used (`host`). If `host_name` is already taken by a host with a different address, the action stops with a message. `unblock_device` removes every IP host with this address from the group (response `hosts`); the IP hosts themselves remain.

**Add to rule** (`sophos_firewall.add_to_rule` / `remove_from_rule`)
1. The rule already exists on the firewall, with at least one host object as its source, e.g. a rule "Kids internet" with the MAC host "Kids Tablet".
2. `add_to_rule` adds another host object to the rule's source networks: IP host, host group or MAC host, with the name as on the firewall. `remove_from_rule` takes it out again.
3. The action rejects two changes, because they would reverse the meaning of the rule:
   - Adding to a rule with the source "Any": the rule would then apply only to this one object.
   - Removing the last source object: the rule would then apply to everyone ("Any").
4. In the action editor you can pick instead of typing: the rule by its switch (`rule_entity`), and a MAC host or MAC list by its device (`network_device`, needs the "MAC hosts" option). Use either the name or the pick for each.

**Block a device by MAC** (with `add_to_rule` / `remove_from_rule`)

The IP block above hits the wrong device after a DHCP address change. By MAC address, it stays the same device. Set up once on the firewall:
1. Under *Hosts and services → MAC host*, create a MAC host for each device to be blocked, e.g. "Kids Tablet".
2. Create a **placeholder**: a MAC host "HA Block Placeholder" with an unused address, e.g. `02:00:00:00:00:00`.
3. Create a firewall rule "HA Blocked Devices" with the action "Drop" or "Reject" at the top of the rule list, with **only the placeholder** as the source. Use this rule only for blocking.

Then `add_to_rule` blocks a device (rule "HA Blocked Devices", object "Kids Tablet"), and `remove_from_rule` unblocks it again.

- **Never remove the placeholder.** It is the reason the last real device can be unblocked again. Without it, that device would be the last source object, and the action rejects removing it, because the rule would otherwise apply to everyone and block everything.
- **Directly connected networks only.** The firewall only sees the MAC address of devices in networks it is directly attached to. Behind another router, everything arrives with that router's MAC.

**Examples**

```yaml
# block the kids tablet at 9 pm
triggers:
  - trigger: time
    at: "21:00:00"
actions:
  - action: sophos_firewall.block_device
    data:
      config_entry_id: 0123456789abcdef0123456789abcdef  # the entry's ID
      host_group: HA Blocked Devices
      ip_address: 192.0.2.50
      host_name: Kids Tablet
```

```yaml
# block a site
action: sophos_firewall.block_url
data:
  config_entry_id: 0123456789abcdef0123456789abcdef
  url_group: HA Blocked Sites
  url: example.com
```

```yaml
# let the Shelly reach the internet for a firmware update
action: sophos_firewall.add_to_rule
data:
  config_entry_id: 0123456789abcdef0123456789abcdef
  rule: IoT Internet
  network: Shelly Plug
```

You select the entry ID in the action editor with the "Firewall" field. A device on DHCP needs a fixed address (static mapping); otherwise the rule blocks the wrong device after an address change.

**Blueprints for blocking by MAC**

Two ready-made automations build on this setup. Import one with its button, then pick the firewall, the blocking rule's switch and the device's MAC host. They need "Allow changes" and "MAC hosts".

| Blueprint | What it does | Import |
|---|---|---|
| [Block a device on a schedule](blueprints/automation/sophos_firewall/block_device_schedule.yaml) | ⚗️ Blocks from a start time until an end time on chosen weekdays, also across midnight (e.g. 21:00 to 07:00). Outside the chosen days' windows the start and end times change nothing; a Home Assistant start, the firewall coming back, or a manual run set the scheduled state (unblocked, unless an overnight block from the day before is still running). | [![Import blueprint](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fjohnnyh1975%2Fha_sophos_fw%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fsophos_firewall%2Fblock_device_schedule.yaml) |
| [Block a device with a switch](blueprints/automation/sophos_firewall/block_device_switch.yaml) | ⚗️ A toggle helper blocks the device while it is on. Put it on a dashboard, and anyone in the household can block a device without the Sophos web interface. | [![Import blueprint](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fjohnnyh1975%2Fha_sophos_fw%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fsophos_firewall%2Fblock_device_switch.yaml) |

- **Catching up:** when Home Assistant starts, and when the firewall is reachable again after an outage (30 seconds after its rule switch is back), both set the state that should apply right now. A device stays blocked or unblocked as the schedule or the helper says, even if Home Assistant or the firewall was down at the switching time, as after a power cut.
- **One rule per blueprint:** when a blueprint unblocks, it takes the device out of its rule, even if something else put it there. If you use both for the same device, give each its own blocking rule, e.g. "HA Blocked by schedule" and "HA Blocked by switch", both with the placeholder as their source.
- **Not instant:** a write to the firewall takes 10 to 60 seconds.
- **⚗️ Untested:** both blueprints are tested against the test fakes, not yet on a real firewall.

---

## How and when data is updated

The integration polls (*local polling*); the firewall reports nothing on its own. Each data source belongs to a tier:

| Tier | Default | XML API | SNMP |
|---|---|---|---|
| Realtime | 30 s | Interfaces | System statistics, CPU, services, interface traffic, link state |
| Fast | 2 min | — | IPsec VPN, high availability, access points, PoE |
| Operative | 10 min | Firewall rules, wireless networks | Hardware health |
| Static | 30 min | DHCP, web filter, backup, MAC hosts, admin settings (hostname) | Licenses, device info (model, firmware, versions) |

- **The XML API is slow.** The firewall answers XML requests one after the other and takes about 5 to 10 seconds per request. Measured on an SFVH: interfaces 4.6 s, admin settings 10.5 s. The integration therefore only ever sends one request at a time; each has up to 20 seconds.
- **Writing takes longer.** The firewall only answers once it has applied a change; that can take 10 to 60 seconds. A write request therefore has up to 60 seconds. If the answer still comes too late, the integration reads back up to six times, 5 seconds apart, and only reports an error if the change did not arrive.
- **At startup,** setup only waits for the admin settings, about 10 seconds. The remaining XML data follows in the background; after about another 25 seconds, all of it is there (measured on an SFVH). Until then, those entities show "Unavailable".
- **SNMP** is fast (usually under one second per run, the first about 2 seconds) and also starts in the background.
- **A switch action** first reads the whole rule or policy, changes only the one value and writes the whole object back; the API requires this. Then the list is read again immediately, regardless of its tier. Because each XML request takes 5 to 10 seconds and a switch action needs three of them (read, write, re-read), it takes roughly 15 to 30 seconds (estimated from the measured read times); the switch shows the new state as soon as the firewall has confirmed the change.
- **If a data source fails,** only the entities of that source become "Unavailable". No substitute values such as 0 are shown. The integration logs the failure once and the recovery once as well.
- **Traffic rates** are calculated from two consecutive counter readings and the actual time measured between them. After a Home Assistant restart, the first rate is therefore only available after the second run. After a firewall restart, one measurement is skipped instead of showing a false spike.

---

## Use cases

- **Detect internet outages:** notification when the WAN interface loses its connection.
- **Keep an eye on bandwidth:** download and upload on the WAN port in the dashboard or in long-term statistics.
- **Don't miss licenses:** notice when a license module expires or is no longer valid.
- **Scheduled rules:** allow guest internet only during the day, tighten the children's web filter in the evening (write access needed).
- **Parental control:** block a child's tablet at bedtime, or with a switch on the dashboard (blueprints, write access needed).
- **Firewall health:** warning on high CPU load, a full disk or a stopped service.

---

## Examples

The entity IDs apply to a firewall with the hostname "MyFirewall"; adjust them to yours.

**Notification on WAN outage:**

```yaml
triggers:
  - trigger: state
    entity_id: binary_sensor.myfirewall_iface_portb
    to: "off"
    for: "00:01:00"
actions:
  - action: notify.notify
    data:
      message: "The firewall's internet connection is down."
```

**Report when a license becomes invalid:**

The summary sensor counts the valid licenses. If the number drops, a module has expired or become invalid. (The `problem` attribute is not suitable for this, because it also contains modules that were never licensed.)

```yaml
triggers:
  - trigger: state
    entity_id: sensor.myfirewall_sensor_licenses_summary
conditions:
  - condition: template
    value_template: >
      {{ trigger.from_state.state | is_number
         and trigger.to_state.state | is_number
         and trigger.to_state.state | int < trigger.from_state.state | int }}
actions:
  - action: notify.notify
    data:
      message: >
        Sophos: only {{ trigger.to_state.state }} of
        {{ state_attr(trigger.entity_id, 'total') }} licenses still valid.
```

**Warning on sustained high CPU load:**

```yaml
triggers:
  - trigger: numeric_state
    entity_id: sensor.myfirewall_sensor_cpu_usage
    above: 90
    for: "00:10:00"
actions:
  - action: notify.notify
    data:
      message: "Firewall CPU above 90 % for 10 minutes."
```

**Show services that are not running (template):**

```yaml
{{ state_attr('sensor.myfirewall_sensor_services_summary', 'stopped') | join(', ') }}
```

**Switch a firewall rule on a schedule** (write access needed):

```yaml
triggers:
  - trigger: time
    at: "22:00:00"
actions:
  - action: switch.turn_off
    target:
      entity_id: switch.myfirewall_switch_fwrule_guest_access_internet
```

**IP address for a MAC from the static DHCP leases (template):**

```yaml
{{ state_attr('sensor.myfirewall_dhcp_leases_main_dhcp', 'leases')
   | selectattr('MACAddress', 'eq', 'aa:bb:cc:dd:ee:ff')
   | map(attribute='IPAddress') | first }}
```

Further reading: [Top 25 blocked connections as a dashboard](docs/top25_blocked_connections.md), via syslog and entirely without this integration.

---

## Known limitations

- **XML API speed:** Each XML request costs the firewall 5 to 10 seconds, and it handles them one after the other. The XML intervals are therefore deliberately long, and after startup it takes about 35 seconds until all data is there.
- **SNMPv3 encryption errors look like a timeout:** the firewall does not answer a request it cannot decrypt, so a wrong encryption password or algorithm can't be told apart from an unreachable agent (see [Troubleshooting](#troubleshooting)). A host without an SNMP agent is also only reported after the timeout (about 10 seconds).
- **Switching an existing install to SNMPv3:** installs from before 1.4 stay on SNMPv2c. To switch, create the SNMPv3 user on the firewall, then choose *Configure → SNMP → SNMPv3*.
- **No utilization as a percentage of the line:** The integration only shows traffic in Mbit/s. The port speed is in the `speed` attribute on the interface; the SFVH reports 0 there.
- **"Last boot" after 497 days:** The firewall's uptime counter is a 32-bit value and overflows after about 497 days. "Last boot" then jumps forward as if the firewall had restarted.
- **Web category version:** SFOS 22 sometimes does not report it ("not available"). The entity is then not created, or removed after three queries without a value.
- **Interface link without SNMP:** The XML API only reports whether a port is enabled; the real link state is only available over SNMP. Without SNMP, an enabled port without a cable therefore shows "Connected" (attribute `link_source: switch`). With SNMP but an agent that does not answer, the sensor shows "Unknown" instead of reporting the on/off state as the link. If SNMP finds no matching entry for an interface (different name), the sensor shows the on/off state (`link_source: switch`).
- **Untested parts (⚗️):** Wireless networks, access points, PoE and switching IPsec connections are built from Sophos documentation, the MIB and the Sophos SDK, but not checked on a real firewall. Unconfirmed in particular: whether the connection name in the SNMP tunnel table exactly matches the name in the XML API (otherwise switching fails with an error message), and what a firewall without wireless answers to the wireless network query.
- **Actions for IPv4 devices only:** `block_device` takes IPv4 addresses and IPv4 groups. The maximum number of domains per URL group is documented inconsistently (128 or 10,000); the action reports a full group as an error.
- **No on-demand backup:** The XML API documents no way to trigger a backup immediately. The button in earlier versions did this by writing the backup schedule back incompletely, and has been removed since 1.2.0.
- **IPv6 DHCP servers** are not read (a separate object type in the API).
- **Backup frequency:** The values Never/Daily/Weekly/Monthly are taken from the Sophos API documentation; none has been checked on a real firewall yet. Any other value shows "Unknown" and a one-time warning in the log; please report it then.
- **Hardware sensors** (temperatures, fans, power supplies) are not tested on real XGS hardware.
- **Traffic counters** start at 0 after a firewall restart. Home Assistant recognizes this as a counter reset; the long-term statistics stay correct.
- **Briefly missing interfaces:** If an interface is briefly missing when the firewall starts, its traffic entities are kept; they are only removed after three SNMP queries without the interface. The interface sensor (XML), on the other hand, is removed as soon as a successful query no longer contains the interface.
- **One device per entry:** Each firewall is its own integration entry; a high-availability pair appears as one device (the node that is queried).
- **Logo** in the integration list only from Home Assistant 2026.3 on.

---

## Troubleshooting

**Repair notice "API access denied" (status 532/534 or HTTP 403)**
The API is off, or the Home Assistant IP is missing under *Backup & firmware → API → Allowed IP address*. After the fix, the notice disappears by itself on the next attempt.

**Repair notice "SNMP agent not answering"**
Appears when the agent has not answered for over 10 minutes since the integration started. Check: agent enabled, Home Assistant IP as authorized host (SNMPv2c only), SNMP allowed for the zone under *Device access*, and the credentials: the SNMPv2c community name, or the SNMPv3 encryption password and algorithm. The firewall ignores a wrong community or an SNMPv3 request it cannot decrypt without an error message; this looks like a timeout. If you don't use SNMP, turn it off in the options.

**"The firewall rejected the SNMPv3 user"**
The user name, the authentication password or the authentication algorithm does not match the SNMPv3 user on the firewall.

**"Password rejected" / re-authentication**
Home Assistant asks for the new password in the *Re-authenticate* dialog. The XML queries pause until then; SNMP keeps running.

**"Home Assistant does not trust the firewall's certificate"**
"Verify TLS certificate" is on, and the firewall presents a certificate Home Assistant does not trust, such as its own self-signed one. Turn the option off, or give the firewall a certificate from a CA that Home Assistant trusts.

**Setup fails with "Cannot reach the firewall"**
Check host, port (usually 4444) and HTTPS under *Administration → Device access* for the Home Assistant zone, and submit the dialog again. If the integration is already set up and the firewall is unreachable when Home Assistant starts, Home Assistant keeps retrying by itself.

**Entities "Unavailable" right after startup**
Normal for about 35 seconds, see [How and when data is updated](#how-and-when-data-is-updated).

**A group of entities stays "Unavailable"**
The related query fails; the cause is logged once (`fetching … failed`). Often the API administrator lacks read permission for this area.

**Temperature and fan sensors are missing**
Normal on the virtual appliance; these values do not exist there.

**After the update: "The unit of … has changed" notice for services/licenses**
The two sensors no longer have a pseudo unit (see [release notes](release-notes/v1.1.0.md)). Confirm with one click under *Developer tools → Statistics*; until then, their long-term statistics pause.

**Debug log and diagnostics**
1. In `configuration.yaml`:
   ```yaml
   logger:
     logs:
       custom_components.sophos_firewall: debug
   ```
   Restart Home Assistant. For each XML request, the debug log contains the wait time and the firewall's response time, as well as the duration of the setup.
2. Diagnostics: *Settings → Devices & services → Sophos Firewall → ⋮ → Download diagnostics*. Password, username, community, the SNMPv3 user and passwords, host, the firewall's hostname and serial number are redacted; of the static DHCP leases, only the count and the field names are included. Names of rules, policies, DHCP servers and interfaces stay, because a report needs them: check the file before posting it, in case a name gives away more than you want to share.
3. Attach both to an [issue](https://github.com/johnnyh1975/ha_sophos_fw/issues).

---

## Removal

1. *Settings → Devices & services → Sophos Firewall → ⋮ → Delete*. This removes the device, the entities and the integration's repair notices.
2. If installed via HACS: remove the integration in HACS. Manually: delete the `config/custom_components/sophos_firewall` folder.
3. Restart Home Assistant.
4. Optionally on the firewall: remove the API administrator, the entry under *Backup & firmware → API* and the SNMP community for Home Assistant.

---

## Technical details

- **Two coordinators:** one for the XML API, one for SNMP. If SNMP fails, the XML entities stay available, and vice versa.
- **XML API:** a dedicated HTTP session whose connections are never reused, because SFOS hangs on reused keep-alive connections. In addition, at most one request at a time, see above.
- **SNMP:** pysnmp 7.x over asyncio, the library Home Assistant's own SNMP integration uses (until 1.3: puresnmp, which cannot authenticate with SHA-2 and so cannot do SNMPv3 with SFOS). Creating the SNMP engine loads modules, so it happens once at startup in the import executor and never in the event loop; one engine per firewall, closed on unload. Tables are read column by column with GETBULK, with a time budget per query.
- **Values:** Sophos's own MIB (`1.3.6.1.4.1.2604.5.1`) plus standard MIBs for CPU (HOST-RESOURCES-MIB) and interfaces (IF-MIB, 64-bit counters).
- **unique_id:** `{Config-Entry-ID}_{Objekt}`, independent of host and IP. Up to 1.0.x it was `{Host}_{Port}_{Objekt}`; the update migrates automatically.
- **Tests:** over 350 tests with the Home Assistant test framework, a real UDP SNMP agent and a simulated XML API. At least 95 % coverage in every module, `mypy --strict`; both checked in CI.

---

## Changes

All versions with details: [Releases](https://github.com/johnnyh1975/ha_sophos_fw/releases) and [`release-notes/`](release-notes/).

What to do or check when you update: [upgrade notes](docs/UPGRADING.md).

**1.4.0b2** (beta), the main points; details in the [release notes](release-notes/v1.4.0b2.md):
- Only Home Assistant administrators can change the firewall; automations still can.
- Setup in two steps: the connection, then a menu for SNMPv3, SNMPv2c or no SNMP. Write access and polling are set under *Configure*; new entries are named after the firewall's hostname.
- ⚗️ Blueprints to block a device on a schedule or with a switch.

**1.4.0b1** (beta), the main points; details in the [release notes](release-notes/v1.4.0b1.md):
- New: SNMPv3 (SHA256, SHA512 or MD5; AES, DES or none). Existing setups stay on SNMPv2c until you switch under *Configure*.
- Needs Home Assistant 2025.8 or newer; the SNMP library is now pysnmp 7.x, as in Home Assistant's own SNMP integration.
- Diagnostics also hide the firewall's host name.

**1.3.0**, the main points; details in the [release notes](release-notes/v1.3.0.md):
- New: MAC host objects as devices of their own, linked to the devices of other integrations with the same MAC; actions "Add to rule" / "Remove from rule" for a rule's source networks, e.g. to block a device by its MAC.
- Writes get up to 60 seconds; if the answer comes too late, the integration reads back before reporting an error.
- The UI is available in English, German, Spanish, French, Italian, Dutch, Polish and Portuguese; the README is now in English.

**1.2.1**, details in the [release notes](release-notes/v1.2.1.md):
- Switches report back as soon as the firewall has confirmed the write; the re-read follows in the background. Switching from the Apple Watch previously ran into its time limit (#40).
- The HACS package no longer contains Python bytecode (`__pycache__`), only the repository's files.

**1.2.0**, the main points; details in the [release notes](release-notes/v1.2.0.md):
- New: real link state of the interfaces (SNMP), actions "Block site" and "Block device", untested ⚗️: switching wireless networks, access points, PoE, switching IPsec connections.
- Fixed: static DHCP leases (#29) and lease duration; rule and web filter switches write the whole object back, as the API requires.
- Removed: the backup button (no documented way to trigger a backup; it could change the schedule).

**1.1.0**, the main points. The [release notes](release-notes/v1.1.0.md) contain the full list of changes that can affect existing automations.
- New: CPU usage, traffic per interface, each service and each license individually, repair notices.
- SNMP failures show "Unavailable" instead of made-up zero values.
- "Uptime" is now "Last boot" (timestamp); the web filter shows translated states ("Zulassen/Verweigern" in German) instead of "Allow/Deny"; services and licenses without a pseudo unit.
- Setup in about 10 instead of 34 seconds; timeouts at startup fixed.
- Stable entity IDs even after a change of host or IP; settings in the options; minimum version Home Assistant 2025.5.

---

## License

MIT. Use at your own risk: with write access, Home Assistant changes the firewall's running configuration.
