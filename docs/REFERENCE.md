[Sophos Firewall](../README.md) › Reference

# Sophos Firewall – reference

Everything to look up: options, entities, actions, how often data is read,
what diagnostics contain, and the limitations. How to set things up is in the
[user guide](USER_GUIDE.md).

⚗️ marks what is built from Sophos documentation, the MIB or the Sophos SDK
but not yet checked on a real firewall. Entities of such parts are only
created when the firewall delivers data.

## Contents

- [What the integration reads](#what-the-integration-reads)
- [Options](#options)
- [Entities](#entities)
- [Actions](#actions)
- [Parental control](#parental-control)
- [Logbook and the change event](#logbook-and-the-change-event)
- [How and when data is updated](#how-and-when-data-is-updated)
- [Network ports](#network-ports)
- [Diagnostics](#diagnostics)
- [Known limitations](#known-limitations)
- [Firewall APIs used](#firewall-apis-used)
- [Technical details](#technical-details)

---

## What the integration reads

| Area | Source | What you get |
|---|---|---|
| Interfaces | XML + SNMP | Link state of each port (with SNMP), on/off, zone, IP assignment, MTU |
| Traffic | SNMP | Received/sent in Mbit/s per interface, data transferred |
| System | SNMP | CPU (total and per core), RAM, disk, swap, last boot |
| Services | SNMP | Summary sensor with the number of running services, optionally each of the 21 services individually |
| Licenses | SNMP | Summary sensor with the number of valid licenses and the earliest expiry date, optionally each license individually |
| IPsec VPN | SNMP | Connection status of each IPsec connection; with *Allow changes*, enable/disable ⚗️ |
| High availability | SNMP | Cluster active, role of this node and of the peer |
| Hardware | SNMP | CPU/NPU temperature, fans, power supplies (XGS hardware only) |
| Counters | SNMP | HTTP, SMTP, IMAP, POP3, FTP connections, captive portal users |
| DHCP | XML | Status of each DHCP server with its static leases |
| Web filter | XML | Default action (Allow/Deny) |
| Firewall rules | XML | Active/inactive state of each rule, switchable with *Allow changes* |
| Backup | XML | Backup frequency; with *Allow changes*, a button that starts a backup |
| Wireless | XML + SNMP | Wireless networks on/off ⚗️, access points connected and number of clients ⚗️ |
| PoE | SNMP | Power per PoE port ⚗️ |
| MAC hosts | XML | Each MAC host object of the firewall as its own device, linked to the device of another integration with the same MAC (e.g. UniFi, Shelly) |
| Port forwards | XML | Which servers and services the NAT rules forward to, on a device "Ports"; with *Allow changes* a switch per server |
| Actions | XML | Block/unblock site (URL group), block/unblock device (IP host group), add/remove host objects to/from rules, create a MAC host, with *Allow changes* |
| Parental control | XML | An *Internet access* switch per chosen MAC list or MAC host, managing one block rule, with *Allow changes* |
| Logbook | — | An entry for each change by a switch or an action that the firewall confirmed, naming who or what asked for it (event `sophos_firewall_change`) |
| Failed admin sign-ins | Syslog | An event when somebody fails to sign in repeatedly, the address it came from, and whether syslog arrives; off by default ⚗️ |
| NetFlow reception | NetFlow | Whether the firewall's NetFlow arrives; the connections are not evaluated yet; off by default ⚗️ |
| Repairs | — | Notices under *Settings → Repairs* when the firewall denies API access, the stored login has far more rights than needed, the account may not read some areas, something no longer works after a firmware update, the setup left something on the firewall, a port forward could not be closed when its time was up, a deleted or disabled integration left a port forward open or a child blocked, SNMP does not answer (with its own text for SNMPv3), syslog or NetFlow does not arrive or its port can't be opened, NetFlow servers are missing after a change, the certificate changed, a license runs out (with SNMP), or the parental-control rule can't block as the switches show |

Without SNMP, the XML features remain: interfaces (on/off only), firewall
rules, DHCP, web filter, backup, wireless networks, MAC hosts and the actions.

---

## Options

*Settings → Devices & services → Sophos Firewall → Configure* opens a menu
with seven pages and *Save and close*, which saves all changes at once. It
names the pages with unsaved changes. Creating a block rule or a MAC list saves and
closes by itself.
Pictures and what to choose:
[user guide](USER_GUIDE.md#4-tailor-it-in-the-options).

| Page | What it sets |
|---|---|
| Allow changes | Off by default. Creates switches for firewall rules, web filter policies, wireless networks, IPsec connections and port forwards, and enables the [actions](#actions). Without it, read-only sensors show the rules and wireless networks. Only administrators, the users under *Also allowed for* and automations can use them. |
| Protected port forwards | On the *Allow changes* page, section *Protect servers*, only with the "Port forwards" source; none by default. Servers whose port forwards get no switch, so no tap, scene or automation closes them by accident: typically Home Assistant's own remote access, or a reverse proxy in front of it. Offers the servers of the last read of the NAT rules, and keeps a protected server whose rules are gone. A server added later isn't protected until it is ticked. The guard prevents accidents, not deliberate closing on the firewall. Redacted in diagnostics. |
| Also allowed for | On the *Allow changes* page, section *Who can switch?*; nobody by default. Users without admin rights who may use the switches and actions too, per firewall. Lists active users that are not admins or system users; missing when there are none. Deactivated or deleted users are refused even if still stored, and drop out the next time the page is saved. Redacted in diagnostics. |
| Parental control | Always in the menu; without *Allow changes* the page only says to turn that on. *Block rule*: the firewall rule the integration manages; empty = off. *Internet access switches*: the MAC lists and MAC hosts that get a switch; a MAC host also in a chosen list is refused. Rules and MAC hosts are read from the firewall when the page opens and again when it is saved. Saving is refused while a change would leave a chosen MAC host or list blocked in the old rule (allow it first), or would drop one that is allowed only for a while (end that first). In the section *Pause and select*: *Pause length* (minutes, default 60): how long the pause button blocks. *Select per child* (off): adds a select per child. Picking a rule turns the "Firewall rules" and "MAC hosts" sources on. With *Allow changes* saved, the page is a menu that can also create the block rule and a child's MAC list on the firewall ([creating](#parental-control)); without a rule it starts with that. Rule and devices are redacted in diagnostics. [User guide](USER_GUIDE.md#parental-control). |
| Data and intervals | The data sources and the polling intervals below. |
| SNMP | SNMPv3, SNMPv2c or without SNMP, and the credentials of that version. Empty password fields keep the stored passwords; changed settings are tested before saving. *Without SNMP* keeps the credentials stored. |
| Syslog | *Set up, also on the firewall* asks once for an administrator, then for UDP or TLS, then for the port (the usual one is filled in) and Home Assistant's address, shows a preview and adds the server; the account stays as it is. *Turn off, also on the firewall*: only if Home Assistant added the server; asks once for an administrator, removes that server and its certificate authority, and stops receiving. Before either, it asks to save changes of other pages. On a Home Assistant that can't open these pages from the options, a page names the way. *Only in Home Assistant*: off by default. *Transport*: UDP (default) or TLS. *Port*: 5140 by default. *Firewall's sender address*, in the section *Firewall sends from another address*: only if the firewall sends from another address than the one set up; a host name is looked up at each start. The port is tried before the page accepts it. With TLS, more pages make a certificate for Home Assistant's address, or take your own, and show what to import on the firewall. *Replace the certificate*: only with your own certificate; takes new files from the same authority, and nothing changes on the firewall. Turning it off here removes the two entities and leaves the syslog server on the firewall. [User guide](USER_GUIDE.md#syslog). |
| NetFlow | The same ways as for syslog. Off by default. *Port*: 2055 by default, not the one of syslog. *Firewall's sender address*: as for syslog. The port is tried before the page accepts it. Turning it off here removes the sensor and leaves the NetFlow server on the firewall. [User guide](USER_GUIDE.md#netflow). |
| Check the connection | Tests the login, the rights of the account, SNMP and the API version, and says what to do. Reads only. |

### Data sources

**Applies to:** the sources marked (SNMP) only with SNMP. They appear only
with SNMP on; what is stored for them stays while SNMP is off.

| Option | Default | Meaning |
|---|---|---|
| **Network**: Interfaces | on | On/off and (with SNMP) link state of the interfaces; also decides for which interfaces the traffic rates are enabled by default |
| Interface traffic (SNMP) | on | Rates and data volumes per interface |
| DHCP servers | on | Status and static leases |
| PoE power (SNMP) | on | Power per PoE port ⚗️ |
| **Rules and web filter**: Firewall rules | on | Active/inactive state of each rule |
| Web filter policies | on | Default action of each policy |
| MAC hosts | off | each MAC host object as its own device; one more XML request per run |
| Port forwards | off | the servers and services the NAT rules forward to, on a device "Ports"; with *Allow changes* a switch per server; one more XML request per run. To protect a server before its switch appears, save with this on and *Allow changes* off, then tick the server under *Protected port forwards* |
| **VPN and wireless**: IPsec VPN connections (SNMP) | on | one sensor per IPsec connection |
| Wireless networks | off | On/off of the wireless networks; one more XML request per run ⚗️ |
| Access points (SNMP) | on | Connection and clients of the Sophos access points ⚗️ |
| **System**: System statistics (SNMP) | on | CPU, RAM, disk, swap, last boot, counters, captive portal users |
| Services (SNMP) | on | Status of the 21 services |
| Hardware health (SNMP) | on | Temperatures, fans, power supplies; stops by itself on virtual appliances (after three queries without hardware values) |
| High-availability cluster (SNMP) | off | only useful with a high-availability pair |
| Subscriptions (SNMP) | on | Status and expiry date of the license modules |
| Backup schedule | off | Backup frequency |

If you turn off a data source or SNMP as a whole, the related entities
disappear; if you turn it back on, they are created again. If SNMP is only
temporarily unavailable at startup, the entities are kept.

### Polling intervals

In seconds. Each source has a fixed interval; the label names the sources it
covers. A value outside the range is refused with the allowed range, and
nothing is saved until all four are in range.

| Interval for | Default | Range |
|---|---|---|
| Interfaces, traffic, statistics, services | 30 s | 10–300 s; the base interval, the others are checked on its runs |
| VPN, high availability, access points, PoE | 120 s | 60–600 s |
| Firewall rules, port forwards, wireless networks, hardware health | 600 s | 60–3600 s; a switch toggled in Home Assistant is re-read at once |
| DHCP, web filter, backup, MAC hosts, subscriptions | 1800 s | 300–86400 s; hostname, model and firmware are also read at this interval |

---

## Entities

Entity IDs start with the firewall's hostname, here `myfirewall` for the
firewall "MyFirewall". A suffix such as `porta` stands for the object in
question. The names in the tables are the English display names.

**Default:** *on* = enabled, *off* = disabled when first created; can be
enabled with one click under *Entities*. This only applies to newly created
entities; existing ones keep their state. **Diagnostic** or
**Configuration** = category on the device page.

### From the XML API

| Entity (example ID) | Name | Default | Note |
|---|---|---|---|
| `binary_sensor.myfirewall_iface_porta` | Interface PortA | on | Connected/Disconnected: with SNMP the real link state (IF-MIB `ifOperStatus`), without SNMP only whether the port is enabled; a disabled port is always "Disconnected". Attributes `zone`, `ipv4_assignment`, `speed`, `mtu`, `enabled`, `link_source` (`snmp`/`switch`), `oper_status` |
| `binary_sensor.myfirewall_fwrule_<rule>` | Rule … | off, Diagnostic | only without *Allow changes*; attributes `action`, `policy_type`, `ip_family` |
| `switch.myfirewall_switch_fwrule_<rule>` | Rule … | on, Configuration | only with *Allow changes* |
| `switch.myfirewall_switch_webfilter_<policy>` | Web filter … | on, Configuration | only with *Allow changes*; on = Allow |
| `sensor.myfirewall_dhcp_leases_<server>` | DHCP leases … | on | Active/Inactive; attributes `server_name`, `interface`, `default_lease_time` and `max_lease_time` (minutes), `lease_count`, `leases` (each with `HostName`, `MACAddress`, `IPAddress`) |
| `button.myfirewall_backup_now` | Backup now | on, Configuration | only with *Allow changes*, and for an account Home Assistant created only with that function; makes the firewall back up once, with its stored backup settings |
| `sensor.myfirewall_sensor_web_filter_default_action` | Web filter default action | on | Allow/Deny, from the policy with "default" in its name, otherwise from the first one |
| `binary_sensor.ports_<server>_<service>` | <server> · <service> | on | only with the "Port forwards" source, on the "Ports" device; see [port forwards](#port-forwards). Installs from before 1.6.0 keep `port_forwards_…` |
| `sensor.ports_open` | Open | on | only with the "Port forwards" source; number of server–service pairs open now, the list in the attribute `open` |
| `switch.ports_<server>` | <server> | on, Configuration | only with the "Port forwards" source and *Allow changes*, not for a protected server; see [port forwards](#port-forwards) |
| `select.ports_<server>_access` | <server> access | on, Configuration | ⚗️ as the switch: closed, open, or open for 30 minutes, 1, 4 or 24 hours |
| `sensor.ports_<server>_closes_at` | <server> closes | on, Diagnostic | as the switch: when a timed opening ends; *Unknown* without a timer or while closed, since a time sensor in Home Assistant has no other way to show "none" |
| `event.myfirewall_failed_admin_logins` | Failed admin sign-ins | on | ⚗️ only with *Syslog*; event type `failed` after three failed sign-ins from one address within five minutes, then a pause of 15 minutes for that address. Attributes `source_address`, `attempts`, `service`; address and service are empty if the line repeats a field, because the name typed at the sign-in can forge them |
| `sensor.myfirewall_last_failed_admin_login` | Last failed admin sign-in from | on | ⚗️ only with *Syslog*; the address of the latest event above, kept over a restart; *unknown* until the first event and when that address is in doubt |
| `binary_sensor.myfirewall_syslog_reception` | Syslog reception | on, Diagnostic | ⚗️ only with *Syslog*; whether lines arrive, *unknown* until the first line or the first hour without one |
| `binary_sensor.myfirewall_netflow_reception` | NetFlow reception | on, Diagnostic | ⚗️ only with *NetFlow*; whether NetFlow arrives, *unknown* until the first packet or the first hour without one |
| `sensor.myfirewall_sensor_backup_frequency` | Backup frequency | off, Diagnostic | Never/Daily/Weekly/Monthly; only with the "Backup schedule" source |
| `sensor.<host>_mac_address` | MAC address | on, Diagnostic | only with the "MAC hosts" source; on the MAC host's device (e.g. `sensor.kids_tablet_mac_address`). Attributes `sophos_name`, `description`, `mac_addresses`, `mac_lists` (the MAC lists with this address) and, with a [parental-control](#parental-control) rule, `blocked_by` (its sources with this address: the MAC host itself or a list; empty while the rule is off, `null` while the rule is not known) |
| `sensor.<host>_mac_addresses` | MAC addresses | on, Diagnostic | as above, for a MAC list; state = number of addresses; without `mac_lists` and `blocked_by` |
| `switch.<host>_internet_access` | Internet access | on | only with *Allow changes* and a [parental-control](#parental-control) rule, for each chosen MAC list or MAC host, on its device; on = allowed, off = the object is a source of the block rule. Attribute `until`, and for a MAC list `members`: its devices by their Home Assistant names, unknown ones by address (not recorded in the history) |
| `button.<host>_pause_internet` | Pause internet | on | beside each *Internet access* switch; blocks for the pause length, then allows again |
| `select.<host>_internet` | Internet | on | only with *Select per child*; allowed, blocked, blocked for 30 min / 1 h / 2 h, allowed for 30 min / 1 h; mirrors the switch |
| `sensor.myfirewall_parental_blocked` | Internet blocked | on | only with a [parental-control](#parental-control) rule; number of chosen MAC lists and hosts in the block rule while it is on; attribute `blocked` with their device names |
| `binary_sensor.myfirewall_wlan_wlnet1` | Wireless … | on | ⚗️ only without *Allow changes* and with the "Wireless networks" source; attributes `ssid`, `interface` |
| `switch.myfirewall_switch_wlan_wlnet1` | Wireless … | on, Configuration | ⚗️ only with *Allow changes* and the "Wireless networks" source; e.g. guest wireless on/off |

### MAC hosts as devices

**Applies to:** with the "MAC hosts" source.

Each MAC host object of the firewall becomes its own device under the
firewall, named like the object.

- **Linking:** A host with exactly one MAC carries it as a connection. From
  Home Assistant 2026.8 on, it stays its own device and appears under "Linked
  devices" on the device of another integration with the same MAC (e.g.
  UniFi, Shelly, ESPHome), and vice versa. Before 2026.8, Home Assistant
  merges both into one device.
- **MAC lists** stand for several devices and therefore get no connection.
- **Without address:** A MAC host without an address gets no device.
- **Cleanup:** If a host disappears from the firewall, the integration removes
  its device. If you turn the source off, all MAC host devices disappear.

### Port forwards

**Applies to:** with the "Port forwards" source.

The integration reads the firewall's NAT rules and shows each server and
service they forward to. They sit on a device "Ports"
under the firewall.

- **One sensor per server and service** (e.g. `Ports NPM · HTTPS`).
  It is *on* while at least one enabled forward or loopback rule translates
  the service to the server. SFOS creates a loopback rule for each forward,
  and it also forwards traffic from outside: with the forward off, the server
  stayed reachable through the loopback rule (field test, #67). Attributes:
  `server`, `service`, `translated_services`, `inbound_interfaces`,
  `ip_family`, and `rules` with each rule's name, kind and on/off state.
- **What counts:** a rule with a translated destination is a forward, or a
  loopback rule if the source is translated too. Source-NAT rules and rules
  linked to a firewall rule (source NAT only) expose nothing.
- **Unknown:** if the firewall sends no status for a rule, or one the
  integration doesn't know, and no other rule keeps the forward open, it shows
  `unknown` instead of closed. *Open* is then `unknown` too; its attribute
  `open` still lists the forwards known to be open.
- **Open:** the number of server–service pairs open now, the list in the
  attribute `open`.
- **One switch per server** (with *Allow changes*, e.g. `Ports NPM`), all its
  services together. The switch and its timer were tested on a real firewall
  (XGS, SFOS 22.0.3,
  [#67](https://github.com/johnnyh1975/ha_sophos_fw/issues/67)): closing,
  opening for a while, a restart in between, and closing on the firewall
  itself. A connection that is open when the switch closes is cut too.
  - *Off* disables every forward and loopback rule that translates to the
    server, the forwards first. Reflexive rules (outbound source NAT) stay as
    they are. Turning off the forward alone isn't enough: its loopback rule
    kept the server reachable from outside (#67).
  - *On* enables the rules Home Assistant disabled, listed in the attribute
    `closed_by_home_assistant`, so a rule that was off on purpose stays off.
    A rule drops out of that list once it is on again, gone, or points to
    another server. With nothing in the list, *On* enables every forward and
    loopback rule of a closed server, and changes nothing on an open one.
    After a write that only partly went through, the list holds what really
    changed. The list survives a restart.
  - When *On* enables a loopback rule, a forward of the same server that is
    off comes along, if it opens nothing the loopback rules being enabled
    don't: the same original destination and source networks, translated
    service and IP family, its inbound interfaces among theirs if they name
    any, and all its services among theirs (a loopback rule for any service
    covers every forward). A loopback rule alone would open the server from outside
    anyway, with the client's address hidden behind the firewall's (#67). A
    forward that doesn't match stays off, and so does one with an unknown
    status. A forward that comes back doesn't bring its loopback rule along:
    that may be off on purpose.
  - Which rules belong to the server is read inside the write itself, not
    taken from the last poll: a rule added, deleted or pointed elsewhere on
    the firewall since then is seen.
  - One write takes up to five rules; a server with more gets several, one
    after the other. Each rule is read back afterwards. Measured on SFOS
    22.0.1 MR-1: one rule 6–9 s, two rules 12–14 s.
  - With the forward and its loopback rule off, a fresh connection from
    outside timed out, and one that was open already ended (XGS, SFOS
    22.0.3, #67).
  - Writing NAT rules needs the same right as firewall rules (*Rules and policies* on
    *Read-write*, measured on SFOS 22.0.1 MR-1).
  - When only some rules could be changed, the error says how many and
    which were not, for example "NPM is only partly closed: 3 of the 4 rules
    are off now".
  - Attributes: `services`, `rules` (name, kind, on/off),
    `closed_by_home_assistant`, `until`.
- **Open for a while:** the select per server opens for 30 minutes, 1, 4 or
  24 hours, and the [`set_port_forward`](#actions) action for any time up to
  7 days. When the time is up, the switch closes the server again. A poll
  that shows the server closed already, for example on the firewall, ends
  the timer: if somebody opens the server again later, the old timer doesn't
  close it. The *Closes* sensor shows when, next to the
  switch on a dashboard; it shows *Unknown* while the server is closed or no
  timer runs. A tap on
  the switch ends the timer.
  - **Home Assistant does the closing, not the firewall.** While Home
    Assistant is off, or can't reach the firewall, the server stays open
    past its time. It closes once Home Assistant runs again and the firewall
    answers: the end time survives a restart, and a close that fails is
    tried again after the next successful poll, then about every five
    minutes. Meanwhile the switch stays on, and a repair notice
    names the server and the firewall's answer.
  - **Deleting or disabling the integration** ends its timers. A repair notice
    then names the rules that stay open. Enabled again within 7 days, it closes
    the server, at once if the time is up.
  - **The switch must stay enabled.** A disabled switch has no timer: the
    server stays open until somebody closes it. The action refuses a server
    whose switch is disabled.
  - An opening that only partly went through, or whose answer never came,
    keeps its timer, so whatever did open is closed on time.
- **Protected port forwards:** a server ticked under *Allow changes* gets no
  switch; its sensors stay.
- **Cleanup:** sensors come and go with the forwards; turning the source off
  removes the device.

### From SNMP

**Applies to:** with SNMP.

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
| `switch.myfirewall_switch_ipsec_1` | IPsec … | on, Configuration | ⚗️ only with *Allow changes*; enable/disable the connection (state from SNMP, switched over the XML API) |
| `binary_sensor.myfirewall_ap_<name>` | Access point … | on | ⚗️ connected to the firewall; attributes `model`, `ip_address`, `clients` |
| `sensor.myfirewall_ap_clients_<name>` | Access point … clients | on | ⚗️ number of connected clients |
| `sensor.myfirewall_poe_<port>` | PoE … | on | ⚗️ W; attributes `enabled`, `limit_w` |
| `binary_sensor.myfirewall_ha_enabled` | High availability · Status | on, Diagnostic | only with the "High-availability cluster" source |
| `sensor.myfirewall_ha_current_state` | High availability · Role (this node) | on | Primary/Auxiliary/Standalone/Ready/Faulty/Not applicable; only with the same source |
| `sensor.myfirewall_ha_peer_state` | High availability · Role (peer) | off, Diagnostic | as above |
| `sensor.myfirewall_sensor_http_hits` | HTTP connections | on | increasing counter |
| `sensor.myfirewall_sensor_smtp_hits` etc. | SMTP, IMAP, POP3, FTP connections | off | increasing counters |
| `sensor.myfirewall_sensor_live_users` | Active captive portal users | on | |
| `sensor.myfirewall_sensor_ips_version` | IPS signature version | off, Diagnostic | |
| `sensor.myfirewall_sensor_webcat_version` | Web category version | off, Diagnostic | omitted if the firewall reports no version |
| `sensor.myfirewall_sensor_cpu_temperature` | CPU temperature | on, Diagnostic | XGS hardware only; likewise the NPU temperature |
| `sensor.myfirewall_sensor_fan_1` | Fan fan 1 | off, Diagnostic | XGS hardware only, rpm |
| `binary_sensor.myfirewall_psu_psu_1` | System · PSU psu 1 | on, Diagnostic | XGS hardware only |

\* **Traffic:** The rates are enabled for the interfaces that the XML API
knows as interfaces, that is the ports such as PortA and PortB. VLANs (e.g.
PortA.30), wireless networks and tunnel interfaces are created disabled.
Internal helper interfaces of the firewall (`lo`, `dummy0`, `ipsec0`, `sit0`,
`ip6tnl0`, `gre0`, `gretap0`, `erspan0`, `ifb0`, `dfq`, `spq` and similar) get
no entities at all. "Received" and "sent" count from the firewall's point of
view: on the WAN port, "received" is your download; on the LAN port, it is
"sent".

Temperature, fan and power supply entities are only created once the firewall
reports values. They do not exist on the virtual appliance.

**Licenses** (with SNMP, the license poll on) also raise repair notices: a
warning when a subscribed or evaluating module expires within 30 days, an
error when the firewall reports a module as expired. One notice per module,
so a subscription dropped on purpose can be ignored on its own. Each
disappears once the firewall reports the module renewed; modules never
licensed raise nothing (status *none*, *not subscribed* or *deactivated*).
⚗️ Untested on hardware with expired trials: a hardware firewall may report
the 30-day trials of modules never bought as *expired* and then show an
error for each. ⚗️ The date format comes from a home license valid until
2999; a real date close to expiry has not been seen on a firewall yet
([#187](https://github.com/johnnyh1975/ha_sophos_fw/pull/187)).

---

## Actions

**Applies to:** with *Allow changes*.

All eight need *Allow changes*, can be called only by an administrator, a
user listed under *Also allowed for*, or an automation, and return `changed` (`true` if something was actually changed).
After each change, the action reads the group or rule from the firewall again
and reports an error if the change did not arrive there. The two MAC host
actions are the exception: they rely on the firewall's confirmation and read
the hosts back only after a timeout. None of the actions creates rules or groups; how to set those up:
[user guide](USER_GUIDE.md#5-block-sites-and-devices). Each takes the
firewall's entry as `config_entry_id`, picked with the "Firewall" field in the
action editor.

| Action | Changes | Takes |
|---|---|---|
| `sophos_firewall.block_url` / `unblock_url` | a domain in a URL group | `url_group`, `url` |
| `sophos_firewall.block_device` / `unblock_device` | an IPv4 device in an IP host group | `host_group`, `ip_address`; `block_device` also `host_name` |
| `sophos_firewall.add_to_rule` / `remove_from_rule` | host objects in a rule's source networks | `rule_entity`, `network_device`: one or more |
| `sophos_firewall.create_mac_host` / `create_mac_host_from_device` | creates a MAC host | `mac` or `device`; `name` |

**`set_internet_access`** ⚗️ is the parental-control action and works
differently: its targets are *Internet access* switches (entities, or areas
and devices that hold them), not `config_entry_id`. `allowed`: true allows,
false blocks; `duration` (optional, 1 minute to 7 days): afterwards the
opposite is written back, as with the pause button. It returns nothing.
From areas and devices only the *Internet access* switches are taken; an
entity named directly that isn't one stops the call before anything is
written, and so does a caller missing the rights for any target (each
entry's *Also allowed for* list). The children of one firewall are written
together, in one change of the block rule, not one after another (⚗️ not
timed on a real firewall yet,
[#268](https://github.com/johnnyh1975/ha_sophos_fw/issues/268)). If the
firewall refuses that write, each child is written once on its own, so only
the one it refuses fails (not after a timeout, a rejected login or a missing
right). If every child fails for the same reason, the error names them all.
If some switches change and
others fail (another firewall, or a write that timed out and whose read-back
shows only some), the error names the ones that changed; they keep their
change and timer. So does a child that had the target already.

**`set_port_forward`** opens or closes the port forwards to one server
([port forwards](#port-forwards)). It takes `config_entry_id`, `port_forward`
(the server, picked by its switch or one of its sensors on the *Ports*
device, not typed), `open`, and optionally `duration` (1 minute to 7 days,
only with `open`: close again afterwards) and `protected`. Opening for a
while was tested on a real firewall (#67); ⚗️ `open: false` and
`protected: true`.
It returns nothing. A server with a switch is changed through the switch, so
its timer and the rules Home Assistant closed stay one. A server on the
*Protected port forwards* list has no switch: only a call with
`protected: true` changes it, always all its forward and loopback rules, and
never for a while. While a server's timer runs and the server isn't closed
yet, it can't be ticked as protected, and neither *Allow changes* nor the
*Port forwards* source can be turned off: its switch, and with it the timer,
would go, and it would stay open. A server closed already, for example on
the firewall, doesn't hold these back. *Remove the integration and its account*
waits for the same. After an opening that failed or got
no answer, the server counts as open until its timer has closed it, even if
its switch shows off. For the same reason *Reconfigure* doesn't take the right
to change rules from Home Assistant's own account meanwhile.

**`block_url` / `unblock_url`.** Built-in URL groups cannot be changed; use
one of your own. According to Sophos, subdomains are included; SFOS does not
accept paths, wildcards (`*.`) or regular expressions. The action strips an
`https://`, a path, `?…` or `#…`. It does not accept domains with an
underscore or umlauts. The maximum number of domains per URL group is
documented inconsistently (128 or 10,000); the action reports a full group as
an error.

**`block_device` / `unblock_device`.** `block_device` adds the device to the
group by its IPv4 address. If an IP host with this address already exists, it
is used; otherwise the action creates one (name "HA" plus the address, e.g.
"HA 192.0.2.50", or `host_name`). The response names the host used (`host`).
If `host_name` is already taken by a host with a different address, the
action stops with a message. `unblock_device` removes every IP host with this
address from the group (response `hosts`); the IP hosts themselves remain.

**`add_to_rule` / `remove_from_rule`.** Pick the rule by its switch
(`rule_entity`) and one or more MAC hosts or MAC lists by their devices
(`network_device`, needs the "MAC hosts" source). All of them change in one
read-modify-write: one read, one write, one read-back that checks every
device ([#165](https://github.com/johnnyh1975/ha_sophos_fw/issues/165)).
The same device twice counts once. A device that is not a MAC host of this
firewall refuses the whole call before anything is written. The response
holds `changed` (anything changed) and `networks` (per name, whether it had
to change).

The action rejects two changes, because they would reverse the meaning of the
rule; nothing is written then:

- adding to a rule with the source "Any": the rule would then apply only to
  the added objects;
- a removal that would leave the rule without a source object: the rule
  would then apply to everyone ("Any").

Names can't be typed: a call with `rule` or `network`, the fields of 1.5.0,
stops with a message and changes nothing, and a repair notice names the
action ([#165](https://github.com/johnnyh1975/ha_sophos_fw/issues/165)). IP
hosts, IP host groups and FQDN hosts can't be used here for now.

**`create_mac_host` / `create_mac_host_from_device`** create a MAC host
with one address, e.g. for `add_to_rule`. `create_mac_host` takes the address
(`mac`); its default name is "HA" plus the address, e.g.
"HA 02:00:5E:10:00:01". `create_mac_host_from_device` takes a device of any
integration (`device`) and uses its MAC address and its name (the one you gave
it first). The device list can't be limited to devices with exactly one MAC
address; any other device is refused with a message. In both, `name`
overrides the default; at most 60 characters, no comma. If a MAC host
with this address already exists, the action returns it (`changed: false`)
and creates nothing; MAC lists don't count. The response names the host
(`host`). IP and MAC hosts share their names on the firewall: if any of them
already has the name, the action stops with a message. With the "MAC hosts"
source, the new host's device appears right after the action. Tested on a
real firewall (SFOS 22.0.1 MR-1): creating by address and from a device, the
existing host returned for a known address, and a device without a MAC
refused. The name clash and a timed-out write are tested against the test
fakes only.

---

## Parental control

**Applies to:** with *Allow changes* and a block rule picked in the options.
Set-up: [user guide](USER_GUIDE.md#parental-control).

**Writing.** A switch reads the rule, changes it and writes the whole rule
back in one request, like every write:

| Tap | Source networks | Rule status |
|---|---|---|
| Off (block) | the object is added; a missing `SourceNetworks` block is created | Enable |
| On (allow), others still blocked | the object is removed | unchanged |
| On (allow), nobody left | the `SourceNetworks` block is removed | Disable |

A rule found switched on without source networks (it would block every
device) is switched off by the next allow. Nothing is written when the rule
already has the target. Field data, SFOS 22.0.3 ([#175](https://github.com/johnnyh1975/ha_sophos_fw/issues/175)):
source and status in one update, removing the last source removes the block
(the shape of a rule with source "Any"), and a MAC list as source are
accepted and read back as sent. A Drop rule at the top with a MAC list as
source blocked the devices in it (set up by hand in the web admin, same
firewall). On SFOS 22.0.1 MR-1 the integration's own write turned the rule on
with a MAC list and off again, and the device in the list was blocked within
5 s and online again afterwards ([#193](https://github.com/johnnyh1975/ha_sophos_fw/pull/193)).
In Home Assistant, the switch, a 2-minute pause that ended by itself, the
select and the *Internet blocked* sensor worked on the same firewall
([#150](https://github.com/johnnyh1975/ha_sophos_fw/issues/150#issuecomment-7949492136)).
Tested against the test fakes only: the `set_internet_access` action, two
children paused at overlapping times, a timer across a restart, and the
repair notices.

**Timed changes.** The pause button, the select and `set_internet_access`
store an end time on the switch (attribute `until`, kept across restarts and
reloads in Home Assistant's restore state). At that time the switch writes
the opposite state, as a normal write without a user (the logbook shows no
person). A poll that shows that state already, for example changed on the
firewall, ends the timer at once, so a change back on the firewall
afterwards stays, also after a restart or after *Allow changes* was off. A tap
on the switch or a new timed change replaces the timer. A failed tap brings
back the timer of the last confirmed change, if it had one. So does a tap that
was still waiting for its turn when the integration was reloaded or the entity ID
changed. If the
answer to a timed change is lost or unusable and no read-back shows what became
of it, the change is reported as failed but may be on the firewall, so its timer
stays. If the write at
the end time fails, the timer stays, `until` stays in the past, a warning is
logged once, and the write is tried again after the next successful poll, then
about every five minutes, until the firewall confirms it. Until then the switch
shows what the firewall has. Turning *Allow changes* off removes the switches,
and their running timers stop. Home Assistant keeps their restore data for 7
days: if *Allow changes* is turned on again within that time, an overdue
timer runs at once and writes its end state. The same goes for an integration
that was disabled. While it is, and after it was deleted, a repair notice names
who stays blocked, or stays allowed although the time is up.

**Several children at once.** The *Internet access* switches of one block
rule share one writer. Taps that wait while another request is with the
firewall go out together, as one write; a tap while nothing else is waiting
goes out at once, on its own. Each switch still shows its own target,
result and logbook entry, and flips back on its own if its write fails.

**Known limitation:** an end write the firewall keeps refusing (for example
because the rule was renamed on the firewall) is retried after every
successful poll with no limit. Each retry takes the request slot while it
runs. No repair notice shows it yet ([#192](https://github.com/johnnyh1975/ha_sophos_fw/pull/192)).

**Creating.** It needs *Allow changes* as saved, not just ticked in the same
dialog, because it writes at once. When the firewall has confirmed the new
object, the options are saved with it, including the dialog's other changes,
and the dialog closes; it is saved even if the dialog was closed while the
firewall was still writing. Built from the Sophos API documentation
and checked on SFOS 22.0.1 MR-1 (virtual, [#193](https://github.com/johnnyh1975/ha_sophos_fw/pull/193)):
both objects are read back as sent, and the new rule is the first one; the
rule that was first follows it (`Position` After).

| Menu item | Sent to the firewall |
|---|---|
| Make me a block rule | `FirewallRule` (add): `IPFamily` IPv4, `Status` Disable, `Position` Top, `PolicyType` Network, `Action` Drop, `LogTraffic` Disable, `SkipLocalDestined` Disable, one source and one destination zone, `Schedule` "All The Time", no source networks |
| Create a MAC list for a child, Add a child | `MACHost` (add): `Type` MACLIST, the addresses in upper case with colons |

The zones offered are read from the firewall (`Zone`); LAN and WAN are
preselected if they exist. Before anything is created, the page refuses what
the settings refuse: a new rule while a child is still blocked by the old one
or allowed only for a while, and a list that holds a MAC host already chosen
on its own. It also refuses a name the firewall already has. After a timeout
the integration looks for the object instead of sending it again, and takes
it only if it is as sent: for the rule its description, action, zones, off
and without sources, for the list its addresses. So a rule or list of yours
with the same name is never taken for the new one.

**Repair notices**, checked after every read of the firewall rules; a failed
read changes none of them:

| Notice | When | Kind |
|---|---|---|
| Parental-control rule not found | the picked rule is gone | error |
| Blocking has no effect | the rule is off while it holds chosen objects | error |
| Parental-control rule does not block | its action is not Drop or Reject | error |
| Parental-control rule is not the first rule | its `Position` is not `Top`; names the rule before it | warning |
| Parental-control rule holds other objects | source networks not chosen in Home Assistant | warning |
| The block rule blocks everyone | the rule is on without source networks, so it matches any source | error |

The first rule has `Position` `Top`, every other `After` with the rule before
it (field data, all 18 rules of a firewall on SFOS 22.0.3, #175).

## Logbook and the change event

After every write by a switch or an action that the firewall confirmed (a 2xx
answer, or the read-back after a timeout), the integration fires the event
`sophos_firewall_change`, with the context of the call. The logbook shows it
with the person or the automation behind it. Creating the block rule or a
child's MAC list in the options fires no event. Failed writes fire nothing
either; the caller gets the error.
Nor does a tap or call that finds the firewall already in the target state,
because nothing is written then. Changes made in the firewall's web admin
are not seen.

| Field | Content |
|---|---|
| `config_entry_id` | the firewall's config entry |
| `kind` | `firewall_rule`, `web_filter`, `wireless_network`, `ipsec_connection`, `internet_access` (switches); `url_group`, `host_group`, `rule_source`, `mac_host` (actions) |
| `name` | the firewall object: rule, policy, network, group, MAC host |
| `state` | switches only: `on` or `off` |
| `entity_id` | switches only |
| `url`, `ip_address`, `networks`, `mac_address`, `added` | actions only: what changed |

**Privacy:** the events hold IP and MAC addresses, URLs and the names of
firewall objects. Home Assistant keeps them in the recorder's database for
as long as it keeps states; they are not in the diagnostics file.

The logbook texts are English: Home Assistant translates no logbook entries
of an integration. Use the event in an automation trigger, e.g. to notify
when a child's internet access changes:

```yaml
triggers:
  - trigger: event
    event_type: sophos_firewall_change
    event_data:
      kind: internet_access
```

---

## How and when data is updated

The integration polls (*local polling*); the firewall reports nothing on its
own. Each data source belongs to a tier:

| Tier | Default | XML API | SNMP |
|---|---|---|---|
| Realtime | 30 s | Interfaces | System statistics, CPU, services, interface traffic, link state |
| Fast | 2 min | — | IPsec VPN, high availability, access points, PoE |
| Operative | 10 min | Firewall rules, wireless networks | Hardware health |
| Static | 30 min | DHCP, web filter, backup, MAC hosts, admin settings (hostname) | Licenses, device info (model, firmware, versions) |

- **The XML API is slow.** The firewall answers XML requests one after the
  other and takes about 5 to 10 seconds per request. Measured on an SFVH:
  interfaces 4.6 s, admin settings 10.5 s. The integration therefore only ever
  sends one request at a time; each has up to 20 seconds.
- **Writing takes longer.** The firewall only answers once it has applied a
  change; that can take 10 to 60 seconds. A write request therefore has up to
  60 seconds. If the answer still comes too late, the integration reads back
  up to six times, 5 seconds apart, and only reports an error if the change
  did not arrive.
- **At startup,** setup only waits for the admin settings, about 10 seconds.
  The remaining XML data follows in the background; after about another 25
  seconds, all of it is there (measured on an SFVH). Until then, those
  entities show "Unavailable".
- **SNMP** is fast (usually under one second per run, the first about 2
  seconds) and also starts in the background.
- **A switch** first reads the whole rule or policy, changes only the one
  value and writes the whole object back; the API requires this. Then the list
  is read again at once, regardless of its tier. The switch shows the target
  state at once, with the icon `mdi:timer-sand` and the attribute
  `pending: true` (not recorded), and the action returns once the firewall
  has confirmed the change; the re-read follows in the background. If the
  write fails, the switch shows the last confirmed state again.
- **If a data source fails,** only the entities of that source become
  "Unavailable". No substitute values such as 0 are shown. The integration
  logs the failure once and the recovery once as well.
- **Traffic rates** are calculated from two consecutive counter readings and
  the actual time measured between them. After a Home Assistant restart, the
  first rate is therefore only available after the second run. After a
  firewall restart, one measurement is skipped instead of showing a false
  spike.

---

## Network ports

The integration talks only to the firewall you set up. From Home Assistant to
the firewall:

| Port | Protocol | Purpose |
|---|---|---|
| 4444 (the web admin console's port, set in setup) | HTTPS | XML API: everything read over XML, and every change |
| 161 | UDP | SNMP (v3 or v2c), if set up |

Allow both for Home Assistant's zone under *Administration → Device access*.

From the firewall to Home Assistant, only with *Syslog* or *NetFlow*
on. For syslog it is one of the two ports:

| Port | Protocol | Purpose |
|---|---|---|
| 5140 (can be changed) | UDP | Syslog; not encrypted |
| 6514 from the setup, 5140 from the options (can be changed) | TCP with TLS | Syslog, encrypted |
| 2055 (can be changed) | UDP | NetFlow; not encrypted |

Anything from another address than the firewall's is ignored.

---

## Diagnostics

*Settings → Devices & services → Sophos Firewall → ⋮ → Download diagnostics*.

- **Left out:** password, user name, the SNMPv2c community, the SNMPv3 user
  and passwords, the host, the fingerprint of the remembered certificate,
  the firewall's hostname and serial number, and the names of the account, the
  profile and the SNMPv3 user the setup created. Of the
  static DHCP leases, only the count and the field names are included.
- **NAT rules:** a list without names; the server is left out too, because
  the firewall's NAT wizard names a rule after its server's address and name.
  Kind, on/off, services, interfaces and IP family stay.
- **Firewall rules:** named `rule_1`, `rule_2` … in the firewall's order,
  the same within one file. The NAT wizard names the firewall rule of a
  forward after the server's address and name, and any other name can give
  away as much. Action, on/off, policy type and IP family stay. Source
  networks appear as their kind only (`mac_host`, `mac_list`, `other`, or
  `unknown` without the "MAC hosts" source), the rule a rule follows (`after`)
  as its placeholder, and `position` and the paths of all fields the firewall
  sent (names only, no values) stay. They are there for parental control: a
  diagnostics file from your firewall shows whether your SFOS version reports
  the rule order and uses MAC hosts and lists as sources the same way as the
  one it was built on (SFOS 22.0.3). Sending one from another version helps.
- **Parental control:** the block rule and the chosen MAC lists and hosts
  are left out of the options.
- **Connection check:** what the last check found, with the areas the account
  can't read and the API version, but no names.
- **Syslog and NetFlow:** counters only, no addresses, names, lines or
  connections. The sender addresses, the certificate and the names of the
  servers and the certificate authority on the firewall are left out.
- **Library:** the version of the syslog/NetFlow library that is running
  (`loaded`) and the one on disk (`installed`), and whether it came from the
  package index or, in a test build, from a commit. If the two versions
  differ, restart Home Assistant. Two builds with the same version number
  look the same here, so always restart after installing a test build.
- **Kept:** the names of web filter policies, DHCP servers and interfaces,
  because a report needs them. Check the file before posting it, in case a
  name gives away more than you want to share.

---

## Known limitations

- **No presence detection:** the integration doesn't tell whether a device is
  home. The firewall's neighbour table (SNMP, IP-MIB) was measured on two
  firewalls and is no reliable source: a wired device that is there all day
  shows only `stale`, a phone that had left stayed `reachable` for 10
  minutes, and a phone at home dropped out for 3 minutes
  ([#78](https://github.com/johnnyh1975/ha_sophos_fw/issues/78)). Use the
  integration of your access points, the Home Assistant Companion app, or
  the Ping integration with a fixed DHCP address for the device.
- **Remembered certificate and several addresses:** *Applies to:* "Verify TLS
  certificate" off, with a host name that resolves to more than one address
  (IPv4 and IPv6, say). If one address presents a changed certificate and the
  other cannot be reached, the integration reports the firewall as
  unreachable, not as a changed certificate, and no repair appears. Nothing
  is sent either way. Enter the firewall's IP address to avoid this.
- **Syslog over TLS after a restart:** *Applies to:* syslog over TLS. The firewall
  connects when its syslog server is saved, and otherwise only about every 45
  minutes (measured on SFOS 22.0.3). After a restart of Home Assistant, lines are
  missing until then. The same happens when a dialog on the same port is
  cancelled.
- **NetFlow servers changed at the same time:** *Applies to:* setting up or
  removing NetFlow with an administrator login. The firewall has one record for
  all NetFlow servers. If somebody saves the list in the web admin console
  between Home Assistant's read and its write, that change is lost.
- **An account of its own needs IPv4:** the setup limits the account to Home
  Assistant's IPv4 address. If Home Assistant reaches the firewall over IPv6, the
  login is refused; enter the firewall's IPv4 address, or make the account
  yourself.
- **XML API speed:** Each XML request costs the firewall 5 to 10 seconds, and
  it handles them one after the other. The XML intervals are therefore
  deliberately long, and after startup it takes about 35 seconds until all
  data is there.
- **SNMPv3 encryption errors look like a timeout:** the firewall does not
  answer a request it cannot decrypt, so a wrong encryption password or
  algorithm can't be told apart from an unreachable agent. A host without an
  SNMP agent is also only reported after the timeout (about 10 seconds).
- **Switching an existing install to SNMPv3:** installs from before 1.4 stay on
  SNMPv2c. To switch, create the SNMPv3 user on the firewall, then choose
  *Configure → SNMP → SNMPv3*.
- **No utilization as a percentage of the line:** The integration only shows
  traffic in Mbit/s. The port speed is in the `speed` attribute on the
  interface; the SFVH reports 0 there.
- **"Last boot" after 497 days:** The firewall's uptime counter is a 32-bit
  value and overflows after about 497 days. "Last boot" then jumps forward as
  if the firewall had restarted.
- **Web category version:** SFOS 22 sometimes does not report it ("not
  available"). The entity is then not created, or removed after three queries
  without a value.
- **Interface link without SNMP:** The XML API only reports whether a port is
  enabled; the real link state is only available over SNMP. Without SNMP, an
  enabled port without a cable therefore shows "Connected" (attribute
  `link_source: switch`). With SNMP but an agent that does not answer, the
  sensor shows "Unknown" instead of reporting the on/off state as the link. If
  SNMP finds no matching entry for an interface (different name), the sensor
  shows the on/off state (`link_source: switch`).
- **Untested parts (⚗️):** Wireless networks, access points, PoE and switching
  IPsec connections are built from Sophos documentation, the MIB and the
  Sophos SDK, but not checked on a real firewall. Unconfirmed in particular:
  whether the connection name in the SNMP tunnel table exactly matches the
  name in the XML API (otherwise switching fails with an error message), and
  what a firewall without wireless answers to the wireless network query.
- **Access points: APX and built-in radios only.** The access point sensors
  and wireless network switches cover what the firewall manages itself: the
  APX series and, untested, the built-in radio of XGS models with Wi-Fi. The
  current **AP6**
  series is managed only from Sophos Fusion (formerly Sophos Central), or one
  AP at a time through its local user interface; "AP6 Series access points
  cannot be managed from any Sophos firewall"
  ([Sophos tech specs](https://www.sophos.com/en-us/products/secure-wifi/tech-specs)),
  so the firewall reports nothing about them. The APX series has not been
  sold since 31 March 2024 and reaches end of life on 31 December 2027
  ([Avanet](https://www.avanet.com/en/blog/sophos-apx-access-points-end-of-life-and-end-of-sale-date/)).
  Sophos Fusion has its own API, which this integration does not use
  ([#156](https://github.com/johnnyh1975/ha_sophos_fw/issues/156)).
- **Actions for IPv4 devices only:** `block_device` takes IPv4 addresses and
  IPv4 groups.
- **No on-demand backup:** The XML API documents no way to trigger a backup
  immediately. The button in earlier versions did this by writing the backup
  schedule back incompletely, and has been removed since 1.2.0.
- **IPv6 DHCP servers** are not read (a separate object type in the API).
- **IPv6 address as host** works since #126, but is tested only against
  the fakes, not on a real firewall.
- **IPv6 link-local address with a zone as host** (`fe80::1%eth0`): not
  checked. RFC 6874 writes the zone in a URL as `%25`, and the integration
  passes it unchanged. Use a global or unique local address, or a host name.
- **Port forwards, what "open" means:** every rule with a translated
  destination counts. A DNAT rule that redirects traffic inside the LAN, such
  as DNS to an internal resolver, therefore also shows as open; the NAT record
  has no zones, and its inbound interface can be empty. The inbound interface
  is shown as an attribute only. A forward that also translates the source
  (full NAT) looks like a loopback rule and is counted as one. None of these
  cases is in the field data yet.
- **Backup frequency:** The values Never/Daily/Weekly/Monthly are taken from
  the Sophos API documentation; none has been checked on a real firewall yet.
  Any other value shows "Unknown" and a one-time warning in the log; please
  report it then.
- **Hardware sensors** (temperatures, fans, power supplies) are not tested on
  real XGS hardware.
- **Traffic counters** start at 0 after a firewall restart. Home Assistant
  recognizes this as a counter reset; the long-term statistics stay correct.
- **Briefly missing interfaces:** If an interface is briefly missing when the
  firewall starts, its traffic entities are kept; they are only removed after
  three SNMP queries without the interface. The interface sensor (XML), on the
  other hand, is removed as soon as a successful query no longer contains the
  interface.
- **One device per entry:** Each firewall is its own integration entry; a
  high-availability pair appears as one device (the node that is queried).
- **Logo** in the integration list only from Home Assistant 2026.3 on.

---

## Firewall APIs used

The integration itself uses 15 of the objects of the Sophos Firewall XML API, the
setup a few more. The
names below are the XML tags it sends. Everything not in this list is left
untouched; SNMP covers the live values (services, licences, VPN state, high
availability, traffic, hardware).

| XML object | Read | Write | Used for |
|---|---|---|---|
| `Interface` | yes | — | Interface sensors: on/off, zone, IP assignment, speed, MTU |
| `FirewallRule` | yes | status, source networks | Rule switches; `add_to_rule` / `remove_from_rule`; blocking by MAC host |
| `NATRule` | yes | status | Port forwards; the switch per server |
| `WebFilterPolicy` | yes | default action | Web filter switches and default action sensor |
| `WebFilterURLGroup` | yes | URL list | `block_url` / `unblock_url` |
| `IPHost` | yes | add | `block_device` creates the host object for an address |
| `IPHostGroup` | yes | members | `block_device` / `unblock_device` |
| `MACHost` | yes | add | MAC hosts as devices; `create_mac_host` |
| `DHCPServer` | yes | — | DHCP server sensors with their static leases |
| `WirelessNetworks` | yes | — | Wireless network sensors and switches ⚗️ |
| `WirelessNetworkStatus` | — | enable/disable | Wireless network switches ⚗️ |
| `VPNIPSecConnection` | — | activate/deactivate | IPsec switches ⚗️ |
| `BackupRestore` | yes | — | Backup frequency |
| `BackupRestore_Now` | — | start | *Backup now* |
| `AdminSettings` | yes | — | Hostname for the device name |

Writes need *Allow changes*.

If SNMP stays silent, *Check the connection* also reads `Zone`, `VLAN`, `IPHost` and
`LocalServiceACL`, to say whether SNMP is allowed for Home Assistant. Without the
right to read them, that hint is missing.

**Only with an administrator login you enter**, in the setup and under
*Reconfigure*. The login is not stored:

| XML object | Used for |
|---|---|
| `AdministrationProfile`, `User` | Create, check and remove the account and its profile, change the rights in the profile |
| `UserGroup` | Names of the group and policies every account needs; they depend on the firewall's language |
| `SNMPv3User`, `SNMPAgentConfiguration` | Create the SNMPv3 user, turn the agent on; an empty name, location or contact of the agent gets a placeholder, because SFOS requires them |
| `SyslogServers`, `CertificateAuthority` | Add and remove the syslog server and, for TLS, the certificate authority made for it or the one of your own certificate, if you tick it ⚗️ |
| `NetFlowConfiguration` | Add and remove the NetFlow server, if you tick it. The record holds all NetFlow servers, so the others are written back unchanged ⚗️ |
| `Zone`, `VLAN` | Find Home Assistant's zone and whether SNMP is allowed there; never written |
| `LocalServiceACL` | Look for an exception rule that allows SNMP for Home Assistant's address; add and remove its own, if you agree |
| `IPHost` | Add and remove the IP host with Home Assistant's address that the exception rule names; SFOS takes no plain address there |

**Rights of the account.** What a profile under **Profiles > Device access**
needs, measured on SFOS 22.0.3 and 22.0.1 MR-1
([#151](https://github.com/johnnyh1975/ha_sophos_fw/issues/151),
[#233](https://github.com/johnnyh1975/ha_sophos_fw/issues/233)):

| Area | Read-only opens | Read-write also allows |
|---|---|---|
| Rules and policies | `FirewallRule`, `NATRule` | switching a rule, its source networks, creating the block rule for parental control |
| Objects | `IPHost`, `IPHostGroup`, `MACHost` | IP hosts and groups, MAC hosts and lists, also creating a child's list |
| Network | `Interface`, `DHCPServer`, `Zone` | not used |
| Web & content filter | `WebFilterPolicy`, `WebFilterURLGroup` | default action, URL groups |
| Wireless protection > Wireless networks | not needed | wireless networks ⚗️ |
| VPN > Connect tunnel | not needed | IPsec connections ⚗️ |
| System > Backup ¹ | not needed | *Backup now* (measured on 22.0.3 only) |

¹ Name derived from the API; the English web admin may word it differently.

Set single items, not the switch of a whole group: over the API, a group switch
overrides the items below it.

The device name (`AdminSettings`) needs a right under *System*. Without it
only the name is missing. The firewall answers a refused read or change with
code 599; a refused read shows the repair notice "the account lacks rights".

The Sophos documentation of the XML API, per firmware version: it lists
every object with its operations and a sample request. The objects used here
are documented from 19.0 on.

- [SFOS 19.0](https://docs.sophos.com/nsg/sophos-firewall/19.0/api/list.html)
- [SFOS 20.0](https://docs.sophos.com/nsg/sophos-firewall/20.0/api/list.html)
- [SFOS 21.0](https://docs.sophos.com/nsg/sophos-firewall/21.0/api/list.html)
- [SFOS 21.5](https://docs.sophos.com/nsg/sophos-firewall/21.5/api/list.html)
- [SFOS 22.0](https://docs.sophos.com/nsg/sophos-firewall/22.0/api/list.html)
- [SFOS 23.0](https://docs.sophos.com/nsg/sophos-firewall/23.0/api/list.html)

The documentation describes mostly writes; what a read (`<Get>`) returns is
taken from real firewalls, see the source comments in `sophos_client.py`.

### REST API (SFOS 23.0 and newer)

SFOS 23.0 adds a REST API next to the XML API, with API keys instead of a
password and an OpenAPI 3.0 description. The integration does not use it yet.

- [REST API reference](https://docs.sophos.com/nsg/sophos-firewall/rest-api/index.html)
- [API access and keys](https://docs.sophos.com/nsg/sophos-firewall/23.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Administration/APIRestAPI/APIAccessAndKeys/) (SFOS 23.0 help)

### SNMP

**Applies to:** with SNMP.

Two kinds of OIDs, with different sources:

- **Sophos' own OIDs** (`1.3.6.1.4.1.2604.5.1`, SFOS-FIREWALL-MIB): services,
  licences, VPN state, high availability, hardware, access points. Sophos
  publishes no OID reference for them; the MIB comes with the firmware and is
  downloaded on the firewall under *Administration › SNMP › Download MIB*. The
  [SNMP help page](https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Administration/SNMP/)
  describes the agent, SNMPv3 users and communities.
- **Standard OIDs**, served by the firewall's Net-SNMP agent and defined in RFCs:

| MIB | Defined in | Used for |
|---|---|---|
| IF-MIB | [RFC 2863](https://www.rfc-editor.org/rfc/rfc2863) | Interface link state (`ifOperStatus`), traffic (64-bit counters) |
| HOST-RESOURCES-MIB | [RFC 2790](https://www.rfc-editor.org/rfc/rfc2790) | CPU usage per core (`hrProcessorLoad`) |

Sophos lists further standard MIBs the agent supports (SNMPv2-MIB, IP-MIB,
IP-FORWARD-MIB, TCP-MIB, UDP-MIB) on the SNMP help page; the integration
does not read them. HOST-RESOURCES-MIB is not in that list, but the firewall
answers it.

All Sophos OIDs and enumerations the integration uses were checked on
13 Dec 2026 against a public copy of SFOS-FIREWALL-MIB
([LibreNMS](https://github.com/librenms/librenms/blob/master/mibs/sophos/SFOS-FIREWALL-MIB)):
names, numbers and units match. That copy is byte-identical to the MIB
downloaded from a firewall running SFOS 22.0.3 (*Administration › SNMP ›
Download MIB*); its revision date says 2018-12-18 although it contains the
newer access point, PoE and hardware tables. That confirms the OIDs behind
the ⚗️ parts (access points, PoE, hardware values), not their behaviour on
real hardware, so they stay marked ⚗️.

### Other sources

Used to check request shapes and firewall behaviour:

- Setting up API access on the firewall:
  [allow API access](https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Administration/API/HowToArticles/APIAllowAccess/),
  [device access profiles](https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Profiles/DeviceAccess/)
  (they decide what the API account may see and change)
- [Sophos Firewall SDK](https://github.com/sophos/sophos-firewall-sdk) (Python) and
  [Sophos' Ansible modules](https://github.com/sophos/sophosfirewall-ansible):
  real requests and their tests
- Syslog reference guide, per firmware version:
  [19.0](https://docs.sophos.com/nsg/sophos-firewall/19.0/syslog/index.html),
  [20.0](https://docs.sophos.com/nsg/sophos-firewall/20.0/syslog/index.html),
  [21.0](https://docs.sophos.com/nsg/sophos-firewall/21.0/syslog/index.html),
  [21.5](https://docs.sophos.com/nsg/sophos-firewall/21.5/syslog/index.html),
  [22.0](https://docs.sophos.com/nsg/sophos-firewall/22.0/syslog/index.html),
  [23.0](https://docs.sophos.com/nsg/sophos-firewall/23.0/syslog/index.html)
- [Syslog servers](https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/SystemServices/LogSettings/)
  and [NetFlow](https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Administration/NetflowConfiguration/)
  (SFOS 22.0 help)

The help pages above are for SFOS 22.0, the version the integration is tested
on. Sophos' documentation may not be copied, so this page links to it.

### Syslog and NetFlow protocols

With [*Syslog*](#options) on, the integration receives syslog over UDP or TLS in
the format *Standard syslog protocol* of SFOS, with the library
[aio-syslog-netflow](https://github.com/johnnyh1975/aio-syslog-netflow).
With *NetFlow* on, it receives NetFlow with the same library, but only shows
whether it arrives ([#125](https://github.com/johnnyh1975/ha_sophos_fw/issues/125)).
The standards:

| Protocol | Defined in |
|---|---|
| Syslog format | [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424) (current), [RFC 3164](https://www.rfc-editor.org/rfc/rfc3164) (BSD, older) |
| Syslog transport | [RFC 5426](https://www.rfc-editor.org/rfc/rfc5426) (UDP), [RFC 6587](https://www.rfc-editor.org/rfc/rfc6587) (TCP), [RFC 5425](https://www.rfc-editor.org/rfc/rfc5425) (TLS) |
| NetFlow v5 | Cisco's export format; no RFC. The only version SFOS exports (IPv4 only) |
| NetFlow v9, IPFIX | [RFC 3954](https://www.rfc-editor.org/rfc/rfc3954), [RFC 7011](https://www.rfc-editor.org/rfc/rfc7011); field names from the [IANA IPFIX registry](https://www.iana.org/assignments/ipfix/ipfix.xhtml) |

On the firewall side, the syslog reference guide (above) describes the log
lines, and the XML API objects `SyslogServers` and `NetFlowConfiguration`
set up where the firewall sends them. Sophos has no separate documentation
for 19.5; the 19.0 pages apply.

---

## Technical details

- **Two coordinators:** one for the XML API, one for SNMP. If SNMP fails, the
  XML entities stay available, and vice versa.
- **XML API:** a dedicated HTTP session whose connections are never reused,
  because SFOS hangs on reused keep-alive connections. In addition, at most
  one request at a time, see above.
- **SNMP:** pysnmp 7.x over asyncio, the library Home Assistant's own SNMP
  integration uses (until 1.3: puresnmp, which cannot authenticate with SHA-2
  and so cannot do SNMPv3 with SFOS). Creating the SNMP engine loads modules,
  so it happens once at startup in the import executor and never in the event
  loop; one engine per firewall, closed on unload. Tables are read column by
  column with GETBULK, with a time budget per query.
- **Values:** Sophos's own MIB (`1.3.6.1.4.1.2604.5.1`) plus standard MIBs for
  CPU (HOST-RESOURCES-MIB) and interfaces (IF-MIB, 64-bit counters).
- **unique_id:** `{Config-Entry-ID}_{Objekt}`, independent of host and IP. Up
  to 1.0.x it was `{Host}_{Port}_{Objekt}`; the update migrates automatically.
- **Tests:** over 350 tests with the Home Assistant test framework, a real UDP
  SNMP agent and a simulated XML API. At least 95 % coverage in every module,
  `mypy --strict`; both checked in CI.
- **Screenshots:** the pictures in this documentation come from a Home
  Assistant set up against the same simulated firewall
  ([`scripts/docs_demo`](../scripts/docs_demo/README.md)).
