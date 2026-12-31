# Bridge pair: several ports in one LAN

Status: **read measured** (XGS136, SFOS 22.0.3 MR-3 Build 576, bridge made by the setup wizard, 31 Dec 2026). No write tested.
Part of the research library (#300). Recordings named here are kept locally until they are sanitised.

## For the user

- **In one sentence:** plug more than one device straight into the firewall, all in the same home network, without an extra switch.
- **What the family notices:** nothing while it works. While it is being set up, everything on the bridged ports drops off for a moment. Done wrong, the firewall can't be reached from the LAN any more (see *What it can break*).
- **How to undo it:** remove the bridge, then give the LAN port its address back. Not tested yet.
- **What it can break:** the admin session.
  - Making the port you are connected through a member moves its IP address to the bridge, and the session drops (community reports, below).
  - The DHCP server stays bound to the old port and must serve the bridge instead. Unknown whether SFOS moves it by itself.
  - Traffic between bridge members needs a firewall rule between the members' zones, e.g. LAN to LAN (Sophos Admin Help 21.0, "Bridge interfaces"). The wizard doesn't create one: a Mac on Port1 couldn't reach the Pi on Port11 (XGS136, 22.0.3, 31 Dec 2026).
  - Verdict for the integration: a hint with a link, not a fix. The risk of locking the user out is too high for an automatic change. If it ever becomes a setup step, the LAN to LAN rule has to exist before the bridge is created (see *Fix*).

## Risks while creating or changing a bridge, and how to mitigate them

From community reports, not from Sophos documentation. None of them reproduced on the XGS yet.

| Risk | Reported | Mitigation |
|---|---|---|
| **The session through a member port drops** when the bridge is created: the port's address moves to the bridge. | [Community: configure a bridge](https://community.sophos.com/sophos-xg-firewall/f/discussions/147345/how-to-configure-a-bridge) | First set up an unused port as a separate configuration network, with admin access allowed in its zone. Configure from there, then move back. A setup step must never include the port Home Assistant or the user's browser is on. |
| **Editing an existing bridge takes the whole bridge down** for a while, including every device on it. | [Community: bridge editing causes network to go down](https://community.sophos.com/sophos-xg-firewall/f/discussions/146193/xg-bridge-editing-causes-network-to-go-down) | Treat adding a member as an outage: say so before, and do it at a quiet time. For Home Assistant on the bridge, the write may time out because its own connection drops, so read back as usual (`CLAUDE.md`) and never resend. |
| **Web admin locked out** after the change. | [Community: lost access after creating a bridge](https://community.sophos.com/sophos-xg-firewall/f/discussions/142948/lost-access-internet-after-creating-a-bridge), [deleted the bridge's interfaces without console](https://community.sophos.com/xg-firewall/f/discussions/120625/mistakenly-deleted-the-interfaces-added-in-the-bridge-pair-br0-without-having-wan-port-access-or-console-access) | Have the console ready. The reported way back is `system appliance_access enable` in the Device Console. The XGS136's console is the front Micro-USB port, and it needs a data cable, not a charging-only one. |
| **No console, no access:** the reported way out is a factory reset and restoring a backup. | Same threads | Take and keep a configuration backup before any interface change. |
| **Members can't be taken out one by one;** users report removing the bridge configuration instead. | Same threads | Undo is all or nothing: plan it as removing the bridge and giving the LAN port its address back. |
| **Devices on different member ports can't reach each other.** | Sophos Admin Help 21.0, "Bridge interfaces"; measured on the XGS | The LAN to LAN rule first (see *Fix*). |
| A restart restored connections in one reported case. | Community, same threads | A last resort, not a plan. |

Also reported, not relevant to the XGS136: newer XGS models with built-in Wi-Fi can't bridge their local Wi-Fi, only route it. To check before a card about an XGS136w.

## Why at home

An XGS desktop has several LAN ports, but the wizard puts only Port1 in the LAN unless more are picked. Families usually expect any LAN port to work, like on an ISP router.

## Sources

- **Sophos Admin Help 21.0, "Bridge interfaces":** a firewall rule must allow traffic between the zones of bridged interfaces; for LAN zones, from LAN to LAN. [Link](https://docs.sophos.com/nsg/sophos-firewall/21.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Network/Interfaces/NetworkBridgeInterfaces/index.html)

- **Sophos XML API, "Add Bridge-Pair / Edit Bridge-Pair"**, identical in 21.5, 22.0 and 23.0 (read 31 Dec 2026):
  [22.0](https://docs.sophos.com/nsg/sophos-firewall/22.0/api/configure/network/bridgepair/operations/addbridge-pair%26editbridge-pair.html),
  [21.5](https://docs.sophos.com/nsg/sophos-firewall/21.5/api/CONFIGURE/Network/BridgePair/operations/addbridge-pair%26editbridge-pair.html),
  [23.0](https://docs.sophos.com/nsg/sophos-firewall/23.0/api/configure/network/bridgepair/operations/addbridge-pair%26editbridge-pair.html).
  The page documents no Get or Remove operation.
- **Web admin path** (community guide, SFOS 16, may have moved): *Network → Interfaces → Add interface → Add bridge*. [Community thread](https://community.sophos.com/sophos-xg-firewall/f/discussions/147345/how-to-configure-a-bridge).
- **The setup wizard** creates a bridge when more LAN ports are picked (setup notes from the XGS, v21 and v22). This is the easiest way, and the first real record will come from it.
- National advisories: not relevant; this is about connectivity, not security.

## Measured: what the wizard makes (XGS136, SFOS 22.0.3)

Recording `14_fw22_bridge` (local). Wizard with Port11 and Port12 added to the LAN.

- **`<Get><BridgePair/></Get>` works**, though the documentation has no Get. One record:
  - `Name` and `Hardware` both `br0`; `Description` empty;
  - `BridgeMembers`: `Port1`, `Port11`, `Port12`, each with `Zone` `LAN`;
  - `IPv4Configuration` `Enable`, `IPv6Configuration` `Disable`, `IPv6Assignment` empty;
  - `IPAssignType` `Static`, `IPAddress` the factory LAN address, `Netmask` 255.255.255.0;
  - `RoutingOnBridgePair` `Enable`, `InterfaceStatus` `ON`;
  - `VLANFilteringOnBridge`, `ARPBroadcast`, `STP` and `FilterEthernetFrames` all `Disable`;
  - `MTU` 1500, `MSS` → `Override` `Disable`, `MSSValue` 1460; `MAXAge` 20, `MACAging` 300.
- **Fields the documented sample has but the read doesn't:** `Gateway`, the IPv6 detail fields, `PermittedVlansList`, `EtherTypeList`, `UpstreamInterface`, `EnableRA`, `EnableDHCPv6Server`, `DADAttempts` and `AllowedRAServers`.
- **The read answers the documentation's inconsistencies in part:**
  - it uses `IPAssignType`, the table's name, not the sample's `IPv4Assignment`;
  - `IPv4Configuration` reads `Enable`, not the 0/1 the table says.
- **The wizard moves the LAN to the bridge:**
  - the IP address is on `br0`;
  - `DHCPServer` `Default_DHCP_Server` has `Interface` `br0`;
  - `Interface` no longer lists Port1, Port11 or Port12, while Port3 to Port10 and PortF1/F2 are unassigned (`Static`, no zone) and Port2 is the WAN (DHCP).
- **Also there, unrelated:** `GuestAccess_DHCP` on `GuestAP`, the factory guest Wi-Fi scope.

So a bridge made later by hand has to do the same three things: move the address, move the DHCP server, and leave the members out of `Interface`. Whether a `BridgePair` add does all three by itself is the open write question.

## The API (from the documentation; not verified)

Tag `BridgePair`. Field order of the documented sample:

| Part | Fields |
|---|---|
| Identity | `Name` (max 58), `Hardware` (mandatory, max 10, first character a letter; e.g. `br0`?), `Description` (max 100), `RoutingOnBridgePair` (Enable/Disable) |
| Members | `BridgeMembers` → `Member` (repeated): `Interface` (mandatory, max 15), `Zone` (mandatory, max 60) |
| VLAN | `VLANFilteringOnBridge` (Enable/Disable), `PermittedVlansList` → `PermittedVLAN` |
| IPv4 | `IPv4Configuration`, `IPv4Assignment` (table: `IPAssignType`, Static/DHCP), `IPAddress`, `Netmask`, `Gateway` → `GatewayName` (max 50, no commas), `GatewayIPAddress` |
| IPv6 | `IPv6Configuration`, `IPv6Assignment`, `Mode` (Auto/Manual), `DhcpOnly`, `AcceptOtherConfigfromDHCP`, `PrefixDelegation`, `PrefixPreference`, `PreferredPrefixAddress`, `PreferredPrefixLength` (48–64), `DHCPRapidCommit`, `IPv6Address`, `Prefix` (1–128), `IPv6Gateway` → `IPv6GatewayName`, `IPv6GatewayIPAddress` |
| Link | `ARPBroadcast`, `MTU` (mandatory, 576–9000, default 1500), `MSS` → `Override`, `MSSValue` (mandatory, 536–8960, default 1460) |
| Bridge | `STP` (Enable/Disable), `MAXAge` (6–40), `MACAging` (0–65535), `FilterEthernetFrames`, `EtherTypeList` → `EtherType` |
| Other | `UpstreamInterface`, `EnableRA`, `EnableDHCPv6Server`, `DADAttempts` (table: `dad`, 0–8), `AllowedRAServers`, `InterfaceStatus` (ON/OFF) |

**Inconsistencies in the documentation**, to settle with a real record:
- sample and table differ: `IPv4Assignment`/`IPAssignType`, `DADAttempts`/`dad`, `PermittedVLAN`/`Permittedvlans`;
- `Hardware` is described as "a name for the bridge pair" but limited to 10 characters, next to `Name`;
- `MSSValue` is mandatory while `Override` is optional;
- `ARPBroadcast` lists "Disable" twice.

## Manual steps

None known to be API-only. The safest way today is the wizard, on a factory firewall.

## Read and judge

- **Read:** `<Get><BridgePair/></Get>` (not documented, works on 22.0.3), and `Interface` for which ports are unassigned (bridge members don't appear there).
- **Judge:** not a security setting. Informational only: "LAN ports not in use: Port3, Port4 …".

## Fix

- Read, change and write back the whole record (CLAUDE.md), and read back after a timeout.
- Adding a member to an existing bridge is an update of the whole `BridgePair`.
- Never make the port of the current session a member in the same step, and keep a configuration network on an unused port (see *Risks*).
- **The LAN to LAN rule comes first.** A bridge alone doesn't let devices on different member ports reach each other: the rule between the members' zones is required (Sophos Admin Help 21.0, "Bridge interfaces"), and the wizard doesn't create it (measured, XGS136, SFOS 22.0.3).
  - As a setup step, the order would be: check for the rule, create it if missing, read it back, and only then create or extend the bridge.
  - Otherwise the user loses access across ports the moment the bridge exists, e.g. a browser on Port1 can't reach Home Assistant on Port11. That is exactly what happened on the XGS.
  - Reaching the firewall itself may be unaffected, since that is Device access per zone, not a firewall rule. Not verified for a bridge.

## Plan for the XGS

1. Factory reset, wizard with Port11 and Port12 added to the LAN (PoE ports: one powers the Home Assistant Pi, the other may take a legacy Sophos AP). 31 Dec 2026.
2. Done: read `BridgePair`, `Interface` and `DHCPServer` (see *Measured*).
3. Done: compared with the documented fields.
4. Later, a write test on a port that isn't the session's: add a member, then remove it, with a recording before and after.

## Dependencies

None. VLANs (last on JC's list) sit on top of this.
