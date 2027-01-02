[Sophos Firewall](../README.md) › Upgrade notes

# Upgrade notes

What changes for you when you update, version by version. Only versions with
something to do or a change you will notice are listed; the others need
nothing beyond updating.

**Coming from:**

| Your version | Read |
|---|---|
| 1.5.0 | [1.6.0](#to-160-from-150) |
| A beta or release candidate of 1.5.0 | 1.6.0 |
| 1.4.0 | [1.5.0](#to-150-from-140), then 1.6.0 |
| 1.4.0rc1 | Nothing to do: [1.4.0](#to-140-from-140rc1) is the same code, then 1.5.0 |
| 1.4.0b3 | [1.4.0rc1](#to-140rc1-from-140b3) |
| 1.4.0b2 | [1.4.0b3](#to-140b3-from-140b2), then 1.4.0rc1 |
| 1.4.0b1 | [1.4.0b2](#to-140b2-from-140b1), then 1.4.0b3 and 1.4.0rc1 |
| 1.3.x | [1.4.0b1](#to-140b1-from-13x), then 1.4.0b2 to 1.4.0rc1: all of it applies to 1.4.0 |
| 1.2.x | [1.3.0](#to-130-from-12x), then 1.4.0b1 to 1.4.0rc1 |
| 1.1.x | [1.2.0](#to-120-from-11x), then everything above it |
| 1.0.x | [1.1.0](#to-110-from-10x), then everything above it |

Release notes, with everything that changed in each version:
[GitHub Releases](https://github.com/johnnyh1975/ha_sophos_fw/releases).

---

## To 1.6.0 (from 1.5.0)

**An account of its own.** *Applies to:* a full administrator as the stored
login.

- A repair notice says that Home Assistant needs far less. It can create its own
  account with only the needed rights: *⋮ → Reconfigure → Let Home Assistant
  create its own account*. Or ignore the notice and keep the administrator.
  Entities, history and automations stay the same either way
  ([#233](https://github.com/johnnyh1975/ha_sophos_fw/issues/233)).
- Afterwards, change the password of the old administrator if it was used only
  by you and Home Assistant: a Home Assistant backup may still hold it.

**SNMP in the whole zone.** *Applies to:* 1.6.0b1, if you ticked *Allow SNMP in the
zone* there.

- SNMP is still allowed for every device in that zone. To allow it for Home
  Assistant only: under *Administration → Device access*, add an exception rule
  with the zone, an IP host with Home Assistant's address and the service SNMP,
  then take the tick for SNMP out at the zone
  ([#325](https://github.com/johnnyh1975/ha_sophos_fw/issues/325)).

**Rule actions.** *Applies to:* automations or scripts that call *Add to
rule* or *Remove from rule* with a typed name.

- **Typed names are gone.** Such a call changes nothing any more: it stops
  with a message, and a repair notice names the action. Remove `rule` and
  `network`, and pick the rule's switch (`rule_entity`) and the MAC host
  devices (`network_device`, needs the "MAC hosts" source).
- **The automation stops at that step.** With `continue_on_error: true` it
  goes on as if the action had worked: only the repair notice tells, and a
  device it should block stays unblocked.
- **IP hosts, IP host groups and FQDN hosts** can't be used in these two
  actions for now. If a rule needs one, change the rule on the firewall, or
  use a MAC host for the device instead
  ([#165](https://github.com/johnnyh1975/ha_sophos_fw/issues/165)).
- The two blueprints pick both already; there is nothing to do.

**Reconfigure is a menu now.** The former page is its first entry, *Change the
connection*.

**A new button.** *Applies to:* *Allow changes*. *Backup now* appears on the
firewall's device. It starts a backup with the settings stored on the firewall.

**Port forwards.** *Applies to:* the "Port forwards" source.

- The device is called *Ports* now, so the server's name fits on a phone.
  Its sensors are named "Ports <server> · <service>". Entity IDs stay as
  they are; only new installs get `ports_…` IDs. A device you renamed
  yourself keeps your name.
- With *Allow changes* on, each server gets a switch ⚗️ right after the
  update. To keep one without a switch, for example Home Assistant's own
  remote access or a reverse proxy in front of it, tick it under
  *Configure → Allow changes → Protect servers*
  ([#67](https://github.com/johnnyh1975/ha_sophos_fw/issues/67)).

**Failed sign-ins of administrators.** Nothing to do; off until you turn it on
([syslog](USER_GUIDE.md#syslog)).

**NetFlow.** Nothing to do; off until you turn it on. So far it only shows whether
it arrives ([NetFlow](USER_GUIDE.md#netflow)).

**Going back to 1.5.0.** *Applies to:* an account Home Assistant created.

- Use *⋮ → Reconfigure → Remove the integration and its account* first, while 1.6.0
  still runs. 1.5.0 works with that account, but can't remove it, its profile, its
  SNMP user or the syslog and NetFlow servers from the firewall.
- 1.5.0 doesn't know the new secrets: with syslog over TLS, a diagnostics file made
  with it contains the private key of Home Assistant's syslog port. Don't share one.

---

## To 1.5.0 (from 1.4.0)

**Certificate.** *Applies to:* "Verify TLS certificate" off, the usual setting with the
firewall's own certificate.

- **Compare one fingerprint.** At the first start, the integration remembers
  the certificate the firewall presents and shows its SHA-256 fingerprint in
  a repair notice, "certificate remembered". Compare it with the firewall,
  then ignore the notice. Some versions show the fingerprint in the web admin
  console under **Certificates**, at the certificate of the admin console:
  22.0.1 does, 22.0.3 does not. If yours does not, open the web admin console
  in a browser and look at the SHA-256 fingerprint in the certificate details
  there, or run this on a computer in the firewall's network, not on this Home
  Assistant:

  ```bash
  openssl s_client -connect <firewall>:4444 </dev/null | openssl x509 -noout -fingerprint -sha256
  ```

  If it does not match, see
  "certificate changed" in [Troubleshooting](USER_GUIDE.md#7-troubleshooting)
  ([#151](https://github.com/johnnyh1975/ha_sophos_fw/issues/151)).
- **After renewing or replacing the firewall's certificate**, confirm the new
  one under *Settings → Repairs*. Until then the XML entities are
  unavailable. A certificate from a CA that Home Assistant trusts avoids
  this: turn "Verify TLS certificate" on under *Reconfigure*.

**Rule actions.** *Applies to:* automations or scripts that call *Add to rule* or *Remove from
rule*.

- **Typed names are deprecated.** A typed rule name (`rule`) or host object
  name (`network`) still works in 1.5.0, but such a call shows a repair
  notice for its action, and the log names it once after each start. Edit the
  automation: pick the rule's switch
  (`rule_entity`) and the MAC host devices (`network_device`). Typed names
  will be removed in the next release
  ([#165](https://github.com/johnnyh1975/ha_sophos_fw/issues/165)).
- **Several devices at once.** `network_device` now takes a list, and the
  two blueprints let you pick several devices. Existing automations with one
  device keep working. The response has a new `networks` field next to
  `changed`.

**Parental control.** *Applies to:* *Allow changes*. Nothing to do: the
new options page *Parental control* is off until you pick or create a block
rule. Set-up in the [user guide](USER_GUIDE.md#parental-control). If you block
by MAC with the placeholder rule or the blueprints, that keeps working; the new switches
need their own rule without a placeholder.

## To 1.4.0 (from 1.4.0rc1)

Nothing to do: 1.4.0 is the code of 1.4.0rc1.

## To 1.4.0rc1 (from 1.4.0b3)

Nothing to do. What you may notice:

- **Configure works on a copy.** A page returns to the menu instead of saving
  on its own; *Save and close* applies everything at once, and the integration
  reloads once if anything changed. The SNMP page has a *Back* entry
  ([#132](https://github.com/johnnyh1975/ha_sophos_fw/pull/132),
  [#142](https://github.com/johnnyh1975/ha_sophos_fw/pull/142)).
- **Rejected SNMPv3 credentials have their own log message** instead of
  "is not answering"
  ([#139](https://github.com/johnnyh1975/ha_sophos_fw/pull/139)).

## To 1.4.0b3 (from 1.4.0b2)

Nothing to do. What you may notice:

- **Configure opens a menu** with three pages: *SNMP*, *Allow changes*, *Data
  and intervals*. Your settings are kept; each page saves on its own
  ([#96](https://github.com/johnnyh1975/ha_sophos_fw/pull/96)).
- **A switch shows the new state at once,** with an hourglass until the
  firewall has applied it, and flips back if that fails
  ([#98](https://github.com/johnnyh1975/ha_sophos_fw/pull/98)).
- **Port forwards** are a new data source, off by default
  ([#106](https://github.com/johnnyh1975/ha_sophos_fw/pull/106)).
- **With SNMPv3, the repair notice "SNMP agent not answering"** names the
  SNMPv3 user instead of a community
  ([#108](https://github.com/johnnyh1975/ha_sophos_fw/pull/108)).

## To 1.4.0b2 (from 1.4.0b1)

What to do:

- **A user without admin rights can no longer switch rules, web filter
  policies, wireless networks or IPsec connections, or run the six actions**
  ([#79](https://github.com/johnnyh1975/ha_sophos_fw/pull/79)). If such a
  user does this from a dashboard today, give the account admin rights, or
  let an automation do it: automations are not checked. The user guide says
  what the check does not cover, under
  [Who can make changes](USER_GUIDE.md#allow-changes).

What you may notice:

- **A new setup asks less** and starts with *Allow changes* off and the
  default polling. Existing entries keep their settings.
- **A new entry is named after the firewall's hostname**, not its IP
  address. Existing entries keep their name.

## To 1.4.0b1 (from 1.3.x)

What to do:

- **Home Assistant 2025.8 or newer is required** (was 2025.5). HACS does
  not offer 1.4 to older installs; they stay on 1.3.x.

What you may notice:

- **Your setup stays on SNMPv2c.** To switch to SNMPv3, create an SNMPv3
  user on the firewall under *Administration → SNMP*, then choose SNMPv3
  under *Configure*.
- **With SNMPv3 and AES, a `CryptographyDeprecationWarning` appears in the
  log on every SNMP poll.** It is harmless, comes from the SNMP library Home
  Assistant pins, and is gone from 1.4.0b3 on
  ([#92](https://github.com/johnnyh1975/ha_sophos_fw/pull/92)).

## To 1.3.0 (from 1.2.x)

What you may notice:

- **A failing write takes longer to report.** A write now has up to 60
  seconds instead of 20, and is then read back up to six times, 5 seconds
  apart. An automation that waits for a switch or an action may wait longer
  when the firewall is slow.

## To 1.2.0 (from 1.1.x)

Check an automation if it uses one of these:

- **Interface sensors with SNMP show the real link**: a port without a
  cable or link is *Disconnected*, even when it is switched on in the
  firewall.
- **The *Trigger backup* button is gone.** It could switch scheduled
  backups off.
- **DHCP sensor attributes:** `lease_range` is replaced by
  `default_lease_time` and `max_lease_time`.
- **Switching a rule or web filter policy takes longer**, roughly 15 to 30
  seconds: the whole object is read, changed, written back and read again.

Details: [release notes 1.2.0](https://github.com/johnnyh1975/ha_sophos_fw/blob/main/release-notes/v1.2.0.md).

## To 1.1.0 (from 1.0.x)

Many states and attributes changed: *Uptime* became *Last boot*, several
states are lower case now, and entities are *unavailable* after a restart
until their first poll. Read *Changes that can affect automations* in the
[release notes 1.1.0](https://github.com/johnnyh1975/ha_sophos_fw/blob/main/release-notes/v1.1.0.md)
before updating.
