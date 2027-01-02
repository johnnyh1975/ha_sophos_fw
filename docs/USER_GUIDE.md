[Sophos Firewall](../README.md) › User guide

# Sophos Firewall – user guide

From an empty Home Assistant to a firewall you can watch and, if you want,
switch. Every entity, option and action in detail is in the
[reference](REFERENCE.md).

Some sections apply only to part of the setups. They say so at the top:

- **with SNMP**: SNMPv3 or SNMPv2c is set up;
- **with *Allow changes***: the option is on;
- **XGS hardware**: not on the virtual appliance (SFVH).

⚗️ marks what is built from Sophos documentation, the MIB or the Sophos SDK
but not yet checked on a real firewall.

The menu paths on the firewall are those of the English SFOS 22 interface.

## Contents

1. [Before you start](#1-before-you-start)
2. [Add the firewall](#2-add-the-firewall)
3. [Find your way around](#3-find-your-way-around)
4. [Tailor it in the options](#4-tailor-it-in-the-options)
5. [Block sites and devices](#5-block-sites-and-devices)
6. [Automations](#6-automations)
7. [Troubleshooting](#7-troubleshooting)
8. [Remove the integration](#8-remove-the-integration)

---

## 1. Before you start

### The XML API (required)

1. **Backup & firmware → API:** enable "API configuration" and enter the Home
   Assistant IP address under "Allowed IP address". If this is missing, the
   firewall answers with status 532 or 534 (or HTTP 403); the integration then
   shows a repair notice.
2. **Administration → Device access:** allow HTTPS for the zone that Home
   Assistant is in. The API runs on the port of the web admin console,
   usually 4444.
3. **An administrator** for the setup. With a full administrator, Home
   Assistant creates its own account with only the rights it needs and does
   not store the administrator's login.

If you would rather make the account yourself, create an administrator with a
read-only profile: *Rules and policies*, *Objects*, *Network* and *Web &
content filter* on **Read-only**, and **Read-write** for the areas Home
Assistant is to change. Which area opens what:
[Reference, Firewall APIs used](REFERENCE.md#firewall-apis-used).

### SNMP (optional, recommended)

**Applies to:** accounts you make yourself. With its own account, Home Assistant
also creates the SNMPv3 user, turns the SNMP agent on and offers to allow SNMP
for its address.

SNMP adds what the XML API does not offer: system statistics, traffic,
services, licenses, VPN, hardware and cluster data. The integration speaks
**SNMPv3** (recommended) or SNMPv2c. SNMPv3 checks a user and password and
encrypts the traffic; SNMPv2c sends the community name in clear text, so
anyone on the network path can read it.

1. **Administration → SNMP:** enable the SNMP agent, then either
   - **SNMPv3:** create an SNMPv3 user with **Accept queries** turned on:
     the integration only queries. SFOS also saves a user that only sends
     traps ("You must turn on queries or traps."), and such a user gets no
     answer. The firewall offers the authentication algorithms MD5, SHA256
     and SHA512 and the encryption algorithms AES, DES and None; SHA256 or
     SHA512 with AES is the safe choice. There is no authorized host to
     enter: the field is active only while **Send traps** is on, and the
     Sophos online-help correction says the list applies to traps only
     ([Sophos Community](https://community.sophos.com/product-documentation/i/feedback/snmpv3-online-help-correction);
     seen on SFOS 22.0.1 MR-1 and 22.0.3 MR-3, #108). Access is limited by
     the user's credentials and by *Device access* (step 2); or
   - **SNMPv2c:** create a community under "SNMPv1/v2c". The community name
     is the community string. Enter the Home Assistant IP as the authorized
     host and allow queries.
2. **Administration → Device access:** allow SNMP for Home Assistant, best with an
   exception rule for its address only (source zone, an IP host with its address,
   service SNMP). Allowed for the whole zone, every device there can ask.

User names, passwords and the community name must be entered exactly as on
the firewall; they are case-sensitive.

---

## 2. Add the firewall

Install the integration first ([installation](../README.md#installation)).
Then *Settings → Devices & services → Add integration → "Sophos Firewall"*.

### Step 1: the connection

| Field | Meaning |
|---|---|
| Host | IP address or hostname of the firewall. A pasted address such as `https://firewall:4444/webconsole/…` works too: the integration takes the host and sets the port from it |
| API port | Port of the web admin console, default 4444 |
| Username, Password | a full administrator, only for the setup, or the account you made for Home Assistant ([before you start](#the-xml-api-required)) |
| Verify TLS certificate | leave off with the firewall's self-signed certificate; turn on if the firewall uses a certificate that Home Assistant trusts |

The connection is checked at once. Wrong credentials, an unreachable firewall,
and an untrusted certificate are reported in the form. If the firewall does not
allow API access yet, a page shows the address to enter there and tries again
with the data you entered.

### The firewall's certificate

*Applies to:* "Verify TLS certificate" off.

Before the password is sent, the integration shows the certificate the
firewall presents, as its SHA-256 fingerprint:

<img src="images/setup-certificate.png" alt="Confirm the firewall's certificate: its SHA-256 fingerprint and where to compare it" width="450">

Compare it with the firewall. Some versions show the fingerprint in the web
admin console under **Certificates**, at the certificate of the admin console
(by default ApplianceCertificate): 22.0.1 does, 22.0.3 does not. If yours does
not, run the command the page shows on a computer in the firewall's network, not
on this Home Assistant. If it matches, submit. Home Assistant remembers the certificate and connects
only to a firewall that presents it, so nothing on the network path can pose
as the firewall later. When the certificate changes, Home Assistant asks
again ("certificate changed" in [Troubleshooting](#7-troubleshooting)).

If Home Assistant already trusts the certificate, for example one from Let's
Encrypt, the step suggests turning "Verify TLS certificate" on instead. This
needs the firewall's name as host, the one in the certificate; with its IP
address the certificate is remembered instead.
A certificate from elsewhere, such as another Let's Encrypt client or a
company CA, works the same way once you select it as the admin console
certificate under **Certificates**. The name has to resolve, from Home
Assistant, to an address where the firewall answers on the API port:
preferably its LAN address, through local DNS. A public name that points to
the WAN address works too, but only while that address stays the same.
Verification keeps working when the certificate is renewed; a remembered
certificate has to be confirmed again after every renewal.

### Step 2: what Home Assistant may do

**Applies to:** a login that is a full administrator. With an account you made
yourself, go on with [the next section](#with-an-account-you-made-yourself).

Home Assistant looks at the firewall, which can take a minute, and then shows
what it will create:

<img src="images/setup-scope.png" alt="What may Home Assistant do: view only, or view and switch, and what to set up besides" width="450">

- **View only** or **View and switch**. The second also turns
  [*Allow changes*](#allow-changes) on.
- **Details:** for *View and switch*, what Home Assistant may change, one by one,
  and the only IPv4 address the account may log in from. In a container or behind
  another router, enter the address the firewall sees. Starting a backup of the
  firewall is not ticked: it takes a tick of its own.
- **Report failed sign-ins of administrators (syslog)** adds a syslog server on
  the firewall that sends its admin events to Home Assistant. Off by default.
  What it brings: [syslog](#syslog).
- **Receive NetFlow** adds a NetFlow server on the firewall that sends to Home
  Assistant. Off by default. What it brings: [NetFlow](#netflow).
- **Other ways:** without SNMP, with an account you made yourself, or with the
  administrator you entered. The last one stores its password and is not
  recommended.

If the firewall does not allow SNMP in Home Assistant's zone yet, a page asks
whether you want the system values: CPU, memory, services, VPN connections,
hardware health and licenses.

<img src="images/setup-snmp.png" alt="Show system values: yes, only for Home Assistant, or no, without system values" width="450">

- **Yes, only for Home Assistant** adds an exception rule for its address. The
  zone stays closed for all other devices.
- **No, without system values** sets up nothing for SNMP. You can do it later:
  *⋮ → Reconfigure → Set up system values (SNMP)*.

The page does not come where SNMP is allowed already. If Home Assistant's address
is in no network of the firewall, for example behind another router, it asks
whether to try. If SNMP stays silent then, you can name the zone Home Assistant
comes in through, and the exception rule is made there. The zone to the internet
is never offered.

With syslog ticked, the next page asks for UDP or TLS. The page after has the
ports, with the usual ones filled in: 5140 for syslog over UDP, 6514 over TLS and
2055 for NetFlow. Then a page for each shows exactly what Home Assistant will add
on the firewall. Nothing is written before you confirm it.

<img src="images/setup-transport.png" alt="How syslog arrives: UDP or TLS" width="450">

With TLS that page also asks for the certificate: one that Home Assistant
creates (the default), or [your own](#your-own-certificate-for-syslog).

<img src="images/setup-reception.png" alt="Ports of Home Assistant: the syslog port and the NetFlow port, both filled in" width="450">

<img src="images/setup-preview.png" alt="Preview: the NetFlow server to add, its address and port, and the servers that stay" width="450">

Home Assistant then creates, checks and uses:

| On the firewall | Name |
|---|---|
| Administrator | `homeassistant` |
| Admin profile with only the rights needed | `Home Assistant` |
| SNMPv3 user (SHA256, AES) | `homeassistant` |
| Exception rule under *Device access*, if you said yes | `Home Assistant SNMP` |
| IP host for that rule, with Home Assistant's address | `Home Assistant` |

If a name is taken, it picks another and shows it. It generates the passwords and
never shows them. If something fails, or you close the dialog before the
last page is submitted, Home Assistant takes back what it created. The same
happens when a page waits longer than 15 minutes, also if only the browser was
closed. What it could not remove is named in a repair notice, and so is what a
restart of Home Assistant in the middle of the setup left behind.

If SNMP does not answer, you can finish without it. Home Assistant then takes
back the SNMP user and its other changes for SNMP, and keeps the account. The
same goes for syslog, if no line arrives, and for NetFlow, if its server could
not be added.

The account can log in only from Home Assistant's IPv4 address. If Home
Assistant reaches the firewall over IPv6, this can't work: enter the firewall's
IPv4 address, or make the account yourself. SFOS has no such limit for the
SNMPv3 user ([#108](https://github.com/johnnyh1975/ha_sophos_fw/issues/108));
the exception rule is what limits SNMP to Home Assistant's address. With
another address, Home Assistant needs a new account: it then replaces the rule too.

Tested on two firewalls with SFOS 22.0.3: a virtual appliance and a factory-fresh
XGS. ⚗️ The pages that appear when SNMP is refused or stays silent have only run
against the simulated firewall. The exception rule was measured on an XGS with
SFOS 22.0.3 ([#325](https://github.com/johnnyh1975/ha_sophos_fw/issues/325)), not
on a virtual appliance, nor next to other exception rules for SNMP.

#### With an account you made yourself

Home Assistant uses the account as it is and creates nothing on the firewall. It
first checks what the account can read, which takes 10 to 30 seconds:

- **It can read everything needed:** choose **View only** or **View and switch**.
- **Some areas are closed:** a list marks each area with ✅ or ❌ (❓ if it could
  not be checked) and says how to open one. Change the profile on the firewall,
  then choose **Check again**; the dialog can stay open meanwhile. Or continue
  without these areas.
- **Nothing Home Assistant shows can be read:** open at least one of the first
  three areas in the list, or log in with another account.

From each of these pages you can also let Home Assistant create its own account,
with a full administrator's login that is not stored.

Areas you continue without are not read, and *Check the connection* doesn't
count them as missing. To add one later, open it on the firewall first, then turn
on its data under [Data and intervals](#data-and-intervals).

What the account may change can't be checked without changing something. If the
right is missing, the first attempt fails and the message names the area.

Tested on SFOS 22.0.1 MR-1 with a closed area that was opened meanwhile. ⚗️ Going
on without an area has only run against the simulated firewall.

### Step 3: SNMP

**Applies to:** an account you made yourself, or the administrator you entered.

- **SNMPv3 (recommended)**: checks a user and password and encrypts the
  traffic.
- **SNMPv2c**: sends the community name in clear text.
- **Without SNMP**: only the XML API. You can add SNMP later under
  *Configure*.

SNMPv3 and SNMPv2c ask for the credentials of that version:

| Field | Meaning |
|---|---|
| User name, authentication algorithm and password | SNMPv3: the user as set up on the firewall (default algorithm SHA256) |
| Encryption algorithm and password | SNMPv3: AES (default), DES or None; with None there is no encryption password |
| Community string | SNMPv2c: the name of the community on the firewall |

The agent is queried before the entry is created. A wrong SNMPv3 user name or
authentication password or algorithm is reported as such. A wrong encryption
password or algorithm is not: the firewall does not answer at all, which looks
like an agent that cannot be reached, so that message names both causes.

### Done

<img src="images/setup-done.png" alt="Confirm to finish: the account, its profile, the SNMPv3 user, and what was read with it" width="450">

With its own account, the page shows what was created and what could be read with
it. Submit it to keep the account. If the firewall reports an API version nobody
has tried the integration with yet, a page says so; nothing is blocked.

The entry is named after the firewall's hostname (the IP address if the
hostname can't be read). A new firewall starts with the default intervals and
data sources, and with **changes off** unless you chose *View and switch*. Change
all of it under *Configure* ([options](#4-tailor-it-in-the-options)).

---

## 3. Find your way around

*Settings → Devices & services → Sophos Firewall → the firewall's device*:

<img src="images/device-page.png" alt="The device page: sensors, configuration switches and diagnostics" width="560">

- **Sensors:** interfaces, traffic, CPU, RAM and disk, DHCP servers, VPN
  connections, the web filter's default action, summaries of services and
  licenses.
- **Configuration** (with *Allow changes*): a switch per firewall rule, web
  filter policy, IPsec connection and, ⚗️, wireless network. Without *Allow
  changes*, read-only sensors show the rules and wireless networks instead.
- **Diagnostic:** last boot, versions, and on XGS hardware temperatures, fans
  and power supplies.
- **Port forwards** (with the "Port forwards" source, off by default): a
  device of its own, *Ports*, that shows which servers and services the NAT rules
  forward to, and how many are open now. With *Allow changes*, a switch per
  server closes and opens its forwards, and a select ⚗️ opens them for a
  while (30 minutes to 24 hours), with a *Closes* sensor next to it.
  Home Assistant does the closing, not the firewall: while Home Assistant is
  off, the server stays open past its time.
  Servers ticked as *Protected port forwards* get none. What counts as open, and what a switch changes:
  [port forwards](REFERENCE.md#port-forwards).
- **Disabled entities:** each service and each license on its own, CPU cores,
  traffic totals, counters and more start disabled. Turn on what you need:
  *+ … disabled entities* on the device page, then the entity → ⚙ →
  *Enabled*.

Entity IDs start with the firewall's hostname, such as
`sensor.myfirewall_sensor_cpu_usage`. The full list:
[entities](REFERENCE.md#entities).

**Right after a start,** the XML entities show *unavailable* for about 35
seconds: the firewall answers one request at a time, each in several seconds.
Traffic rates appear after the second reading, 30 seconds later.

---

## 4. Tailor it in the options

*Settings → Devices & services → Sophos Firewall → Configure* opens a menu.
Each page returns to it when you submit. Change as many pages as you like,
then choose **Save and close**: everything is saved at once, and the
integration reloads once. Until then the menu names the pages with unsaved
changes. Closing the dialog without *Save and close* discards them. One exception: creating a block rule or a MAC list under *Parental
control* saves everything and closes the dialog by itself.

A page shows its main settings; the rest is in sections you fold out. A
section is open from the start when something in it is set: when something is
ticked or filled in, and on *Data and intervals* when something differs from the
default.

<img src="images/options-menu.png" alt="Options: Allow changes, Parental control, Data and intervals, SNMP, Syslog, NetFlow, Check the connection, Save and close" width="450">

### SNMP

The same choices as in [setup](#step-3-snmp):

- **SNMPv3** or **SNMPv2c** opens the credentials for that version. Password
  fields stay empty: leave them empty to keep the stored passwords. Changed
  settings are tested when you submit the page. Installs from before 1.4 use SNMPv2c
  until you choose SNMPv3 here.
- **Without SNMP** turns SNMP off once you save. The SNMP entities are
  removed; the credentials stay stored, so turning SNMP on again needs no
  retyping.
- **Back** returns to the menu and changes nothing.

### Allow changes

<img src="images/options-allow-changes.png" alt="Allow changes: the main switch, and the section Who can switch? folded out" width="450">

Off by default. Creates switches for firewall rules, web filter policies,
wireless networks and IPsec connections, and enables the
[actions](#5-block-sites-and-devices). The firewall account needs write
permission for them. An account Home Assistant created shows entities only for
what it may change; add more under
[*Reconfigure*](#change-the-connection-or-the-account). The page names what the
account was set up without. If that account may only
read, the page says so, and leads there when you tick *Allow changes*. The other
way round, *View and switch* under *Reconfigure* turns *Allow changes* on, and
*View only* turns it off.

**Backup now** is a button that makes the firewall back up at once, with the
backup settings stored there: local, FTP or e-mail. Nothing in them changes. The
request was tested on real firewalls with FTP and e-mail, the button itself
on SFOS 22.0.3 with e-mail. With e-mail, the firewall reports success even if the mail does not arrive:
send a test mail first, under *Administration → Notification settings*, and look
for the first backup yourself.
The built-in mail server delivers directly over port 25, which often fails from a
home connection; an external mail server avoids that.

**Turning it off undoes nothing.** Every change Home Assistant made stays on
the firewall: blocked devices stay blocked, and the switches that showed it
disappear. Allow them first if that isn't what you want. The same applies to
removing the integration.

**Who can make changes.** Home Assistant administrators can use the switches
and actions that change the firewall. On the same page, in the section *Who can
switch?*, **Also allowed for** lists everyone without admin rights; tick the people who may use them too,
for example a partner who blocks the kids' tablet in the evening. The list
is per firewall, nobody is ticked by default, and the section is missing when
every user is an admin. Anyone else who tries gets the message "Only a Home
Assistant administrator, or someone an administrator allowed under *Allow
changes*, can change the firewall". Automations still work, also when someone
without admin rights starts one, for example with a button. A script runs
with the rights of the person who started it.

What this does not cover:

- **The right belongs to the account, not the device.** A child signed in
  with a ticked partner's account can switch, too.
- **It covers this integration's switches and actions only.** Home Assistant
  has no permissions per entity; a ticked user gets no other rights.
- **Any user can run any automation** (`automation.trigger`, also from the
  automation's page), and Home Assistant then skips its conditions. So a
  non-admin can run an automation that lifts a block, and the firewall change
  goes through. An automation that lifts a block should either work out the
  state it sets, as the [blueprints](#blueprints-for-blocking-by-mac) do, or
  refuse manual runs with a check at the top of its actions. A manual run has
  no trigger platform:
  ```yaml
  actions:
    - condition: template   # refuse manual runs (automation.trigger)
      value_template: "{{ trigger.platform is not none }}"
    - action: sophos_firewall.remove_from_rule
      # ...
  ```
- **A helper that drives a block can be toggled by every user who sees it.**
  That is the point of *Block devices with a switch*: the automation reacts
  to the helper, and the admin check doesn't cover the helper. For a device a
  child shouldn't control, use the schedule blueprint, or keep the helper off
  the child's dashboards.
- **Calls that carry no Home Assistant user are not checked**, such as from
  Apple Home through the HomeKit Bridge, or from most voice satellites. Leave
  the switches out of such bridges if that matters to you. Voice over IP calls
  run as a user without admin rights and are refused.

**A switch shows the new state at once, with an hourglass,** until the
firewall has confirmed the write: 10 to 60 seconds, sometimes longer. If the
write fails, the switch flips back and says why. Tapping again in the
meantime doesn't queue a second write: the same state joins the pending
write, and the opposite state replaces it if it hasn't gone out yet, or
follows it if it has. An automation that switches it waits for the
confirmation, as before.

### Parental control

**Applies to:** with *Allow changes*.

An *Internet access* switch for each child or device, with no blueprint
and no automation. The page is always in the options menu; it needs *Allow
changes*, and says so while that is off.

<img src="images/parental-control.png" alt="A family dashboard: an Internet access switch and a pause button for each child, and the logbook of who changed what" width="400">

*An example with Home Assistant's own cards: tiles for the switches and the
pause buttons, a logbook card below.*

**Before you start:** turn on *Allow changes* and choose *Save and close*,
then open the options again. Parental control needs two things: one block
rule, and the devices of each child. Home Assistant can create both, or you
pick what is already on the firewall. Without a block rule, the page
*Parental control* takes you through it:

**1. The block rule**

- **Make me a block rule** creates one: a name (*Home Assistant parental
  control* by default), from zone LAN to zone WAN (preselected, you can
  choose others), action *Drop*, at the top of all rules, switched off,
  without logging. It covers IPv4 only: where your network also gives the
  devices IPv6 internet, a blocked device can still get online over it.
- **I already have a block rule** picks one from the firewall's rules. Make
  it for Home Assistant alone, e.g. "HA Parental control": action *Drop* or
  *Reject*, source zone LAN, destination zone WAN (or what is to be blocked),
  **at the top of all rules**, switched off, no source networks.

Either way, Home Assistant manages the rule's source networks and turns it on
and off; change nothing else in it on the firewall.

**2. The children**

- **Create a MAC list for a child** puts a child's devices into one list:
  a name ("Anna"), devices Home Assistant knows a MAC address of, and
  addresses you type. A device that is also a MAC host under another name
  shows both names. Phones and tablets use a private Wi-Fi address for each
  network: take the one the device shows for your network, and set it to
  fixed, not rotating.
- **Choose existing MAC hosts or lists** takes those you made under *Hosts
  and services → MAC host*: a MAC list per child (tablet, phone, console), a
  single MAC host for a shared device such as the TV. Home Assistant can also
  create single MAC hosts, with
  [`create_mac_host_from_device`](#block-a-device-by-its-mac-address).

**3. Save.** What Home Assistant creates is on the firewall **at once**, so
it is saved at once, too, with any other change made in the same dialog, and
the dialog closes. After making the rule, open the options again for the
children. A new MAC list gets its switch right away; open the options again
for the next child. If you pick existing objects instead, you get to the
settings below: submit them, then choose *Save and close*.

A name the firewall already has is refused: choose another one, or pick the
existing rule or list. If the firewall refuses for another reason, the page
shows its answer. If Home Assistant's own account lacks a right for it, a page
says which one before anything is created, and leads to *Reconfigure*, where it
is ticked already.

**Later,** the page offers *Add a child*, *Choose children and switches* (the
settings) and *Change the block rule*. If *Allow changes* is ticked but not
saved yet, it offers only *Choose children and switches*.

**Who is blocked?** The *Internet access* switch of a MAC list names the
list's devices in its attributes. A device with a MAC host of its own shows
on its *MAC address* sensor which lists it is in and what blocks it now.

**The settings:** the block rule, and the MAC lists and MAC hosts that get a
switch. The lists show their number of addresses. A device that is also in a chosen MAC list is
refused: its own switch could show "allowed" while the list blocks it, so
choose either the device or the list. Picking a rule turns on reading
firewall rules and MAC hosts. An empty *Block rule* turns parental control
off and removes the switches. If a change would leave a child blocked in the
old rule (another rule, a child taken off the list, parental control off),
the page refuses to save and names who: turn their switches on first.
The same goes for a child that is allowed only for a while: end that first
with a tap on their switch, otherwise the block would never come back.
In the section *Pause and select*, *Pause length* sets how long the pause button
blocks (60 minutes by default); *Select per child* adds the select described
below.
The same check runs when all switches would go: when you turn *Allow
changes* off, turn off reading the firewall rules or MAC hosts, or take the
right for the rules from Home Assistant's account.
*Remove the integration and its account* asks for the same. Home Assistant's
own *Delete* and *Disable* can't be refused: a child blocked then stays blocked,
and a running pause or "allowed for a while" never ends. Allow everyone first;
otherwise a repair notice names who is left.

**The switch.** Each chosen list or host gets **Internet access** on its
device (e.g. `switch.anna_internet_access`): on means allowed. Turn it off
on a tile, with Assist ("turn off Anna's internet access") or on the watch.
Like the other switches it shows the new state at once with an hourglass and
flips back if the firewall refuses. Who may switch is set under [*Allow
changes*](#allow-changes).

- **For a while:** each child also gets a **Pause internet** button
  (`button.anna_pause_internet`): it blocks for the pause length and allows
  again when the time is up. With *Select per child* on, a select **Internet**
  (`select.anna_internet`) offers Allowed, Blocked, Blocked for 30 minutes,
  1 hour or 2 hours, Allowed for 30 minutes or 1 hour. In automations and
  scripts, the action [`set_internet_access`](REFERENCE.md#actions) takes any
  duration from 1 minute to 7 days. The switch shows the end time in its
  attribute `until` and keeps it across a restart; if the time ran out while
  Home Assistant was down, the change is undone right after the start. A tap
  on the switch cancels the timer. Once a poll shows the state already
  changed back, for example on the firewall, the timer ends, and a later
  change on the firewall stays. If the firewall refuses the change at the end time, it
  is tried again after the next successful poll, then about every five
  minutes.
- **What a blocked device shows** is often not "no connection". The firewall
  may answer HTTPS itself: apps then report a certificate error, and a
  browser shows the firewall's block page behind a warning (seen on SFOS
  22.0.1). Its text is set on the firewall under *Web → User notifications*,
  for every block page of the firewall, not just this one. A line like
  "Paused at home, ask a parent" saves questions. The warning goes away once
  the firewall's certificate authority is
  [installed on the device](https://docs.sophos.com/nsg/sophos-firewall/21.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Certificates/HowToArticles/CertificatesDownloadCAForWebFiltering/index.html).
- **Who is offline now:** the sensor **Internet blocked** on the firewall
  device (`sensor.myfirewall_parental_blocked`) counts the blocked lists and
  hosts and names them, by their device names, in the attribute `blocked`.
  It counts only while the rule is on.
- **The first block turns the rule on, the last unblock turns it off,** in
  the same write. A rule without source networks would apply to every device,
  so it is never left on without them.
- **The logbook says who did it,** e.g. "Anna: Internet access blocked",
  triggered by a person or an automation. Only changes the firewall
  confirmed appear there.
- **Repair notices** say when blocking can't work as the switches show: the
  rule is gone, it is off while someone is blocked, its action doesn't drop or
  reject, it is not the first rule, it holds objects not chosen here, or it is
on without any source and so blocks everyone. They
  are checked after each read of the firewall rules (every 10 minutes by
  default) and disappear once fixed.
- **Directly connected networks only,** as with [blocking by
  MAC](#block-a-device-by-its-mac-address).
- **What was tested on a real firewall:** on SFOS 22.0.1 MR-1, creating the
  rule and a MAC list, blocking a device in it and allowing it again, and in
  Home Assistant the switch, the pause, the select and the *Internet blocked*
  sensor ([#150](https://github.com/johnnyh1975/ha_sophos_fw/issues/150#issuecomment-7949492136)).
  On SFOS 22.0.3, the same change of the rule with a script. ⚗️ The
  `set_internet_access` action, overlapping pauses, a timer across a restart
  and the repair notices are so far tested against the test fakes only.

### Data and intervals

What is read from the firewall, by topic: *Network*, *Rules and web filter*,
*VPN and wireless*, *System*. The SNMP sources appear only with SNMP on. Turn
off what you don't need: the firewall gets fewer requests, and the entities of
a source you turn off are removed; turn it on again and they come back.

**Before you turn on *Port forwards*:** with *Allow changes* on, each server gets
a switch as soon as you save. To protect one first, for example Home Assistant's
own remote access, save with *Port forwards* on and *Allow changes* off. Then
tick the server under *Allow changes → Protect servers* and turn *Allow changes*
on.

The intervals are in the last section. The defaults suit
most installations; the XML API is slow, so short XML intervals mostly keep
the firewall busy. A value outside its range is refused with the allowed
range, and the section opens so you can correct it.

<img src="images/options-data.png" alt="Data and intervals: a section for each topic and one for the intervals, Rules and web filter folded out" width="450">

Every source with its default, and every interval with its range:
[options](REFERENCE.md#options).

### Check the connection

Says what works and what is missing on the firewall, and what to do about it:
the login, the rights of the account, SNMP, and whether this API version has been
tried before. It only reads. After a firmware update of the firewall the check
runs by itself once, and a repair notice tells you if something no longer works.

### Syslog

⚗️ The firewall can send its log lines to Home Assistant, which then reports
**failed sign-ins of administrators**. Off by default. Three entities appear on
the firewall's device:

- **Failed admin sign-ins** fires after three failed sign-ins from one address
  within five minutes, then pauses for 15 minutes for that address. It shows the
  address, the number of attempts and the service, never the user name: people
  type a password there by mistake.
  With a made-up user name somebody can put a false address into the log line:
  the firewall writes the name down as typed. Home Assistant shows no address
  and no service where it can tell. It can't always tell, least of all over
  TLS, so don't let an automation act on such an event alone, for example by
  blocking the address.
- **Last failed admin sign-in from** shows the address of the latest such event,
  also after a restart. *Unknown* until the first event, and when the address of
  the latest one is in doubt.
- **Syslog reception** shows whether lines arrive. After an hour without one it
  turns off, and a repair notice says what to check.

<img src="images/options-syslog.png" alt="Syslog: receive it, over UDP or TLS, the port, and a section for another sender address" width="450">

**The easy way:** the tick in the [setup](#step-2-what-home-assistant-may-do), or
later *Configure → Syslog → Set up, also on the firewall*. It asks once
for an administrator, then only for UDP or TLS, the port and Home Assistant's
address, shows what it will write and changes both sides together: a new server
replaces the one Home Assistant made before. Home Assistant's account stays as
it is, also one you made yourself. Log types you ticked yourself on the replaced
server are gone then.

<img src="images/options-syslog-firewall.png" alt="Where the firewall sends: the port and Home Assistant's address" width="450">

**A message on your phone:** the blueprint
[Message about failed admin sign-ins](../blueprints/automation/sophos_firewall/failed_admin_login_notify.yaml)
⚗️ sends the address, the number of attempts and the service, in your own words
if you like. Pick the event entity and, for the phone, a notify action. *Run* in
the automation's menu shows what the message looks like.

[![Import blueprint](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fjohnnyh1975%2Fha_sophos_fw%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fsophos_firewall%2Ffailed_admin_login_notify.yaml)

**Turning it off:** *Configure → Syslog → Turn off, also on the firewall* asks
once for an administrator, removes the server Home Assistant added and its
certificate authority, and stops receiving. The account stays as it is. The
entry is there only if Home Assistant added the server.

If you changed other option pages before, Home Assistant asks whether to save
them first. A Home Assistant that can't open those pages from the options shows
a page that names the entry under *⋮ → Reconfigure* instead.

**By hand:**

1. *Configure → Syslog → Only in Home Assistant*: turn on *Receive syslog* and choose transport and port.
   Then *Save and close*.
2. On the firewall, under **System services → Log settings**, add a syslog
   server with Home Assistant's IP address, that port and the format **Standard
   syslog protocol**, and tick **Admin events** for it. SFOS takes five syslog
   servers at most. Without *Admin events* there are no failed sign-ins to
   report, and a quiet firewall gets the notice about missing lines: these
   events include Home Assistant's own logins, which keep the check quiet.

With TLS, the options also show a certificate authority to import on the
firewall, and the steps in their order.

**UDP or TLS?**

- **UDP** is simple but not encrypted, and anyone in the network can send a line
  in the firewall's name.
- **TLS** is encrypted, and the firewall checks Home Assistant's certificate.
  But the firewall connects only when its syslog server is saved, and otherwise
  about every 45 minutes. After a restart of Home Assistant, or while a dialog
  uses the same port, the lines until then are lost. If Home Assistant gets
  another address, the certificate has to be made and imported again.
  The last line of a burst can arrive up to a second later than over UDP.

**In a container,** publish the port, for UDP or TCP. The firewall must reach
Home Assistant directly, and Home Assistant must see the firewall's own address
as the sender: lines from any other address are ignored. If the firewall sends
from another address than the one you set up, enter it in the section *Firewall
sends from another address*.

Home Assistant does not store the lines. What you change under *Only in Home
Assistant* does not reach the firewall: a new port has to be changed there as
well, and turning syslog off there leaves the server on the firewall.

⚗️ Adding the syslog server, UDP and TLS were measured on SFOS 22.0.3 with a
script. The setup itself has added it over TLS on one firewall (22.0.3), and the
options have set it up and turned it off there; over UDP only on the simulated
one. Of the failed sign-ins, one over the API has been seen as a real line, and three wrong
ones at the web admin console gave the event with the right address (22.0.3,
over TLS).

#### Your own certificate for syslog

*Applies to:* syslog over TLS, if you run a certificate authority of your own.
Otherwise leave the choice at the certificate Home Assistant creates.

⚗️ Several devices can then use certificates of one authority. Home Assistant
asks for three files in PEM format:

| File | What it has to be |
|---|---|
| Certificate | The common name (CN) is Home Assistant's IPv4 address, exactly as the firewall's syslog server has it. Alternative names (SAN), if it has any, have to include that address as an IP address; best give it both. Signed by the authority itself with SHA-256 or better, not by one in between. With an extended key usage, it has to include `serverAuth`. |
| Private key | Belongs to the certificate; RSA with at least 2048 bits, or EC (P-256, P-384 or P-521). If it is encrypted, enter its password; Home Assistant does not store that. |
| Certificate of the authority | The top one, which signed itself. The firewall needs it to trust the certificate. The authority's key is not needed: keep it to yourself. |

Home Assistant checks that they belong together and are valid before anything is
written. The setup adds the authority to the firewall like the one Home Assistant
makes, and removes it again with the syslog server.

**Renewing it:** 30 days before the certificate or its authority ends, a repair
notice says so. Make a new certificate with the same authority and upload it under
*Configure → Syslog → Replace the certificate*. Nothing changes on the firewall,
but it may take up to 45 minutes to connect again; it connects at once if you save
its syslog server there once more. Another authority needs *Set up, also on the
firewall*.

Only tried on the simulated firewall so far. On SFOS 22.0.3 a certificate of this
kind was measured with RSA and the address both as its name and as alternative
name; EC keys, or a certificate without alternative names, were not.

### NetFlow

⚗️ The firewall can report its connections to Home Assistant as NetFlow. **So
far, Home Assistant only shows whether it arrives**, in the sensor *NetFlow
reception*. It does not evaluate or store the connections. Off by default.

**The easy way:** the tick in the [setup](#step-2-what-home-assistant-may-do), or
later *Configure → NetFlow → Set up, also on the firewall*. That
and *Turn off, also on the firewall* work as for [syslog](#syslog).

The firewall keeps all its NetFlow servers in one list, five at most. Home
Assistant writes the whole list, with your other servers unchanged, and only if
it is still what the preview showed. Don't change the list in the web admin
console meanwhile: a change saved in between would be overwritten.

**By hand:**

1. *Configure → NetFlow → Only in Home Assistant*: turn on *Receive NetFlow* and choose the port, 2055 by
   default. It must differ from the syslog port. Then *Save and close*.
2. On the firewall, under **Administration → NetFlow**, add a
   server with Home Assistant's IP address and that port.

**Only firewall rules with *Log firewall traffic* ticked send NetFlow.** Home
Assistant does not change any rule. After an hour without NetFlow the sensor
turns off, and a repair notice says what to check.

NetFlow is UDP and not encrypted. In a container, publish the port. If the
firewall sends from another address than the one you set up, enter it in the
section *Firewall sends from another address*.

⚗️ Adding, changing and removing the server was measured on SFOS 22.0.3 with a
script, and NetFlow v5 arrived afterwards. The setup itself has added it on one
firewall (22.0.3), and the options have set it up and turned it off there.

### Change the connection or the account

*⋮ → Reconfigure* opens a menu. Entities and their history are kept.

- **Change the connection:** host, port, login, TLS verification. Leave the
  password empty to keep the stored one, for example when only the address
  changed. With verification off, a certificate that differs from the remembered
  one is shown to confirm, as in [setup](#the-firewalls-certificate); turning
  verification on forgets the remembered certificate.
- **Let Home Assistant create its own account:** for a firewall that was set up
  with another login. Home Assistant creates and checks the account as in
  [setup](#step-2-what-home-assistant-may-do), then uses it instead. The account
  used so far stays on the firewall; remove it there if nothing else needs it.
- **Change what Home Assistant may do:** with an account Home Assistant
  created. The account and its password stay; Home Assistant changes the rights in
  the account's admin profile, and they count at once. If that fails, or you close
  the dialog before it is done, the old rights go back. Home Assistant makes a new
  account instead, and removes the old one, if you tick *Create a new account with
  a new password* or enter another address under *Details*, or if the account got
  another profile on the firewall. Rights you added to the profile by hand are removed. What works already (syslog, NetFlow,
  SNMP) keeps running; its tick is only for setting it up anew. *Backup now*, for
  example: choose *View and switch* and tick *Start a backup of the firewall* under
  *Details*.

  Tested on an XGS with SFOS 22.0.3: a right added and taken away again, with the
  same account and profile.
- **Turn syslog off, also on the firewall,** and the same for NetFlow: only if
  Home Assistant added that server, see [Syslog](#syslog).
- **Remove the integration and its account:** also with an account Home Assistant
  created, see [Remove the integration](#8-remove-the-integration).

All but the first ask once for a full administrator, which is not stored. If the
firewall's certificate was never confirmed (installs from before 1.5.0 with
verification off), it is shown first, before the password is sent.

- **Password rejected:** Home Assistant starts re-authentication by itself. If it
  created the account itself, it asks for a full administrator and makes a new
  one.

---

## 5. Block sites and devices

**Applies to:** with *Allow changes*.

Three pairs of actions change who is in a group or rule on the firewall. They
do not create rules or groups; you set those up once yourself. Only an
administrator, someone allowed under *Also allowed for*, or an automation can
call them
([who can make changes](#allow-changes)). What each action takes and
returns: [actions](REFERENCE.md#actions).

### Block a site

`sophos_firewall.block_url` / `unblock_url`

1. On the firewall, under *Web → URL groups*, create your own URL group, e.g.
   "HA Blocked Sites". Built-in groups cannot be changed.
2. In the web filter policy of the affected devices, set the group to
   "Block".
3. The action adds or removes a domain. According to Sophos, subdomains are
   included.

```yaml
action: sophos_firewall.block_url
data:
  config_entry_id: 0123456789abcdef0123456789abcdef
  url_group: HA Blocked Sites
  url: example.com
```

### Block a device by its IP address

`sophos_firewall.block_device` / `unblock_device`

1. On the firewall, under *Hosts and services → IP host group*, create an IPv4
   group, e.g. "HA Blocked Devices".
2. Create a firewall rule with this group as the source and the action "Drop"
   or "Reject", at the top of the rule list.
3. `block_device` adds the device to the group by its IPv4 address,
   `unblock_device` takes it out.

A device on DHCP needs a fixed address (static mapping); otherwise the rule
blocks the wrong device after an address change. Blocking by MAC avoids that.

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

You select the entry ID in the action editor with the "Firewall" field.

### Add a host to a rule, or take it out

`sophos_firewall.add_to_rule` / `remove_from_rule`

1. The rule already exists on the firewall, with at least one host object as
   its source, e.g. a rule "Kids internet" with the MAC host "Kids Tablet".
2. Pick the rule by its switch, and one or more MAC host devices (needs the
   "MAC hosts" source). `add_to_rule` adds them to the rule's source
   networks, `remove_from_rule` takes them out again. Several devices go
   into one change on the firewall, so blocking three tablets takes one
   write, not three.
3. The response says, per device, whether it had to change (`networks`), and
   overall (`changed`).

The action refuses two changes that would reverse the meaning of the rule:
adding to a rule with the source "Any", and a removal that would leave the
rule without a source object. Then nothing is changed, for none of the
devices.

```yaml
# let the Shelly and the TV reach the internet for a firmware update
action: sophos_firewall.add_to_rule
data:
  config_entry_id: 0123456789abcdef0123456789abcdef
  rule_entity: switch.myfirewall_switch_fwrule_iot_internet
  network_device:
    - 0a1b2c3d4e5f60718293a4b5c6d7e8f9   # Shelly Plug
    - 1b2c3d4e5f60718293a4b5c6d7e8f90a   # TV
```

Names can't be typed any more. An automation from before 1.6.0 that still has
`rule` or `network` stops with a message and changes nothing; see the
[upgrade notes](UPGRADING.md#to-160-from-150).

### Block a device by its MAC address

A block by IP address hits the wrong device after a DHCP address change. By
MAC address, it stays the same device. Set up once on the firewall:

1. Under *Hosts and services → MAC host*, create a MAC host for each device to
   be blocked, e.g. "Kids Tablet". Or let Home Assistant do it:
   `sophos_firewall.create_mac_host_from_device` with the device picked, or
   `create_mac_host` with its MAC address typed.
2. Create a **placeholder**: a MAC host "HA Block Placeholder" with an unused
   address, e.g. `02:00:00:00:00:00`.
3. Create a firewall rule "HA Blocked Devices" with the action "Drop" or
   "Reject" at the top of the rule list, with **only the placeholder** as the
   source. Use this rule only for blocking.

Then `add_to_rule` blocks a device (rule "HA Blocked Devices", object "Kids
Tablet"), and `remove_from_rule` unblocks it again.

- **Never remove the placeholder.** It is the reason the last real device can
  be unblocked again. Without it, that device would be the last source object,
  and the action refuses to remove it, because the rule would then apply to
  everyone and block everything.
- **Directly connected networks only.** The firewall only sees the MAC address
  of devices in networks it is directly attached to. Behind another router,
  everything arrives with that router's MAC.

### Blueprints for blocking by MAC

Two ready-made automations build on the MAC setup above. Import one with its
button, then pick the firewall, the blocking rule's switch and the device's
MAC host. They need *Allow changes* and the "MAC hosts" source.

| Blueprint | What it does | Import |
|---|---|---|
| [Block devices on a schedule](../blueprints/automation/sophos_firewall/block_device_schedule.yaml) | ⚗️ Blocks from a start time until an end time on chosen weekdays, also across midnight (e.g. 21:00 to 07:00). Outside the chosen days' windows the start and end times change nothing; a Home Assistant start, the firewall coming back, or a manual run set the scheduled state (unblocked, unless an overnight block from the day before is still running). A change the firewall doesn't confirm is reported like with the switch. | [![Import blueprint](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fjohnnyh1975%2Fha_sophos_fw%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fsophos_firewall%2Fblock_device_schedule.yaml) |
| [Block devices with a switch](../blueprints/automation/sophos_firewall/block_device_switch.yaml) | ⚗️ A toggle helper blocks the devices while it is on. Put it on a dashboard, and anyone in the household can block a device without the Sophos web interface. If the firewall doesn't confirm a change, a notification says so, in Home Assistant and, if you name a notify action, on a phone. | [![Import blueprint](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fjohnnyh1975%2Fha_sophos_fw%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fsophos_firewall%2Fblock_device_switch.yaml) |

- **Catching up:** when Home Assistant starts, and when the firewall is
  reachable again after an outage (30 seconds after its rule switch is back),
  both set the state that should apply right now. A device stays blocked or
  unblocked as the schedule or the helper says, even if Home Assistant or the
  firewall was down at the switching time, as after a power cut.
- **One rule per blueprint:** when a blueprint unblocks, it takes the device
  out of its rule, even if something else put it there. If you use both for
  the same device, give each its own blocking rule, e.g. "HA Blocked by
  schedule" and "HA Blocked by switch", both with the placeholder as their
  source.
- **Not instant:** a write to the firewall takes 10 to 60 seconds.
- **⚗️ Untested:** both blueprints are tested against the test fakes, not yet
  on a real firewall.

---

## 6. Automations

The entity IDs below are those of a firewall with the hostname "MyFirewall";
adjust them to yours.

What people use it for:

- **Detect internet outages:** a notification when the WAN interface loses its
  connection.
- **Keep an eye on bandwidth:** download and upload on the WAN port in the
  dashboard or in long-term statistics.
- **Don't miss licenses:** a notice when a license module expires or is no
  longer valid.
- **Scheduled rules:** guest internet only during the day, a tighter web
  filter for the children in the evening (*Allow changes*).
- **Parental control:** an *Internet access* switch per child
  ([parental control](#parental-control)), or block a child's tablet at
  bedtime ([blueprints](#blueprints-for-blocking-by-mac)).
- **Firewall health:** a warning on high CPU load, a full disk or a stopped
  service.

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

You don't need an automation to hear about a license running out: a repair
notice appears 30 days before a module expires, and an error once it has
(see [Reference](REFERENCE.md#from-snmp)). The automation below adds a phone
notification.

**Report when a license becomes invalid** (with SNMP). The summary sensor
counts the valid licenses. If the number drops, a module has expired or
become invalid. (The `problem` attribute is not suitable for this, because it
also contains modules that were never licensed.)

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

**Warning on sustained high CPU load** (with SNMP):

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

**Show services that are not running** (template, with SNMP):

```yaml
{{ state_attr('sensor.myfirewall_sensor_services_summary', 'stopped') | join(', ') }}
```

**Switch a firewall rule on a schedule** (*Allow changes*):

```yaml
triggers:
  - trigger: time
    at: "22:00:00"
actions:
  - action: switch.turn_off
    target:
      entity_id: switch.myfirewall_switch_fwrule_guest_access_internet
```

**IP address for a MAC from the static DHCP leases** (template):

```yaml
{{ state_attr('sensor.myfirewall_dhcp_leases_main_dhcp', 'leases')
   | selectattr('MACAddress', 'eq', 'aa:bb:cc:dd:ee:ff')
   | map(attribute='IPAddress') | first }}
```

---

## 7. Troubleshooting

**Repair notice "API access denied" (status 532/534 or HTTP 403)**
The API is off, or the Home Assistant IP is missing under *Backup & firmware →
API → Allowed IP address*. After the fix, the notice disappears by itself on
the next attempt.

**Repair notice "the account lacks rights"**
The profile of the account may not read some areas; the notice lists them. The
entities that need them are unavailable, everything else works. With an account
Home Assistant created, go through *⋮ → Reconfigure → Change what Home Assistant
may do*: it sets the rights up again. With your own, set these areas
to **Read-only** under **Profiles > Device access** (**Read-write** to switch
things). Or switch off their polling in the options. The notice disappears once
every poll has succeeded; reloading the integration checks at once.

**Repair notice "Home Assistant uses an account with far more rights than it needs"**
The stored login may read the firewall's administrator accounts, which usually
means it is a full administrator. Home Assistant can create its own account with
far less: *⋮ → Reconfigure → Let Home Assistant create its own account*. To keep
the login, ignore the notice; it stays ignored.

**"The new account cannot log in" during the setup**
The firewall created the account but refused its login. Most likely it sees Home
Assistant under another address, for example in a container or behind another
router. The log viewer of the firewall (*Admin* events) shows the address. Try
again and enter it under *Details*.

**Repair notice "Left over from the setup" or "Something Home Assistant no longer uses"**
Home Assistant could not remove something it had created, for example because the
firewall was unreachable. The notice names it. Remove it in the web admin console,
the account before its profile, then ignore the notice.

**Repair notice "The rights of Home Assistant's account may not be the ones you chose"**
A change of the rights was cut off, for example because Home Assistant stopped,
the firewall never confirmed it and may still carry it out, or the old rights
could not be written back. Choose them once more under
*⋮ → Reconfigure → Change what Home Assistant may do*; the notice then disappears.

**Repair notice "No syslog from …"**
No line has arrived for an hour. On the firewall, check the syslog server under
*System services → Log settings*: Home Assistant's address, the port and *Admin
events*. Over TLS, save it there once more: the firewall then connects at once.

**Repair notice "… syslog certificate is valid until …"**
[Your own certificate](#your-own-certificate-for-syslog) for syslog over TLS, or its
authority, ends within 30 days. Upload a new one under *Configure → Syslog →
Replace the certificate*.

**Repair notice "Syslog is not received from …"**
Home Assistant could not open the port, usually because another program uses it,
or it has no IP address to accept lines from. The notice says which.

**Repair notice "No NetFlow from …" or "NetFlow is not received from …"**
As for syslog. On the firewall, check the server under *Administration →
NetFlow*, and that at least one rule that is used has *Log firewall
traffic* ticked.

**Repair notice "NetFlow servers are missing on the Sophos Firewall"**
After a change by Home Assistant, the firewall no longer listed servers that were
to stay. The notice names each with address and port. Check the list and add them
again if you need them, then ignore the notice.

**Repair notice "something no longer works after the update"**
The firewall runs a new firmware and the check of the connection found something.
Open *Configure → Check the connection*.

**"The account Home Assistant uses may not …"**
A change was refused because the account lacks the right. With an account Home
Assistant created, the message names the function to tick under *⋮ → Reconfigure
→ Change what Home Assistant may do*; with your own, the area of its profile to
set to **Read-write**.

**Repair notice "a port forward is still open"**
The time of a port forward opened for a while is up, but the firewall refused to
close it or did not answer. The notice names the server and the answer; if the
account may not change rules, it says where to give it the right back. Home
Assistant tries again about every five minutes. To close it now, turn its
rules off on the firewall or, if no right is missing, tap its switch. The notice
then disappears.

**Repair notice "A port forward stays open", "A child stays blocked" or "A child is no longer blocked"**
The integration was deleted or disabled while only it would have ended that. The
notice names the rules; change them on the firewall, then ignore the notice. If
the integration is only disabled, enabling it again is enough: its timers go on.

**Repair notice "SNMP agent not answering"**
Appears when the agent has not answered for over 10 minutes since the
integration started. The notice names what to check for the SNMP version in
use. Check: agent enabled, SNMP allowed under *Device access* (for the zone, or by
an exception rule for Home Assistant's address that no other rule blocks),
and the credentials. For SNMPv2c: the community name and the Home Assistant IP
as authorized host. For SNMPv3: a user with *Accept queries* on, its user
name, and the authentication and encryption passwords and algorithms. The firewall ignores a wrong community or an SNMPv3 request it
cannot decrypt without an error message; this looks like a timeout. If you
don't use SNMP, turn it off in the options.

**"The firewall rejected the SNMPv3 user"**
The user name, the authentication password or the authentication algorithm
does not match the SNMPv3 user on the firewall.

**Log: "The SNMP agent … rejects the SNMPv3 credentials"**
The firewall answers, but refuses the SNMPv3 settings stored in the options:
the user name, the authentication algorithm or password does not match, or
the firewall's user needs encryption and the integration is set to none.
Compare them under *Administration → SNMP* and in the options' *SNMP* page.
A wrong encryption password gets no answer at all and shows up as "is not
answering" instead.

**"Password rejected" / re-authentication**
Home Assistant asks for the new password in the *Re-authenticate* dialog.
Until then the integration sends nothing over the XML API, changes included:
actions and switches stop with a message. The firewall locks an address out
after several rejected logins (after five on SFOS 22.0.1 MR-1). SNMP keeps
running.

**"Home Assistant does not trust the firewall's certificate"**
"Verify TLS certificate" is on, and the firewall presents a certificate Home
Assistant does not trust, such as its own self-signed one. Turn the option
off, or give the firewall a certificate from a CA that Home Assistant trusts.

**Repair "certificate changed"**
The firewall presents a different certificate than the one Home Assistant
remembers. The integration sends nothing and its XML entities are
unavailable; SNMP keeps running. Expected after you replaced or renewed the
certificate on the firewall. Choose *Fix*: it shows the remembered and the
new fingerprint. Compare the new one with the firewall as in
[setup](#the-firewalls-certificate) and submit only if it matches. If nobody
changed the certificate, something between Home Assistant and the firewall
may present its own: check your network first. *Reconfigure* confirms a new
certificate as well.

**Repair notice "certificate remembered"**
Shown once after updating to 1.5.0 when "Verify TLS certificate" is off: the
integration remembered the certificate the firewall presented at the first
start and shows its fingerprint. Compare it with the firewall, then ignore
the notice. If it does not match, see
"certificate changed" in [Troubleshooting](#7-troubleshooting).

**"The firewall presents a different certificate than the one confirmed for it"**
Shown when re-entering the password while the certificate has changed.
Confirm the new certificate first, with *Fix* under *Settings → Repairs* or
with *Reconfigure*.

**Repair notices "subscription expires on …" and "subscription has expired"**
Shown with SNMP, one per license module: a warning from 30 days before the
end, an error once the firewall reports the module as expired. Renew it with
your Sophos partner, then synchronise the licenses on the firewall under
*Administration → Licensing*; the notice goes away once the firewall
reports the new state. For a subscription you dropped on purpose, choose
*Ignore*. ⚗️ On hardware, an expired trial of a module never bought may
show up as "has expired" too
([details](REFERENCE.md#entities)).

**Setup fails with "Cannot reach the firewall"**
Check host, port (usually 4444) and HTTPS under *Administration → Device
access* for the Home Assistant zone, and submit the dialog again. If the
integration is already set up and the firewall is unreachable when Home
Assistant starts, Home Assistant keeps retrying by itself.

**"Only a Home Assistant administrator, or someone an administrator allowed under *Allow changes*, can change the firewall"**
The user who tapped the switch or ran the action has no admin rights and is
not ticked under *Also allowed for* for this firewall. Tick them there, or
let an automation do it
([who can make changes](#allow-changes)).

**Entities "Unavailable" right after startup**
Normal for about 35 seconds, see
[how and when data is updated](REFERENCE.md#how-and-when-data-is-updated).

**Entities "Unavailable" after saving the options, and "Setup … is taking over 10 seconds" in the log**
Saving the options reloads the integration. If a switch or action was
writing to the firewall at that moment, that write runs to its end first, so
the firewall still gets one request at a time and you get its real result.
Until then the entities show "Unavailable", and Home Assistant may log that
the setup takes over 10 seconds. Both are harmless. It usually takes as long
as the rest of that write; if the firewall hangs, at most about 4 minutes.

**A group of entities stays "Unavailable"**
The related query fails; the cause is logged once (`fetching … failed`).
Often the API administrator lacks read permission for this area.

**Temperature and fan sensors are missing**
Normal on the virtual appliance; these values do not exist there.

**After the update: "The unit of … has changed" notice for services/licenses**
The two sensors no longer have a pseudo unit (see
[release notes 1.1.0](../release-notes/v1.1.0.md)). Confirm with one click
under *Developer tools → Statistics*; until then, their long-term statistics
pause.

### Debug log and diagnostics

1. *Settings → Devices & services → Sophos Firewall → ⋮ → Enable debug
   logging*, reproduce the problem, then *Disable debug logging*: Home
   Assistant offers the log for download. Or in `configuration.yaml`, then
   restart:
   ```yaml
   logger:
     logs:
       custom_components.sophos_firewall: debug
   ```
   For each XML request, the debug log contains the wait time and the
   firewall's response time, as well as the duration of the setup.
2. Diagnostics: *Settings → Devices & services → Sophos Firewall → ⋮ →
   Download diagnostics*. What it leaves out:
   [diagnostics](REFERENCE.md#diagnostics). Check the file before posting it.
3. Attach both to an
   [issue](https://github.com/johnnyh1975/ha_sophos_fw/issues).

---

## 8. Remove the integration

Before you start, close the port forwards that are open for a while, and allow
every child: only Home Assistant ends these. *Remove the integration and its
account* asks for it. After *Delete*, a repair notice names what is left.

1. If Home Assistant created its own account: *⋮ → Reconfigure → Remove the
   integration and its account*. It asks for a full administrator and removes
   the account, its profile, its SNMP user with the exception rule, and the
   syslog and NetFlow servers it added from the firewall, then this firewall from
   Home Assistant. This can take a minute or two. The SNMP agent stays as it is.
   Otherwise: *⋮ → Delete*. Both remove the device, the entities and the
   integration's repair notices, except those about something left on the
   firewall.
2. Remove the integration in the Marketplace or HACS, or delete the
   `config/custom_components/sophos_firewall` folder if you installed it by
   hand.
3. Restart Home Assistant.
4. Optionally on the firewall: remove what is still there of the API
   administrator, the entry under *Backup & firmware → API* and the SNMP user or community for Home
   Assistant.
