# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Report it privately instead:

**[Report a vulnerability](https://github.com/johnnyh1975/ha_sophos_fw/security/advisories/new)** (GitHub private vulnerability reporting)

Include what you found, how to reproduce it, and the versions of the integration, Home Assistant and SFOS. The maintainers, @johnnyh1975 and @hdcoffeeboy, answer within 7 days. We fix the problem in a new release and publish an advisory once the fix is out. We credit you there if you like.

## Supported versions

Only the latest release gets security fixes. A beta of the next version gets them too while it is current. Please update before reporting.

## What the integration talks to

The integration talks **only to the firewall you configure**, from Home Assistant:

| Connection | Purpose |
|---|---|
| XML API over HTTPS, port 4444 by default | reads the firewall's state; writes only with "Allow changes" turned on, or during the setup and under *Reconfigure* with an administrator login entered for it |
| SNMP over UDP port 161 (v2c or v3), if turned on | reads system data, traffic, VPN and hardware status |

If you turn on *Syslog* in the options or during the setup, Home Assistant also **listens** on a port (5140 by default, over UDP or TLS; the setup suggests 6514 for TLS) for the firewall's log lines and reports failed sign-ins of administrators. It accepts lines only from the firewall's address. Syslog over UDP is not encrypted, and someone on the local network can forge the sender. Over TLS the lines are encrypted and the firewall checks Home Assistant's certificate; Home Assistant checks only the sender's address. Over both, the address in an event can be false, because the firewall writes a typed user name into the line as it is; so don't let an automation act on such an event alone. It makes that certificate itself, from a CA used for nothing else whose key it throws away, or uses one you upload with its key; the key of your CA is not needed and never asked for. The certificate's own key is stored like the passwords; the password of an uploaded key is not stored. Home Assistant does not store the lines; an event keeps the source address, the number of attempts and the service, not the user name.

If you turn on *NetFlow* in the options or during the setup, it listens on another UDP port (2055 by default) for the firewall's NetFlow, which lists connections with addresses and ports. Home Assistant reads only datagrams from the firewall's address, shows whether they arrive, and neither evaluates nor stores the connections. NetFlow is not encrypted, so use it only in your own network.

There is no cloud service, no Sophos Fusion (formerly Sophos Central), no telemetry and no update check of its own. Home Assistant and HACS download the integration and its Python requirements (listed in `manifest.json`); the integration itself downloads nothing.

## What you should know

- **Credentials.** The API user name and password, the SNMP community and the SNMPv3 keys are stored in Home Assistant's configuration storage, like those of every other integration. Diagnostics files leave them out, along with the firewall's address and host name, serial numbers, SSIDs, access-point addresses and DHCP lease details.
- **Least privilege.** With a full administrator's login, the setup creates an account for Home Assistant that may read, change only what you allow, and log in only from Home Assistant's address. It generates the passwords, does not show them, and does not store the administrator's login, unless you choose to go on with that administrator. It sends that login only after you confirmed the firewall's certificate or Home Assistant verified it, and forgets it when a page of the dialog has waited 15 minutes. If you change later what Home Assistant may do, an administrator is asked for again and only the account's admin profile changes; if that fails, the old rights go back. With the syslog tick, that login also adds a syslog server and, for TLS, the certificate authority made for it, and, with the NetFlow tick, a NetFlow server. The dialog shows both before it writes them. The firewall keeps its NetFlow servers in one list, so Home Assistant reads it, writes it back with one more, and compares; if the list can't be read without doubt, it writes nothing. Home Assistant's own account gets no right for any of this. The key of the certificate is stored like the passwords; while the TLS port is open, it is also in a temporary file, encrypted with a password that is only in memory. If you make the account yourself, give it a read-only profile and write permission only for the areas you want Home Assistant to change. Without "Allow changes", no switch or action changes the firewall.
- **API access.** Allow only Home Assistant's IP address under *Backup & firmware → API → Allowed IP address*.
- **SNMP.** Prefer SNMPv3 with SHA256 or SHA512 and AES: SNMPv2c sends the community in clear text, and anyone who knows it can read the firewall's SNMP data. SFOS cannot restrict an SNMPv3 user to certain hosts (seen on SFOS 22.0.3), so the setup allows SNMP with an exception rule for Home Assistant's address only and leaves the zone closed. If you set SNMP up yourself, do the same under *Administration → Device access*. If you stay on SNMPv2c, don't use the default `public` and enter only Home Assistant's IP address as the community's authorized host.
- **TLS verification.** The firewall's self-signed certificate requires "Verify TLS certificate" off. Since 1.5.0 the integration then remembers the certificate (its SHA-256 fingerprint), which the user confirms at setup before the password is sent, and connects only to a firewall that presents it; a changed certificate stops all XML requests until the user confirms it under *Repairs* ([#151](https://github.com/johnnyh1975/ha_sophos_fw/issues/151)). Entries set up before 1.5.0 remember the certificate presented at the first start after the update, shown once in a notice to compare. If you give the firewall a certificate that Home Assistant trusts, turn verification on: it keeps working when the certificate is renewed.
