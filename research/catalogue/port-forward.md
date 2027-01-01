# Port forwards: open for a while, close again

Status: **write verified on a real firewall** (XGS136, SFOS 22.0.3 MR-3 Build 576, 1 Jan 2027), for the integration's port forward switch and its timer (#67, 1.6.0). The integration ran at #303's head 088d319, which holds `main`'s port forward code.

## For the user

- **In one sentence:** let something from outside reach a device at home only while you need it, and have it close again by itself.
- **What the family notices:** nothing inside. From outside, the server answers while the forward is open and times out once it is closed, about 4 s after the end time (the firewall answers a write only once it is applied). A connection that is running when it closes is cut too (case 4).
- **How to undo it:** the switch or `set_port_forward` with `open: false`. Tested: see the cases below.
- **What it can break:** whatever the server exposes, while it is open. A forward closed by hand in the web admin may not be closed at all (see *Measured*).
- **Verdict for the integration:** a fix, already in the integration (the switch and timer, ⚗️ until this test). This card records the real-firewall test.

## Why at home

Port forwards are the main way a home network gets exposed to the internet, and the one people forget to close. A timer that closes them again takes the forgetting out.

## Sources

- The integration's design (#67, docs/REFERENCE.md "Port forwards", `switch.py` `SophosPortForwardSwitch`): a server counts as open while at least one forward or loopback rule translates to it; off disables all of them, the forwards first; on enables what Home Assistant disabled; reflexive rules stay as they are.
- Sophos web admin, *Rules and policies → NAT rules → Add NAT rule → Server access assistant (DNAT)*, on SFOS 22.0.3. It offers only predefined services; own services are made under *Hosts and services → Services* and put into the rules afterwards.
- National advisories: not looked up yet. Candidates: "close what you don't need", and no admin services from the WAN.

## Measured (XGS136, SFOS 22.0.3)

**What the assistant creates** for one server and one service. Recording `17_fw22_portforward`, local; the server's IP host carries a device name, so it stays out of the repository.
- **Three NAT rules:**
  - the DNAT rule, at the top: `OriginalDestinationNetworks` `#Port2`, `InboundInterfaces` `Port2`, the original and translated service, `TranslatedSource` `Original`;
  - a loopback rule: the same destination and services, `TranslatedSource` `MASQ`, **no `InboundInterfaces`**;
  - a reflexive rule: source the server, `TranslatedSource` `MASQ`.
- **One firewall rule:** WAN to LAN, `DestinationNetworks` `#Port2` (the public address, not the server), `Accept`.
- **The firewall rule works with the external port:** with its service set to `TestWeb8080`, the forward worked. The translated port (`TestWeb8000`) in the rule was only tried while the test host still replied over another path, so whether the rule also matches after translation is open.
- **The loopback rule also forwards traffic from the WAN:** with the DNAT rule disabled by hand and the loopback rule on, a phone on the WAN side still reached the server. It has no inbound interface limit, and its `MASQ` makes the server reply through the firewall. So **disabling only the DNAT rule does not close a forward the assistant made.** This is why the integration counts the loopback as open and closes both (#67).
- **Services:** `Type` `TCPorUDP`, `ServiceDetails` → `ServiceDetail` with `SourcePort` `1:65535`, `DestinationPort`, `Protocol`. NAT rules carry only the service names.

## The test, by case

Test server: a throwaway web server on a LAN host. Client: a phone on the WAN side. After each step, a read of `NATRule`. Poll interval 600 s unless stated.

| # | Case | Result |
|---|---|---|
| 0 | Close with the switch | DNAT and loopback `Disable`, reflexive `Enable`, firewall rule untouched. Switch at once, sensors within seconds. **Passed.** |
| 1 | `set_port_forward`, open for 5 minutes | Opened: both `Enable`, the phone loads. At the end: both `Disable`, the phone times out about 4 s after the end time; *Closes at* and logbook right. **Passed.** |
| 2 | Open for 10 minutes, restart Home Assistant halfway | *Closes at* kept its end time across the restart; closed on time, both `Disable`. **Passed.** |
| 3a | Open for 10 minutes, disable only the DNAT rule by hand | The phone still loads (loopback). The switch stays on. At the end, the timer disables the loopback; the DNAT stays as set by hand. **Passed.** |
| 3b | Poll 60 s. Open for 10 minutes, disable the loopback by hand (the DNAT was already off) | The next poll saw the server closed: the sensor went off, *Closes at* went to *Unknown*, the timer ended. Read after the original end time: both still `Disable`, as set by hand. A write of the same state wouldn't show in a read, but the timer had ended at the poll, so no end write was due. **Passed.** |
| 4 | An open connection while closing with the switch | A test page sending one line per second over one TCP connection, the phone on the WAN side. At the close the phone noticed at once. The server's send queue grew by the lines it sent (899 → 999 bytes in 5 s, nothing acknowledged), and shortly after the server got *Broken pipe* and the connection was gone. **Closing cuts a connection that is already open.** |

**Opening after 3a re-enabled only the loopback.** On enables what Home Assistant disabled, and at the end of 3a that was only the loopback; the DNAT had been disabled by hand. The server was then reachable from the WAN through the loopback alone, with its DNAT rule off. This follows the agreed design, but the result is odd; question for JC.

## Findings for the integration (for JC)

1. **Open after a forward was partly closed by hand:** re-enable only what Home Assistant closed (today), or the forward with its loopback, since one without the other either doesn't work or works anyway?
2. **Show the ports:** the sensor shows the service name only. Better: the numbers, with the translation, e.g. `TCP 8080 → 8000`. Needs the `Services` records, one more read; names as fallback.
3. ***Closes at* reads badly:** "closes at – in 4 minutes" (Home Assistant shows timestamps as relative). A name like "Closes" fits both forms.
4. ***Closes at* without a timer shows *Unknown*:** the docs say "empty", and "unknown" should mean the firewall didn't say. Docs or sensor.
5. **The refusal text for *Allow changes* with a read-only account** could link straight to *Reconfigure → Change what Home Assistant may do*.
6. **After changing the rights, *Allow changes* is on by itself:** fine, worth a sentence in the docs.

## Not tested

- Closing with the *Protected port forwards* guard, and `protected: true`.
- A forward with several services, or a server with several forwards.

## Read and judge

- **Read:** `<Get><NATRule/></Get>`; a forward is open while any DNAT or loopback rule translating to the server is `Enable`.
- **Judge** (for #295): forwards open now, and for how long; a loopback rule left on without its DNAT rule is a hidden opening.

## Fix

In the integration (switch, select, `set_port_forward`). Rules from `CLAUDE.md`: read, change, write the whole record, read back after a timeout, never resend.

## Dependencies

The *Port forwards* source, *Allow changes*, and an account that may change NAT rules.
