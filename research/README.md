# Research library: firewall settings to check and fix (#300)

Research next to the integration, on the long-lived branch `research/xgs-baseline`. Nothing here is part of the integration; what it finds reaches the integration later through the usual issue and pull request ([#300](https://github.com/johnnyh1975/ha_sophos_fw/issues/300)).

The test firewall is a spare XGS136 with no role in anyone's network. Where it lacks a subscription, a fresh SFVH instance takes over.

## Layout

- `catalogue/<topic>.md`: one card per topic.
- `tools/`: scripts that read, and later change, the firewall. Read-only unless the script says otherwise.
- `recordings/<topic>/`: sanitised answers of the firewall per SFOS version. They can become test fixtures.

## A card

- **For the user:**
  - in one sentence, without firewall terms, what the user gains;
  - what the family notices, and how to spot that this setting is the cause;
  - how to undo it, and whether that was tested;
  - what it can break, which decides between a fix and a hint.
- **Why at home.**
- **Sources:** Sophos's own guides first, then national advisories (ASD, NCSC, CISA, BSI). Where they disagree, the card says so, with our choice and the reason.
- **The API:** tags, fields and values, each marked with where it was verified (model, SFOS version).
- **Manual steps** the API can't do.
- **Read and judge:** how to read the setting and call it good, weak or unknown.
- **Fix:** read, change, write the whole record back, read back after a timeout (rules in `CLAUDE.md`).
- **Status:** draft → read measured → write verified on a real firewall → proposed in an issue → in the integration.
- **Dependencies.**

## Rules

- Every field comes from a cited source, or is marked as measured on a named model and SFOS version.
- One XML request at a time.
- No real addresses, names, serial numbers or licence data. Run `python3 scripts/check_private_data.py --staged` before each commit, and look by eye for what it can't see.
- Tools that change the firewall run only after confirmation, one step at a time.

## Cards

| Card | Status |
|---|---|
| [Bridge pair: several ports in one LAN](catalogue/bridge.md) | read measured (XGS136, SFOS 22.0.3) |
| [Port forwards: open for a while, close again](catalogue/port-forward.md) | write verified (XGS136, SFOS 22.0.3) |

## Tools

- `tools/xgs_get.py`: reads one or more types (`<Get>`), with the certificate pinned on first use. Password from the macOS Keychain, or asked for.
- `tools/read_snmp_agent.py`: reads `SNMPAgentConfiguration` and shows which mandatory fields are empty (#303).
- `tools/trickle_server.py`: a test page that sends one line per second over one connection, to see whether closing a forward cuts an open connection.
