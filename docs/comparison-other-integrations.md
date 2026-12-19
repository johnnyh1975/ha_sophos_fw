# What other firewall and router integrations do, and what we can learn

As of 2026-12-05. Background for the roadmap in [#66](https://github.com/johnnyh1975/ha_sophos_fw/issues/66). Not a plan: nothing here is agreed until it is proposed and accepted in an issue.

## Method

- **Code read** of eight Home Assistant integrations, at these versions:

  | Integration | Source and version |
  |---|---|
  | UniFi Network, FRITZ!Box Tools, Pi-hole | Home Assistant core, tag `2026.12.0` |
  | [hass-opnsense](https://github.com/travisghansen/hass-opnsense/) | v1.4.2, 2026-12-02 |
  | [ha-openwrt](https://github.com/FaserF/ha-openwrt) | 2.5.7-dev0, 2026-12-04 |
  | [firewalla-local-ha](https://github.com/ccpk1/firewalla-local-ha) | 2.5.5, 2026-11-08 |
  | [homeassistant-mikrotik_router](https://www.github.com/tomaae/homeassistant-mikrotik_router) | 2026-09-11 |
  | [hass-pfsense](https://github.com/travisghansen/hass-pfsense) | v0.6.7 (latest tag), last commit 2026-07-25 |

- **Three passes:**
  1. Eight criteria across all eight integrations: write path, identity, defaults, permissions, polling, presence, diagnostics, quality.
  2. A deeper read of OpenWrt, OPNsense, Firewalla and UniFi: setup, repairs, architecture, AI, tests.
  3. UX, resilience, security and project practice.
- **Only the files and sections named were read.** Statements about "the code" refer to those places, not to whole code bases (OpenWrt alone has about 37,000 lines).
- **Not checked:**
  - runtime behaviour on real hardware;
  - test coverage of the core integrations (their tests live in `home-assistant/core/tests`, which was not cloned).
- **Lines of code** count every line of the integration's `.py` files, blank lines and comments included, tests excluded (`wc -l`): `custom_components/<domain>/` for HACS integrations, `homeassistant/components/<domain>/` for core.

## Summary

1. **Our write path is the most careful one.** We read the record, change it, write the whole record back, require a 2xx answer, read back after a timeout instead of resending, and report failures as translated errors. The others fall short in different places:
   - OPNsense only logs a failed write for its rule switches; the user sees nothing.
   - pfSense logs the error and passes it on untranslated, and ignores the response of the write itself.
   - MikroTik checks the command's result and raises a translated error, but does not read the value back.
2. **Our tests are the only realistic ones.** OpenWrt, OPNsense and Firewalla test almost entirely with `MagicMock`/`AsyncMock` (about 2,000, 2,100 and 500 uses). Our fakes behave like SFOS: `update` replaces the whole record and the error codes are the real ones. A mock only confirms what it was told.
3. **The others are ahead on everyday features:** presence detection, a block switch per device, firmware update entities, Wi-Fi QR codes. Our biggest gap is **a source for presence** (an ARP or active-lease table).
4. **Stable IDs are the norm.** OPNsense (rule UUID), pfSense ("tracker"), OpenWrt (UCI section or MAC) and UniFi (object ID) attach entities to stable IDs. We attach rules to their **name**, so a rule renamed on the firewall becomes a new entity.
5. **Ideas worth adopting:**
   - Use the firewall's own schedules, not only HA automations (UniFi).
   - Create block switches only for devices selected in the options (UniFi).
   - Show a permission table during setup (OpenWrt).
   - Check at start-up that the same firewall still answers at the address (OPNsense).
   - After a toggle, ignore poll updates for a few seconds so the switch doesn't flip back (OPNsense).
   - Replace sensitive values in diagnostics with consistent placeholders (OPNsense).
   - Offer AI tools through Home Assistant's LLM API, in tiers (Firewalla).
   - Persist a timed exception, because SFOS has no timer for it (Pi-hole runs its timer on the device).

## Overview

| Integration | Type | Python LOC (no tests) | Test files | Languages | Library | Quality scale | Updates |
|---|---|---|---|---|---|---|---|
| **sophos_firewall** | HACS default | ~6,600 | 13 (376 tests) | 8 | XML client in repo; SNMP: puresnmp on `main` as of this writing, pysnmp from #65 | Platinum (self-assessed) | polling, tiers 30 s–30 min |
| UniFi Network | core | ~6,500 | in core | core | aiounifi (PyPI) | Silver | **push** (`local_push`) |
| FRITZ!Box Tools | core | ~4,100 | in core | core | fritzconnection (sync) | Gold | polling 30 s |
| Pi-hole | core | ~1,200 | in core | core | hole (PyPI) | – | polling |
| hass-opnsense | HACS | ~16,000 | 23 | en, fr | aiopnsense (PyPI) | – | polling 30 s, ARP 150 s |
| ha-openwrt | HACS | ~37,000 | 77 | en, de | in repo (ubus/LuCI/SSH) | Platinum (self-assessed) | polling, optional MQTT push |
| firewalla-local-ha | HACS | ~33,000 | 32 | en | in repo | file present | polling |
| mikrotik_router | HACS | ~7,900 | **none** | core style | librouteros (PyPI) | – | polling |
| hass-pfsense | HACS default | ~4,800 | **none** | – | in repo (XML-RPC) | – | polling 30 s |

## Part 1: eight criteria

### 1. Write path and errors

| Integration | How it writes | Confirmation | Errors shown to the user |
|---|---|---|---|
| **sophos_firewall** | read, change, write the whole record, in one request slot | explicit 2xx; group changes read back; after a timeout up to 6 read-backs, never a resend | translated error |
| OPNsense | API call `toggle_firewall_rule` | return value, then ignores poll updates for 10 s | **log only** (rule switches) |
| OpenWrt | its own UCI rule `ha_acl_<MAC>`, `uci commit`, firewall reload, checks the reload's return code | reload return code; a code comment records an earlier bug where the rule was saved but never applied | error, English only |
| MikroTik | set value (`async_run_routeros`), then `async_refresh` | the command's result; no read-back | translated: `routeros_command_failed`, `missing_permissions` |
| pfSense | reads the whole config, writes back the **whole `filter` section** | none: the restore response is ignored | logged and re-raised **untranslated** (`_log_errors`) |
| UniFi | request to the controller (`ClientBlockRequest`) | via push data | exception translations still `todo` in its quality scale |
| FRITZ | TR-064 `DisallowWANAccessByIP` | – | not checked in detail |

**Lesson:** keep our write path. OPNsense handles what the user *sees* better: the switch shows the new state at once and ignores poll updates for 10 s (roadmap 14).

### 2. Identity

| Integration | Rules / objects | Devices |
|---|---|---|
| **sophos_firewall** | rule **name** (`…_switch_fwrule_<name>`) | MAC host name, MAC as connection |
| OPNsense | rule UUID (`firewall.rule.<rule_id>`) | MAC |
| pfSense | "tracker" ID; NAT rules without one use their creation time | MAC |
| OpenWrt | UCI section | `<entry_id>_access_<MAC>` |
| UniFi | controller object ID | MAC |
| MikroTik | built from rule contents (`chain,action,protocol,…`); duplicates are dropped | MAC |

**Lesson:** whether SFOS exposes a stable rule ID is not known. If it doesn't, "Known limitations" should say that a renamed rule gets a new entity and automations must be updated.

### 3. Defaults

- **Switches disabled by default:**
  - OPNsense (46 places);
  - pfSense (all switches);
  - OpenWrt (block switches, and devices with random MACs).
- **Switches in entity category *config*:** UniFi, OpenWrt and **sophos_firewall**. Such switches are not hit by "turn off everything in the area".
- **UniFi** creates block switches **only for clients selected in the options** (`option_block_clients`).

**Lesson:** for roadmap 12, the block switch per device, adopt the selection in the options so that 60 MAC hosts don't create 60 switches.

### 4. Permissions

- **MikroTik** reads the user's rights and calls `require_access("write")` before each write. A missing right raises a translated error (`missing_permissions`).
- **FRITZ** reads the current user's rights (`X_AVM-DE_GetCurrentUser`) and recommends a dedicated user.
- **OPNsense** documents the permissions per feature area. A missing permission only disables that area.
- **OpenWrt** has a permissions guide with an example ACL. It can create a dedicated user, which per its `SECURITY.md` can still run shell commands as root. That separates credentials but does not reduce rights, and the docs say so.
- **pfSense** needs a privilege that, per its README, effectively grants full system access. This is the counter-example.
- **sophos_firewall:** an empty answer removes nothing, which protects restricted API profiles. There is no permissions guide.

### 5. Polling and speed

- Only **UniFi** is push. OpenWrt can push presence via MQTT.
- The others poll every 30 s. OpenWrt polls sub-areas in parallel and loads platforms in the background.
- We live with 5–10 s per XML request, one at a time.

**Lesson:** measure whether SFOS answers several entity types in one `<Get>` (roadmap 25). That means fewer requests rather than parallel ones.

### 6. Presence

| Integration | Source |
|---|---|
| UniFi | controller clients, optionally limited to SSIDs |
| FRITZ | the box's known devices |
| OPNsense | ARP and NDP tables, selected devices |
| OpenWrt | DHCP leases plus ARP/NDP; persistent `last_seen`; an event for new devices; Wi-Fi clients linked to their access point via `via_device` |
| pfSense | ARP table, then **deletes the ARP entry on the firewall** |
| **sophos_firewall** | none |

**Lessons:**
- Research a presence source in the SFOS XML API. This is the biggest gap.
  Done in [#78](https://github.com/johnnyh1975/ha_sophos_fw/issues/78): the
  XML API has none, and the SNMP neighbour table is no reliable presence
  source (measured on two firewalls), so none is planned. A firewall source
  that sees clients directly, such as Sophos access points reporting their
  clients, would change that.
- Never copy the pfSense trick: polling must not change the firewall.
- OpenWrt's `via_device` per access point is a building block for the network overview (roadmap 8).

### 7. Diagnostics and privacy

- **OPNsense** replaces values with **consistent placeholders** (`**REDACTED_IP_1**`, `_2`, …). Relations stay visible, values don't.
- **OpenWrt** and **Firewalla** use key lists (`TO_REDACT`). OpenWrt includes MAC and IP fields.
- **sophos_firewall** blanks individual fields and keeps only counts for MAC hosts. The hostname follows with #63.

**Lesson:** consistent placeholders answer the open question in #63. Rule, DHCP and filter names could appear as `**REDACTED_NAME_1**`, so no family names end up in a posted file, but "rule 3 refers to host 7" still reads.

### 8. Quality

- **Tests:** OpenWrt (77 test files), Firewalla (32) and OPNsense (23) test seriously, but with mocks. MikroTik and pfSense have no tests in the repository.
- **Quality scale of the core integrations:**
  - UniFi is Silver. Still `todo`: exception translations, repair issues, automatic removal of stale devices.
  - FRITZ is Gold. Missing for Platinum: an async library, an injected web session, strict typing.
- **Library:** OPNsense, UniFi, FRITZ, Pi-hole and MikroTik use a library on PyPI. We, OpenWrt, Firewalla and pfSense keep the client in the repository. Inclusion in core (roadmap 31) would need the client on PyPI.

### Short profiles

- **UniFi (core):**
  - per-client block switch, selected clients only;
  - firewall policies as switches, each as a child device;
  - **a select for a policy's schedule mode**, plus a schedule status sensor;
  - Wi-Fi QR code image, installable firmware updates, push.
  - Its own quality scale lists exception translations and repairs as `todo`.
- **FRITZ (core):**
  - parental-control switch per device;
  - port-forward switches only for rules targeting the HA host, a deliberately narrow write scope;
  - guest Wi-Fi QR code, update entity, reboot and reconnect buttons, a rights check.
  - It blocks **by IP** (`DisallowWANAccessByIP`), with the same weakness as our IP block after a DHCP change.
- **Pi-hole (core):** `pi_hole.disable` takes a duration and **Pi-hole re-enables itself**, even if HA restarts meanwhile. SFOS has no such timer for rule membership, so for roadmap 19 HA must **persist** pending reverts (in a `Store`) and apply them after a restart.
- **MikroTik:**
  - switches for NAT, filter and mangle rules, queues and Kid Control (pause);
  - rights checked before every write;
  - firmware updates.
  - No tests, and rule identity is built from rule contents.
- **pfSense:**
  - stable "tracker" IDs;
  - an update entity with an optional backup first;
  - switches disabled by default.
  - Downsides:
    - it needs effectively full access;
    - it writes whole config sections back, so concurrent edits can be lost;
    - errors are only logged;
    - presence deletes ARP entries;
    - `exec_command` / `exec_php` actions;
    - no tests, compatibility-only maintenance.

## Part 2: deeper read of four integrations

### OpenWrt

- **Discovery** (`flows/discovery.py`):
  - DHCP, SSDP and Zeroconf, plus an active scan that probes candidate hosts in parallel;
  - routers already set up are skipped, including those set up by hostname.
- **Permission table during setup** (`flows/features.py`, `async_step_permissions`):
  - after login it checks which features the account may use and shows them as a table;
  - a separate step explains restricted access (`ubus_restricted`).
- **Dedicated account** (`flows/provisioning.py`): it offers to create a user and ACL when you log in as root. Per `SECURITY.md` that user is still root-equivalent, and the docs say so plainly.
- **A diagnostic report when setup fails**, naming the likely cause (firewall, missing package, ACL).
- **Repairs** (`repairs.py`):
  - `auth_failed`, `wan_down`, `connection_lost`, `missing_packages`, `firmware_outdated`, `stale_permissions`, `stale_permissions_upgrade`;
  - `stale_permissions` is **fixable**: when a new version needs more rights, the repair walks through adding them. It asks for the root password for that one task and does not store it.
- **Entities:**
  - firmware update with **automatic backup downloaded to HA first** (`update.py`, `_async_perform_backup`);
  - an event entity for new devices (`event.py`);
  - a Wi-Fi QR code generated locally with `segno` (`image.py`).
- **Architecture:** the coordinator is split into modules (network, tracking, firmware, device registry, …), with sub-requests in parallel (`asyncio.gather(..., return_exceptions=True)`).
- **Project:**
  - `SECURITY.md` with an honest threat model ("what if HA is compromised?");
  - SSH host-key pinning, trust on first use, stored in an HA `Store` with a custom paramiko policy (`api/ssh/client.py`);
  - AI bots in CI (`openhands-resolver.yml`, `pr-reviewer.yml`);
  - an MkDocs site;
  - `AGENTS.MD` with token-efficiency and code rules ("silent failure prohibition"), but no domain rules such as "don't guess".

### OPNsense

- **Same firewall at start-up?** (`__init__.py` around `get_device_unique_id`, `repair_reconciliation.py`):
  - the hardware ID is stored and compared on every start;
  - if a *different* firewall answers at the address (IP change, hardware swap), setup stops;
  - a fixable `device_id_mismatched` repair walks through reconciling the registry, restart-safe through a persisted marker.
- **Firmware gating** (`__init__.py`, lines ~760–820):
  - below the minimum, an error repair is raised and setup stops;
  - below the recommended version, a warning repair is raised and setup continues;
  - both repairs clear themselves.
- **Config migrations:** `migrate.py`, 724 lines.
- **Actions with response data:** `SupportsResponse.ONLY` / `OPTIONAL`.
- **Project:** release-please, semantic PR titles, Dependabot auto-merge, coverage comments, its own PyPI library with an update workflow.
- **No reauth flow.**

### Firewalla

- **AI through Home Assistant's LLM API** (`llm_api.py`, `llm_tools_*.py`, ~3,100 lines; requires HA 2026.10, guard-loaded):
  - **five tiers:** `off`, `summary_only`, `read_only`, `read_and_control`, `full`;
  - tiers **remove** tools rather than filter them; destructive tools appear only in `full`;
  - the API ID is the `entry_id` ("never reissued, unaffected by a rename");
  - `SYSTEM_MODEL` fixes one term per concept and units in field names (`_bytes`, `_ms`, `_percent`);
  - control tools return `status` (`applied` / `already_in_state` / `failed`), `changed`, `before`, `after`, **`undo`** and `warnings`. The model is told that `applied` means accepted, not confirmed, and that `undo: null` means not reversible.
- **Admin-only services** via `async_register_admin_service`; deletes require `confirm: true`.
- **Options flow as a menu** (`async_show_menu`) instead of one long form.
- **`AGENTS.md`** is close to our `CLAUDE.md`: "Do not guess the Firewalla protocol", "be honest in `quality_scale.yaml`".
- **`docs/REVERSE_ENGINEERING_WORKFLOW.md`** keeps a **matrix of confirmed findings** ("implementation can follow evidence instead of memory").
- **`docs/RELEASE_CHECKLIST.md`** has a section for pending breaking changes.

### UniFi

- **Declarative entity descriptions** (`entity.py`, `UnifiEntityDescription`): every entity type is described by functions (`allowed_fn`, `supported_fn`, `control_fn`, `unique_id_fn`, `device_info_fn`, `available_fn`). Our `DynamicFamily` does something similar.
- **System policies excluded** (`entity.py`, `async_firewall_policy_supported_fn`, used by `switch.py`): predefined and unnamed policies get no switch.
- **Child devices with `ChildDeviceInfo`** (`async_firewall_policy_device_info_fn`): each policy is a lightweight child device with `parent_device_id`. `ChildDeviceInfo` first appears in HA 2026.9.0; HA 2026.8.3 does not have it (both tags checked).
- **Schedule as a select** (`select.py`, entity category *config*):
  - unsupported modes raise a translated error (`schedule_mode_not_supported`);
  - per a code comment, the controller's clock is the one the schedule runs on.

## Part 3: UX, resilience, security, project

### UX

- **Options organisation:**
  - Firewalla uses a **menu** (`async_show_menu`) in its options flow;
  - UniFi and we use **sections** with `data_description`.
- **Shipped frontend:** OpenWrt ships a custom card (`www/router-flyout-card.js`) with SVG assets. Comparable to the ha-sophos rules card (roadmap 6).
- **Permission table and diagnostic report during setup** (OpenWrt): the best setup UX in the group.
- **Consistent vocabulary** (Firewalla `SYSTEM_MODEL`): one term per concept, units in field names. Also useful for our attributes and action responses.

### Resilience

- **Backoff** (OpenWrt `coordinator/__init__.py`):
  - after a failed poll the interval doubles up to 10 minutes and resets on success;
  - after a reboot it polls every 10 s for up to 10 minutes.
  - We keep our tier intervals during an outage, each XML request with a 20 s timeout. Worth weighing: backoff means less load and noise, but later recovery.
- **Reauth:**
  - UniFi, FRITZ, Firewalla, OpenWrt and we have a reauth flow;
  - OPNsense has none;
  - OpenWrt reports auth failures as a repair issue.
- **`Store` for state that must survive a restart:** OpenWrt (host keys, last seen), UniFi. We would need one for timed exceptions (roadmap 19) and certificate pinning (roadmap 29).

### Security

- **TLS:**
  - OPNsense and pfSense offer a verify toggle;
  - OpenWrt pins SSH host keys (trust on first use, `Store`, custom policy);
  - we have a verify toggle, off by default. OpenWrt's pinning is the template for pinning the firewall's TLS certificate fingerprint (roadmap 29).
- **`SECURITY.md`:** OpenWrt and Firewalla have one; we don't.
- **Arbitrary command actions** (`exec_command`, `exec_php`, shell): pfSense and OpenWrt. We should never offer them.

### Project practice

| | OpenWrt | OPNsense | Firewalla | MikroTik | **sophos_firewall** |
|---|---|---|---|---|---|
| Issue forms | bug, feature | bug, feature | bug, feature | bug, feature, question | **none** (#72 adds bug and feature) |
| `SECURITY.md` | yes | no | yes | no | **no** (#72 adds it) |
| `CONTRIBUTING.md` | no | yes | yes | no | yes |
| Docs | 14 files, MkDocs site | 3 (incl. permissions) | 9 (architecture, release checklist, reverse engineering) | 1 | 1 (`top25_blocked_connections.md`) |
| AI agent rules | `AGENTS.MD` | `docs/agents` | `AGENTS.md` | – | `CLAUDE.md` |

## What we should keep

- The write path: read, change, write back whole, 2xx required, read back after a timeout, never resend.
- Failures always reported as translated errors, never only logged.
- Writing one record, never whole sections.
- No substitute values such as 0 on failure, but "unavailable".
- The rule-membership guards (placeholder, never remove the last source).
- Switches in entity category *config*.
- Realistic fakes, two HA versions, eight languages, and the domain rules in `CLAUDE.md` ("never guess", cite field data).

## Lessons for the roadmap (#66)

| Lesson | From | Roadmap |
|---|---|---|
| Use the firewall's own schedules: a schedule select per rule, firewall clock | UniFi | **new** |
| Block switches only for devices selected in the options | UniFi | refines 12 |
| Timed exceptions: persist pending reverts in a `Store`, apply after restart | Pi-hole | refines 19 |
| Ignore poll updates for ~10 s after a toggle | OPNsense | solves 14 |
| Consistent placeholders for names in diagnostics | OPNsense | refines #63 |
| Permission table during setup (read each entity type once, show what the profile allows) | OpenWrt | makes 29 concrete |
| Rights check before writing, translated error | MikroTik, FRITZ | refines 29 |
| Fixable repair when a new version needs more rights | OpenWrt | **new**, with #67 |
| Check at start-up that the same firewall answers (serial number) | OPNsense | **new** |
| Hint for untested SFOS versions (tested: 22.0.1, 22.0.3) | OPNsense | **new**, small |
| Diagnostic report when setup fails (532/534 …) | OpenWrt | refines 18 |
| `SECURITY.md` with threat model and API-profile advice | OpenWrt, Firewalla | part of 29 |
| TLS fingerprint pinning, modelled on OpenWrt's host-key pinning (`Store`) | OpenWrt | confirms 29 |
| LLM API with tiers; remove rather than filter tools; results with `before`/`after`/`undo` | Firewalla | makes 11 concrete |
| An `undo` field in normal action responses | Firewalla | **new**, small |
| Consider admin-only registration for writing actions (the block switch stays for everyone) | Firewalla | **new**, decision |
| Delete only with `confirm: true` | Firewalla | refines 9 |
| Child devices via `ChildDeviceInfo` (HA 2026.9+, needs a version switch) | UniFi | makes 15 concrete |
| Exclude system and auto-created NAT rules | UniFi | answer for #67 |
| Update with a backup first | OpenWrt, pfSense | confirms 20 |
| An event for new devices, `via_device` per access point | OpenWrt | for 8, once presence exists |
| Locally generated Wi-Fi QR code (if the API exposes the key) | OpenWrt, UniFi, FRITZ | **new** |
| Research a presence source (ARP / active leases) | all | **raise priority** |
| Check for a stable rule ID; otherwise document the limitation | OPNsense, pfSense, UniFi | **new** |
| Issue forms (bug: version, model, SFOS version, debug log, diagnostics) | all four HACS | **new**, small |
| An evidence matrix: what is confirmed on which SFOS version | Firewalla | pairs with 26 |
| Weigh backoff during outages | OpenWrt | **new**, to weigh |
| Never offer arbitrary-command actions; never change the firewall to poll it | pfSense, OpenWrt | principle |

## Sources

- [UniFi Network docs](https://www.home-assistant.io/integrations/unifi), [FRITZ!Box Tools docs](https://www.home-assistant.io/integrations/fritz/), [pi_hole.disable](https://www.home-assistant.io/actions/pi_hole.disable/), and `home-assistant/core` tag 2026.12.0: `homeassistant/components/unifi/` (`entity.py`, `switch.py`, `select.py`, `quality_scale.yaml`), `fritz/` (`coordinator.py`, `switch.py`, `quality_scale.yaml`), `pi_hole/switch.py`
- `ChildDeviceInfo`: `homeassistant/helpers/device_registry.py`, present from tag 2026.9.0, absent in tag 2026.8.3
- [hass-opnsense](https://github.com/travisghansen/hass-opnsense/): `custom_components/opnsense/__init__.py`, `switch.py`, `services.py`, `diagnostics.py`, `repair_reconciliation.py`, `.github/workflows/`; [granular permissions](https://raw.githubusercontent.com/travisghansen/hass-opnsense/main/docs/granular_permissions.md)
- [ha-openwrt](https://github.com/FaserF/ha-openwrt): `README.md`, `AGENTS.MD`, `SECURITY.md`, `custom_components/openwrt/` (`flows/discovery.py`, `flows/features.py`, `repairs.py`, `update.py`, `event.py`, `image.py`, `switches/security.py`, `api/ubus/features.py`, `api/ssh/client.py`, `coordinator/`, `diagnostics.py`), `www/`, `.github/`
- [firewalla-local-ha](https://github.com/ccpk1/firewalla-local-ha): `AGENTS.md`, `docs/`, `custom_components/firewalla_local/` (`llm_api.py`, `llm_tools_common.py`, `const.py`, `services.py`, `config_flow.py`, `diagnostics.py`); [community thread](https://community.home-assistant.io/t/firewalla-local-native-local-zero-latency-home-assistant-control/999223?page=2)
- [homeassistant-mikrotik_router](https://www.github.com/tomaae/homeassistant-mikrotik_router): `custom_components/mikrotik_router/` (`switch.py`, `entity.py` with `async_run_routeros`, `mikrotikapi.py` with `set_value`, `coordinator.py`, `manifest.json`)
- [hass-pfsense](https://github.com/travisghansen/hass-pfsense): `README.md`, `CHANGELOG.md`, `custom_components/pfsense/` (`switch.py`, `pypfsense/__init__.py` with `_log_errors` and `enable_filter_rule_by_tracker`, `update.py`); not archived (repository page, 2026-12-06)
