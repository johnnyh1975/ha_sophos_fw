# Working on sophos_firewall

Instructions for AI coding agents (Claude and others) working in this repository. Human contributors: see [CONTRIBUTING.md](CONTRIBUTING.md); the same rules apply.

`sophos_firewall` is a Home Assistant custom integration for Sophos Firewall (SFOS). It reads the firewall over the XML API (port 4444) and SNMP (UDP 161), and can change a few things (rule switches, rule source networks, web filter, URL/IP host groups) when the user allows it. Maintainers: @johnnyh1975, @hdcoffeeboy.

## Non-negotiable rules

1. **Propose before implementing.** Describe what you will change and why, and wait for the maintainer's confirmation. Go one step at a time; do not bundle unrelated changes.
2. **Never guess the firewall's behaviour.** Take every XML tag, field, status code and SNMP OID from a real source:
   - field data from a real firewall (debug log, diagnostics file, API response)
   - Sophos documentation, the Sophos Firewall SDK, or the SFOS MIB

   Cite the source in a code comment next to the code. If no source exists, say so. Build it only after the maintainers agree, and mark it as untested (⚗️ in the README).
3. **Find the root cause.** Read the logs and the code before writing a fix. Fixing a symptom is not acceptable.
4. **Be honest about what is verified.** Say clearly what was tested on a real firewall, what only in the fakes, and what not at all.
5. **Versions are the maintainers' call.** Do not change the version in `manifest.json`, the README badge or release notes unless asked.

## Architecture you must respect

- **XML API: one request at a time.** The firewall answers strictly in sequence. Reads take a few seconds, up to about 10 s on some firewalls (field logs: 4.6–10.5 s). Writes can take 10–60 s, because the firewall replies only after applying the change (field data from SFOS 22.0.1 MR-1, #46). `SophosClient` enforces one request at a time with a semaphore (`XML_MAX_CONCURRENT_REQUESTS = 1`) and gives reads 20 s (`DEFAULT_TIMEOUT`) and writes 60 s (`XML_WRITE_TIMEOUT`). Never parallelise XML requests.
- **Writes are opt-in.** Anything that changes the firewall needs the "Allow changes" option (`CONF_WRITE_ACCESS`). Without it, no write entity or action may do anything.
- **Writes replace the whole object.** `<Set operation="update">` replaces the record. Always read the record, change it and write the whole thing back inside one request slot. Use `SophosClient._modify_record`, not a hand-built partial XML. A write only counts when the response carries an explicit 2xx code (`_confirm`). Group changes are read back and verified.
- **A timed-out write is not a failed write.** If a write times out, read the record back before reporting failure; the firewall has often applied it anyway. `SophosClient._read_back_after_timeout` does this, up to 6 times, 5 s apart (`WRITE_READBACK_ATTEMPTS`, `WRITE_READBACK_INTERVAL`). Every new write must give it a way to see whether the change arrived (`applied`/`verify` for `_modify_record`, a probe otherwise). Never resend a write after a timeout.
- **Switches show the target state at once, marked pending, and report back after the confirmed write; on failure they flip back** (#94). The re-read runs in the background (`async_schedule_refresh_endpoints`). The Apple Watch gives an action 15 s (#40). A tap while a write is pending joins it, or replaces it while it waits for the request slot (`SophosClient.request_slot`); a write already sent is never called back.
- **Coordinators.** There are two, XML and SNMP, with tiered polling. An endpoint key must equal its dataclass field name in `models.py`.
- **Entities.** Dynamic objects (rules, interfaces, hosts …) go through `DynamicFamily` in `entity.py`, which adds and removes entities as objects appear and disappear. Never change the `unique_id` format: it breaks existing installs.
- **Privacy.** Diagnostics redact credentials, serials, DHCP lease details, SSIDs and access-point IPs. New data with addresses, names or identifiers needs a decision on redaction (`diagnostics.py`).

## Tests

- pytest is mandatory. Every fix comes with a regression test that **fails on the old code** and passes on the new code. Check this.
- Use the realistic fakes, `tests/fake_sophos.py` (XML API) and `tests/fake_snmp.py` (SNMP agent), not `MagicMock` of the client. The fakes behave like SFOS: `update` replaces the whole record, missing mandatory fields answer 501 with `<Params>`, empty results use the real marker, a `<Status>` without a code ("No. of records Zero." on SFOS 22.0.1, #176). When a new object type needs faking, give it the real shape from a cited source.
- Where a sanitised recording of a real answer exists (`tests/fixtures/`), the test uses it, and it checks the entity's state, not only the parser.
- Tests run on the oldest supported Home Assistant (2025.8, Python 3.13) and the current one (Python 3.14).

## Gates: all must pass before a PR

```bash
PYTHON=.venv/bin/python bash scripts/check_all.sh              # current HA: every check, tests, 95 % coverage per module
PYTHON=.venv-min/bin/python bash scripts/check_all.sh --quick  # oldest HA: every check, mypy --strict, tests
```

CI runs the same checks, plus hassfest, HACS validation and CodeQL. `main` is protected: changes go through a pull request with all checks green.

### Who reviews before the merge (#66)

The maintainers are about nine hours apart, so a review round costs a day. Pull requests fall into two groups; `.github/CODEOWNERS` encodes them, and the ruleset requires a code-owner review.

- **First group, approval before the merge:** everything under `custom_components/` except texts and translations (firewall reads and writes, credentials and `config_flow.py`, entities and `unique_id`, config entries and migrations, `diagnostics.py`, `manifest.json`), `hacs.json`, `.github/workflows/release.yml`, `.github/CODEOWNERS`, `CLAUDE.md` and `CONTRIBUTING.md` (they hold these rules), and **any change to a workflow's `permissions:`, to triggers such as `pull_request_target` or `workflow_run`, or to its use of secrets**. CODEOWNERS can't see the last one: ask the other maintainer for a review yourself.
- **Second group, merge on green checks, reviewed afterwards:** docs, tests, other CI and repository checks, `strings.json` and translations, blueprints marked ⚗️, release-notes drafts. Findings from the later review go into a follow-up pull request.
- **"Approve after 1 and 2"** is a promise, not an approval. For the first group, the author pushes 1 and 2 and asks for a fresh approval: the ruleset dismisses the earlier one on every push ("Dismiss stale approvals", "Require approval of the most recent push"), and both settings stay on because they protect exactly this group. For the second group it means: merge once 1 and 2 are done and the checks are green.
- **Keep a first-group approval intact:** what can go in its own second-group PR afterwards (release notes, docs) does.
- **No admin bypass** for the first group.
- **The second group is merged with the admin bypass once the checks are green.** The ruleset requires "approval of the most recent reviewable push" from someone other than the last pusher, whatever CODEOWNERS says, so neither of us can merge our own second-group pull request without it. The setting stays on, because it protects the first group (#66).
- **Daily rhythm:** what should be reviewed in the other maintainer's night is ready by the European evening.
- Don't bundle the two groups in one pull request to get the second group's speed.

## Conventions

- **Language.** Code, comments, commit messages, release notes, README: English. The UI is translated into eight languages: en, de, es, fr, it, nl, pl, pt. Every user-facing string goes into `strings.json` and all eight files in `translations/`; when an English text changes its meaning, update all eight. Keep placeholders (`{name}`) unchanged and use the terms the language's file already uses.
- **Unknown stays unknown.** In new and changed code, a value the firewall did not send, or sent in a form we don't know, is `None` up to the entity, never 0, "off" or "closed". An answer that says there is nothing (#176) is 0 or empty, not unknown.
- **One place.** Don't copy a rule or a calculation; use the existing function.
- **Refactoring and fix** never share a pull request, unless the fix needs it, as when two copies need the same fix (#293).
- **Broad `except`.** One that neither raises the exception again nor logs it with its traceback (`_LOGGER.exception` or `exc_info=True`) needs `# noqa: BLE001  (reason)`; ruff checks this.
- **Ruff.** The rule set is deliberately small, and `ruff format` / isort are deliberately off (see `pyproject.toml`). Do not reformat the aligned constant tables.
- **Comments.** Explain why, and cite sources. Do not restate the code.
- **Never commit** `__pycache__` or other bytecode, virtual environments, coverage files or real addresses, MACs, host names or serial numbers from someone's network. Field data goes into tests only with placeholders: `192.0.2.x` / `198.51.100.x` (RFC 5737), `aa:bb:cc:xx:xx:xx`, invented names. `check_private_data.py` catches private IPv4 addresses, MACs written with `:` or `-`, e-mail addresses and tokens in added lines. IPv6 addresses, CGNAT (100.64.0.0/10), a public WAN address, other MAC notations, names and serial numbers only a reviewer can catch. `check_no_bytecode.py` fails on tracked bytecode.
- **Docs say how things are now.** The README is the start page. How to set up and use something goes into `docs/USER_GUIDE.md`, everything to look up (entities, options, actions, polling, limitations) into `docs/REFERENCE.md`, what a user must do after an update into `docs/UPGRADING.md`, history into the release notes. A section that applies only to some setups starts with an **Applies to** line (with SNMP, with *Allow changes*, XGS hardware). After a visible change in the UI, run `scripts/docs_demo/run.sh` and check the new screenshots before committing them.
- **Release notes** (from 1.4.0b3 on) follow `release-notes/TEMPLATE.md`, the Roomba+ form: sections New, Changed, Fixed, Security, Tested, Known issues, Under the hood; each point starts with the change in bold, then who it applies to and the issue or PR; links absolute, because the file becomes the GitHub release body. What a user must do also goes into `docs/UPGRADING.md`. Earlier notes stay as they are. Writing them is still the maintainers' call (rule 5).
- **Releases** are built by `.github/workflows/release.yml`. It is started by a `v*.*.*` tag, or by hand with the tag as input. It runs the tests, builds `sophos_firewall.zip` without bytecode, checks it, and publishes the release.
