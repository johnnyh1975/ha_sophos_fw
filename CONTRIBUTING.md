# Contributing

Thanks for helping with the Sophos Firewall integration! This page explains how changes get into the repository. If you work with an AI assistant, point it to [CLAUDE.md](CLAUDE.md): it holds the same rules in more detail.

## The short version

1. **Talk first.** Open an issue (or comment on one) describing what you want to change and why. Bigger changes and anything touching the firewall's configuration are agreed between the maintainers before code is written.
2. **Branch and pull request.** Work on a branch, open a pull request against `main`. Direct pushes to `main` are blocked.
3. **Green checks, and an approval where it matters.** All CI checks must pass. Code under `custom_components/` (except texts and translations), `hacs.json`, the release workflow, `CODEOWNERS`, `CLAUDE.md`, `CONTRIBUTING.md` and changes to a workflow's permissions, triggers or secrets need the other maintainer's approval before the merge. Docs, tests, other CI, translations, ⚗️ blueprints and release-notes drafts are merged on green checks and reviewed afterwards. Details in [CLAUDE.md](CLAUDE.md#who-reviews-before-the-merge-66). Open review comments must be answered.
4. **The maintainers decide on versions and releases.** Pull requests do not change the version number and add no release notes; describe the change in the pull request, and it is written up at release in the form of [`release-notes/TEMPLATE.md`](release-notes/TEMPLATE.md). If users have to do something after updating, say so: it goes into [`docs/UPGRADING.md`](docs/UPGRADING.md).

## What makes a good change

- **Based on real data.** The firewall's API has many quirks. Every XML tag, field, status code or SNMP OID must come from a real source: your own firewall's debug log or diagnostics, Sophos documentation, the Sophos SDK, or the MIB. Put the source in a code comment. If something can't be verified, say so in the pull request; it is then marked as untested (⚗️) in the README.
- **Root cause, not symptom.** For a bug, explain what actually goes wrong, and add a test that fails without your fix.
- **Safe writes.** Changes to the firewall only happen when the user has turned on "Allow changes", and always as read → change → write the whole object back → confirm.
- **Unknown stays unknown.** New and changed code keeps unknown, missing and zero apart, from the firewall's answer to the entity: a value the firewall did not send is `None`, never 0, "off" or "closed". An answer that says there is nothing (#176) is 0 or empty, not unknown.
- **One place.** A rule or a calculation is written once; use the existing function instead of copying it.
- **Tested to the end.** Where a sanitised recording of a real answer exists, the test uses it, and it checks the entity's state, not only the parser.
- **Small steps.** One topic per pull request. A refactoring and a fix never share one, unless the fix needs it, as when two copies need the same fix (#293).
- **No silent broad `except`.** One that neither raises the exception again nor logs it with its traceback (`_LOGGER.exception` or `exc_info=True`) needs `# noqa: BLE001  (reason)`; ruff checks this.
- **No private data.** Test data often starts as someone's diagnostics or log. Before it goes into a test, replace addresses with `192.0.2.x` or `198.51.100.x` (RFC 5737), MACs with `aa:bb:cc:xx:xx:xx`, and names, serial numbers and accounts with invented ones. The CI checks addresses, MACs, e-mail addresses and tokens in every added line (`scripts/check_private_data.py`); names and serial numbers it cannot recognise.

## Testing on your own machine

You need Python 3.13 (oldest supported Home Assistant, 2025.8) and Python 3.14 (current Home Assistant).

```bash
# current Home Assistant: every check, the tests with coverage
python3.14 -m venv .venv
.venv/bin/pip install -r requirements-test.txt
PYTHON=.venv/bin/python bash scripts/check_all.sh

# oldest supported Home Assistant: every check, mypy, the tests
python3.13 -m venv .venv-min
.venv-min/bin/pip install -r .github/ci/requirements-test-min.txt "mypy==2.3.1" "$(grep -E '^ruff==' requirements-test.txt)"
PYTHON=.venv-min/bin/python bash scripts/check_all.sh --quick
```

`scripts/check_all.sh` runs what the CI runs, except hassfest, the HACS validation and CodeQL. It stops at the first failing step.

The tests use realistic fakes of the firewall (`tests/fake_sophos.py`, `tests/fake_snmp.py`), so no firewall is needed. Testing on a real firewall is still very welcome. Please describe in the pull request what you tried and on which model and SFOS version.

## Documentation

The [README](README.md) is the start page. How to set up and use something is in the [user guide](docs/USER_GUIDE.md), everything to look up in the [reference](docs/REFERENCE.md), what to do after an update in the [upgrade notes](docs/UPGRADING.md). A change users will notice updates the page it belongs to, in the same pull request. The screenshots come from a demo Home Assistant against the test fakes: [`scripts/docs_demo`](scripts/docs_demo/README.md) makes them again.

## Translations

The UI is available in eight languages: English, German, Spanish, French, Italian, Dutch, Polish and Portuguese. Every text a user sees lives in `custom_components/sophos_firewall/strings.json` and in the eight files under `translations/` (`en`, `de`, `es`, `fr`, `it`, `nl`, `pl`, `pt`). `scripts/check_translations.py` fails if a key is missing in one of them.

A new or changed text goes into all eight files. If you can't translate it into a language, put the English text there and say so in the pull request; a maintainer will translate it. Keep placeholders such as `{name}` unchanged.

## Reporting a problem

Open an issue with:
- the integration version
- the firewall model and SFOS version
- a debug log: Settings → Devices & services → Sophos Firewall → ⋮ → *Enable debug logging*, reproduce the problem, then *Disable debug logging*
- if useful, the diagnostics file (it redacts credentials and personal data)
