# Contributing

Thanks for helping with the Sophos Firewall integration! This page explains how changes get into the repository. If you work with an AI assistant, point it to [CLAUDE.md](CLAUDE.md): it holds the same rules in more detail.

## The short version

1. **Talk first.** Open an issue (or comment on one) describing what you want to change and why. Bigger changes and anything touching the firewall's configuration are agreed between the maintainers before code is written.
2. **Branch and pull request.** Work on a branch, open a pull request against `main`. Direct pushes to `main` are blocked.
3. **Green checks and one approval.** All CI checks must pass, and the other maintainer approves the pull request. Open review comments must be answered.
4. **The maintainers decide on versions and releases.** Pull requests do not change the version number.

## What makes a good change

- **Based on real data.** The firewall's API has many quirks. Every XML tag, field, status code or SNMP OID must come from a real source: your own firewall's debug log or diagnostics, Sophos documentation, the Sophos SDK, or the MIB. Put the source in a code comment. If something can't be verified, say so in the pull request; it is then marked as untested (⚗️) in the README.
- **Root cause, not symptom.** For a bug, explain what actually goes wrong, and add a test that fails without your fix.
- **Safe writes.** Changes to the firewall only happen when the user has turned on "Allow changes", and always as read → change → write the whole object back → confirm.
- **Small steps.** One topic per pull request.

## Testing on your own machine

You need Python 3.13 (oldest supported Home Assistant, 2025.8) and Python 3.14 (current Home Assistant).

```bash
# oldest supported Home Assistant
python3.13 -m venv .venv-min
.venv-min/bin/pip install -r .github/ci/requirements-test-min.txt "mypy==2.3.1" ruff
.venv-min/bin/python -m pytest tests/ -n auto -q
.venv-min/bin/mypy
.venv-min/bin/ruff check custom_components/

# current Home Assistant
python3.14 -m venv .venv
.venv/bin/pip install -r requirements-test.txt
.venv/bin/python -m pytest tests/ -n auto -q

# repository checks (plain Python)
python3 scripts/check_translations.py
python3 scripts/check_version_badge.py
python3 scripts/check_markdown_links.py
```

The tests use realistic fakes of the firewall (`tests/fake_sophos.py`, `tests/fake_snmp.py`), so no firewall is needed. Testing on a real firewall is still very welcome. Please describe in the pull request what you tried and on which model and SFOS version.

## Translations

The UI is available in eight languages: English, German, Spanish, French, Italian, Dutch, Polish and Portuguese. Every text a user sees lives in `custom_components/sophos_firewall/strings.json` and in the eight files under `translations/` (`en`, `de`, `es`, `fr`, `it`, `nl`, `pl`, `pt`). `scripts/check_translations.py` fails if a key is missing in one of them.

A new or changed text goes into all eight files. If you can't translate it into a language, put the English text there and say so in the pull request; a maintainer will translate it. Keep placeholders such as `{name}` unchanged.

## Reporting a problem

Open an issue with:
- the integration version
- the firewall model and SFOS version
- a debug log: Settings → Devices & services → Sophos Firewall → ⋮ → *Enable debug logging*, reproduce the problem, then *Disable debug logging*
- if useful, the diagnostics file (it redacts credentials and personal data)
