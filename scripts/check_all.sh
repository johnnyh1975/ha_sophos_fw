#!/usr/bin/env bash
# Every check the CI runs, in one command (taken from Roomba+).
#
#   bash scripts/check_all.sh            all checks, then the tests with coverage
#   bash scripts/check_all.sh --quick    all checks, the tests without coverage
#
# Run it with the Python that has Home Assistant and the test tooling
# installed. CI uses two environments, and so does a complete local check:
#
#   current Home Assistant (requirements-test.txt):   the full run;
#     coverage is measured here, as in CI
#   oldest Home Assistant (.github/ci/requirements-test-min.txt, plus mypy
#     as in .github/workflows/typing.yml):            --quick; mypy runs
#     here, and some code paths exist only on newer Home Assistant, so
#     coverage would be short
#
#   PYTHON=/path/to/venv/bin/python bash scripts/check_all.sh
#
# It stops at the first failing step and says which. Not covered here:
# hassfest, HACS validation and CodeQL, which only run on GitHub.

set -euo pipefail
cd "$(dirname "$0")/.."

PY="${PYTHON:-python3}"
quick=0
[ "${1:-}" = "--quick" ] && quick=1

# No bytecode from these runs lands next to the sources.
export PYTHONDONTWRITEBYTECODE=1

step() { printf '\n== %s\n' "$*"; }

step "Repository checks (scripts/check_*.py)"
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
for script in scripts/check_*.py; do
  case "$script" in
    # Needs the coverage report from the test run below.
    scripts/check_coverage_per_module.py) continue ;;
  esac
  echo "-- $script"
  "$PY" "$script" > "$out" 2>&1 || {
    cat "$out"
    echo "FAILED: $script"
    exit 1
  }
done

step "ruff"
"$PY" -m ruff check custom_components/

step "mypy (strict)"
# Strict typing is clean on the oldest Home Assistant only, as in CI
# (typing.yml); newer releases change stubs and signatures.
min_ha="$(sed -n 's/.*# homeassistant==\([0-9.]*\).*/\1/p' .github/ci/requirements-test-min.txt)"
ha="$("$PY" -c 'from homeassistant.const import __version__; print(__version__)' 2>/dev/null || true)"
if ! "$PY" -m mypy --version > /dev/null 2>&1; then
  echo "mypy is not installed here; CI runs it on Home Assistant $min_ha."
elif [ "$ha" != "$min_ha" ]; then
  echo "Skipped: this is Home Assistant ${ha:-?}; CI runs mypy on $min_ha."
else
  "$PY" -m mypy
fi

if [ "$quick" = 1 ]; then
  step "Tests"
  "$PY" -m pytest tests/ -n auto -q -p no:cacheprovider
else
  step "Tests with coverage"
  COVERAGE_CORE=sysmon "$PY" -m pytest tests/ -n auto -q -p no:cacheprovider \
    --cov=custom_components/sophos_firewall --cov-branch --cov-report=xml
  step "95 % line coverage in every module"
  "$PY" scripts/check_coverage_per_module.py coverage.xml
fi

printf '\nAll checks passed.\n'
