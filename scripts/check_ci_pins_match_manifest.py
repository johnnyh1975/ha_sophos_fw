#!/usr/bin/env python3
"""Fail if CI tests a library version the manifest does not allow.

Taken from Roomba+ (scripts/check_ci_pins_match_manifest.py there) and
made to understand ranges.

WHY. `manifest.json` decides what users get; the test requirements decide
what CI tests against. When they drift, CI goes green against a version
nobody runs. It happened here: Dependabot raised `puresnmp` in
requirements-test.txt to 2.0.2 on 2026-11-01 while the manifest kept
`puresnmp==2.0.1`, so the "current Home Assistant" test job tested a
library users never got, through two releases.

WHAT. Every `name==version` pin in the test requirement files and the
workflows, for a package the manifest names, must satisfy the manifest's
specifier: equal to an `==` pin, inside a range such as `>=7.1.21,<8`.
A package the manifest names without a version accepts every pin.
"""

from __future__ import annotations

import json
import pathlib
import re
import sys

try:
    from packaging.requirements import Requirement
    from packaging.version import Version
except ImportError:  # a bare CI Python: pip carries its own copy
    from pip._vendor.packaging.requirements import Requirement  # type: ignore[no-redef]
    from pip._vendor.packaging.version import Version  # type: ignore[no-redef]

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "custom_components" / "sophos_firewall" / "manifest.json"
SOURCES = (
    ROOT / "requirements-test.txt",
    ROOT / ".github" / "ci" / "requirements-test-min.txt",
    *sorted((ROOT / ".github" / "workflows").glob("*.yml")),
)

#: pip accepts spaces around `==` (`pysnmp == 8.0.0`).
_PIN = re.compile(
    r"(?<![\w.-])([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]*\])?\s*==\s*([0-9][\w.]*)"
)


def _normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def violations(requirements: list[str], sources: dict[str, str]) -> list[str]:
    """`path:line  name==version  (manifest: spec)` for every pin outside its spec.

    `requirements` are manifest lines, `sources` maps a file name to its text.
    """
    wanted = {_normalise(req.name): req for req in (Requirement(line) for line in requirements)}
    problems: list[str] = []
    for path, text in sources.items():
        for number, line in enumerate(text.splitlines(), 1):
            code = line.split("#", 1)[0]
            for name, version in _PIN.findall(code):
                req = wanted.get(_normalise(name))
                if req is not None and not req.specifier.contains(Version(version), prereleases=True):
                    problems.append(f"  {path}:{number}  {name}=={version}  (manifest.json: {req})")
    return problems


def main() -> int:
    requirements = json.loads(MANIFEST.read_text(encoding="utf-8")).get("requirements", [])
    if not requirements:
        print("manifest.json requires nothing; nothing to compare.")
        return 0
    sources = {
        str(path.relative_to(ROOT)): path.read_text(encoding="utf-8")
        for path in SOURCES
        if path.exists()
    }
    problems = violations(requirements, sources)
    if problems:
        print(
            "CI installs versions manifest.json does not allow:\n"
            + "\n".join(problems)
            + "\n\nmanifest.json is what users get. Align the pin, or change the"
            " manifest on purpose."
        )
        return 1
    print("OK: every CI pin satisfies manifest.json (" + ", ".join(requirements) + ").")
    return 0


if __name__ == "__main__":
    sys.exit(main())
