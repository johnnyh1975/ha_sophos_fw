#!/usr/bin/env python3
"""Reject private data in newly added lines.

Taken from Roomba+ (scripts/check_private_data.py there), without its
robot-specific patterns.

WHY THIS EXISTS. Test data here comes from field data: diagnostics, debug
logs and API answers of real firewalls, which carry the addresses, MACs
and names of someone's network. Such values have reached this repository
before, from where they stay in the history. A value copied from a log
into a test is easy to miss in review: a reviewer reads for logic; this
reads for what must never be published.

WHAT IT LOOKS AT. Only lines a change adds, so data already in the
history does not fail every run, and a new leak cannot hide behind it:

  - private IPv4 addresses (10/8, 172.16/12, 192.168/16) -- tests use
    the documentation ranges 192.0.2.0/24, 198.51.100.0/24 and
    203.0.113.0/24 instead (RFC 5737)
  - MAC addresses, except the placeholders listed in _PLACEHOLDER_MACS
  - e-mail addresses outside example domains and noreply addresses
  - AWS access keys, GitHub tokens, JWTs and bearer tokens

WHAT IT CANNOT SEE. Host names, rule and object names, serial numbers
and SNMP communities have no shape that tells a real one from an
invented one. Nor does it look for IPv6 addresses (ULA, link-local),
CGNAT addresses (100.64.0.0/10), a firewall's public WAN address, or
MACs without separators or in Cisco's dotted form. Those stay a
reviewer's job.

WHICH LINES. `--base REV` compares against REV (CI passes the pushed
range or the pull request's base); `--staged` checks what is about to
be committed; `--all` checks every tracked file, for an audit. With no
option it compares against `origin/main`, which is what a release
package will add on GitHub.

A line that must keep such a value -- a third-party licence, say -- is
let through by a path in ALLOWED_PATHS, not by a marker in the line:
a marker is one copy-paste away from a real leak.

Exit 0: nothing found. Exit 1: findings, printed as path:line and the
category -- never the value itself, so the CI log does not republish it.
Exit 2: the base revision is not in the clone, so nothing could be
checked; that must not pass as "nothing found".
"""

from __future__ import annotations

import argparse
import ipaddress
import re
import subprocess
import sys
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

#: Files whose added lines are not checked: third-party text that names
#: its authors, and nothing else. None so far.
ALLOWED_PATHS: tuple[str, ...] = ()

#: Binary files are skipped; git reports them without lines anyway.
_BINARY_SUFFIXES = (".png", ".jpg", ".gif", ".ico", ".ttf", ".zip", ".woff", ".woff2")

#: The lookahead lets a full stop end the address ("… 192.0.2.1."), but
#: not a fifth group of digits.
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
#: Written in pieces so this file does not fail its own check.
_PRIVATE_NETS = tuple(
    ipaddress.ip_network(".".join(parts))
    for parts in (("10", "0", "0", "0/8"), ("172", "16", "0", "0/12"), ("192", "168", "0", "0/16"))
)
_MAC = re.compile(r"(?i)(?<![0-9a-f:])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f:-])")
#: The placeholders this project uses. Any other MAC fails, including
#: locally administered ones: phones use random addresses of that kind.
_PLACEHOLDER_MACS = (
    re.compile(r"(?i)^00([:-]00){5}$"),
    re.compile(r"(?i)^ff([:-]ff){5}$"),
    re.compile(r"(?i)^aa[:-]bb[:-]cc([:-][0-9a-f]{2}){3}$"),
    re.compile(r"(?i)^00[:-]00[:-]5e[:-]00[:-]53[:-][0-9a-f]{2}$"),  # RFC 9542 documentation range
    re.compile(r"(?i)^02[:-]00[:-]5e[:-]10[:-]00[:-][0-9a-f]{2}$"),  # the MAC host tests
    re.compile(r"(?i)^02([:-]00){5}$"),  # README: the block placeholder
)
_EMAIL = re.compile(
    r"(?<![\w.+-])[\w.+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?![\w.-])"
)
#: `icon@2x.png` and `git@v0.1.11a6` are file names and pins, not mail.
_FILE_SUFFIXES = frozenset({"png", "jpg", "gif", "svg", "json", "py", "md", "yaml", "yml", "txt", "zip"})
#: RFC 2606 reserves example.com/.org/.net (§3) and the TLDs .example,
#: .invalid, .test and .localhost (§2); none can belong to a real mailbox.
_EXAMPLE_DOMAINS = re.compile(
    r"(?i)(^|\.)(example\.(com|org|net)|example|invalid|test|localhost|"
    r"users\.noreply\.github\.com|anthropic\.com)$"
)
_SECRETS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{20,}")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("bearer token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{24,}")),
)


@dataclass(frozen=True)
class Finding:
    """One category at one place; deliberately without the value."""

    path: str
    line: int
    category: str


def categories(text: str) -> list[str]:
    """The kinds of private data in one line, in a stable order."""
    found: list[str] = []
    for raw in _IPV4.findall(text):
        try:
            address = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if any(address in net for net in _PRIVATE_NETS):
            found.append("private IPv4 address")
            break
    for mac in _MAC.finditer(text):
        if not any(p.match(mac.group(0)) for p in _PLACEHOLDER_MACS):
            found.append("MAC address")
            break
    if any(
        not _EXAMPLE_DOMAINS.search(d) and d.rsplit(".", 1)[-1].lower() not in _FILE_SUFFIXES
        for d in _EMAIL.findall(text)
    ):
        found.append("e-mail address")
    found.extend(name for name, pattern in _SECRETS if pattern.search(text))
    return found


def _target(name: str) -> str | None:
    """The file a `+++ ` header names; None for a deleted file.

    Git appends a tab to a name with a space, and quotes a name with
    special characters in C style (octal escapes of the UTF-8 bytes).
    """
    name = name.rstrip("\t")
    if name.startswith('"') and name.endswith('"'):
        name = (
            name[1:-1].encode("latin-1").decode("unicode_escape")
            .encode("latin-1").decode("utf-8")
        )
    return name[2:] if name.startswith("b/") else None


def added_lines(diff: str) -> Iterator[tuple[str, int, str]]:
    """(path, line number, text) for every line a unified diff adds.

    A `+++ ` line is a file header only between `diff --git` and the first
    `@@`; inside a hunk it is an added line that starts with `++`.
    """
    path: str | None = None
    in_header = False
    line = 0
    for row in diff.splitlines():
        if row.startswith("diff --git "):
            path, in_header = None, True
        elif in_header and row.startswith("+++ "):
            path = _target(row[4:])
        elif row.startswith("@@"):
            in_header = False
            match = re.search(r"\+(\d+)", row)
            line = int(match.group(1)) if match else 0
        elif in_header or path is None:
            continue
        elif row.startswith("+"):
            yield path, line, row[1:]
            line += 1
        elif not row.startswith(("-", "\\")):
            line += 1


def find(lines: Iterable[tuple[str, int, str]]) -> list[Finding]:
    """Findings in the given lines, allowed paths and binaries left out."""
    findings: list[Finding] = []
    for path, number, text in lines:
        if path.startswith(ALLOWED_PATHS) or path.endswith(_BINARY_SUFFIXES):
            continue
        findings.extend(Finding(path, number, c) for c in categories(text))
    return findings


def _git(*args: str) -> str:
    # quotePath off: non-ASCII names come as they are, not octal-escaped.
    return subprocess.run(
        ["git", "-c", "core.quotePath=false", *args],
        capture_output=True, text=True, check=True,
    ).stdout


def _all_lines() -> Iterator[tuple[str, int, str]]:
    for path in _git("ls-files").splitlines():
        if path.startswith(ALLOWED_PATHS) or path.endswith(_BINARY_SUFFIXES):
            continue
        try:
            with open(path, encoding="utf-8") as handle:
                for number, text in enumerate(handle, start=1):
                    yield path, number, text
        except (OSError, UnicodeDecodeError):
            continue


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reject private data in newly added lines.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--base", help="compare against this revision")
    mode.add_argument("--staged", action="store_true", help="check the staged changes")
    mode.add_argument("--all", action="store_true", help="check every tracked file")
    args = parser.parse_args(argv)

    if args.all:
        lines: Iterable[tuple[str, int, str]] = _all_lines()
        what = "every tracked file"
    elif args.staged:
        lines = added_lines(_git("diff", "--cached", "--unified=0", "--no-color"))
        what = "the staged changes"
    else:
        base = args.base or "origin/main"
        try:
            diff = _git("diff", "--unified=0", "--no-color", f"{base}...HEAD")
        except subprocess.CalledProcessError:
            print(f"::error::{base} is not in this clone; nothing was checked")
            return 2
        lines = added_lines(diff)
        what = f"lines added since {base}"

    findings = find(lines)
    if not findings:
        print(f"OK: no private data in {what}")
        return 0
    print(f"{len(findings)} finding(s) in {what}:\n")
    for f in findings:
        print(f"::error file={f.path},line={f.line}::{f.category}")
    print(
        "\n  Use placeholders: 192.0.2.x for addresses (RFC 5737), aa:bb:cc:xx:xx:xx\n"
        "  for MACs, user@example.com for accounts. A third-party file that\n"
        "  names its authors goes in ALLOWED_PATHS."
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
