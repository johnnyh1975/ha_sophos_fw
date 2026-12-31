"""Read the SNMP agent record of a Sophos Firewall once: read-only (#303).

Run (Python 3.9 or later, nothing to install):

    python3 -I read_snmp_agent.py 192.0.2.1 --service <keychain service> [--account admin]

The password comes from the macOS Keychain (``security find-generic-password``);
without --service it is asked for (not shown). It sends one <Get> for
SNMPAgentConfiguration, the tag the integration uses (const.py), and changes
nothing. It stops at once if the login is rejected, so the firewall does not
lock the address out.

On screen: each field with "empty", "missing" or its length; the values of the
switch fields only (Status and the like). The raw answer, without the login,
goes to snmp-agent-answer-<UTC time>.xml in the folder given with --out (default: the
current folder). It may hold the firewall's name: keep it local.

The firewall's certificate is not checked: run it in your own network only.
"""

from __future__ import annotations

import argparse
import getpass
import ssl
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

TAG = "SNMPAgentConfiguration"
# Values shown in full: switches, not names.
SHOWN = {"Status", "EnableAgent", "ManagerPort", "AgentPort"}
# Fields #303 is about: mandatory, up to 100 characters (API docs 21.5/22.0).
MANDATORY = ("Name", "Location", "ContactPerson")


def password_from(service: str | None, account: str) -> str:
    if not service:
        return getpass.getpass(f"Password of {account} (not shown): ")
    found = subprocess.run(
        ["security", "find-generic-password", "-s", service, "-a", account, "-w"],
        capture_output=True, text=True, check=False,
    )
    if found.returncode != 0:
        sys.exit(f"No Keychain entry for service {service!r}, account {account!r}; nothing was sent.")
    return found.stdout.rstrip("\n")


def describe(elem: ET.Element, depth: int = 0) -> None:
    pad = "  " * depth
    for child in elem:
        if len(child):
            print(f"{pad}{child.tag}:")
            describe(child, depth + 1)
            continue
        text = child.text or ""
        if child.tag in SHOWN:
            shown = repr(text)
        elif not text.strip():
            shown = "empty" + (" (whitespace)" if text else "")
        else:
            shown = f"{len(text)} characters"
        code = child.get("code")
        print(f"{pad}{child.tag}: {shown}" + (f"  [code {code}]" if code else ""))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("host")
    parser.add_argument("--service", help="Keychain service of the login")
    parser.add_argument("--account", default="admin")
    parser.add_argument("--out", type=Path, default=Path.cwd())
    args = parser.parse_args()

    password = password_from(args.service, args.account)
    login = (
        f"<Login><Username>{escape(args.account)}</Username>"
        f"<Password>{escape(password)}</Password></Login>"
    )
    body = f"<Request>{login}<Get><{TAG}/></Get></Request>"
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    request = urllib.request.Request(
        f"https://{args.host}:4444/webconsole/APIController",
        data=urllib.parse.urlencode({"reqxml": body}).encode(), method="POST",
    )
    with urllib.request.urlopen(request, timeout=60, context=context) as answer:
        raw = answer.read()
    root = ET.fromstring(raw)

    status = root.find("Login/status")
    if status is None or "success" not in (status.text or "").lower():
        print("Login rejected: stopping (check user, password and the allowed API addresses).")
        return 1
    print(f"APIVersion: {root.get('APIVersion')}")

    stamp = __import__("time").strftime("%Y%m%dT%H%M%SZ", __import__("time").gmtime())
    out = args.out / f"snmp-agent-answer-{stamp}.xml"
    out.parent.mkdir(parents=True, exist_ok=True)
    root.remove(root.find("Login"))  # nothing of the login is kept
    out.write_bytes(ET.tostring(root, encoding="utf-8"))

    records = root.findall(TAG)
    if not records:
        print(f"No <{TAG}> in the answer. Top-level tags: {[c.tag for c in root]}")
        return 1
    for record in records:
        print(f"<{TAG}>")
        describe(record, 1)
        missing = [f for f in MANDATORY if record.find(f) is None]
        empty = [f for f in MANDATORY if (e := record.find(f)) is not None and not (e.text or "").strip()]
        print(f"Mandatory fields empty: {empty or 'none'}; missing: {missing or 'none'}")
    print(f"Raw answer (without the login): {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
