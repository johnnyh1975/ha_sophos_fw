"""Read entities from a Sophos Firewall (research, ha_sophos_fw #300).

READ ONLY: one <Get><TAG/></Get> per tag, one after the other, nothing else.
The password comes from the macOS Keychain (service "sophos-xgs-api",
account = the API user); without such an entry it is asked for (not shown).
It is never taken from the command line or a file, and not printed or saved.
The raw answers are saved to OUT_DIR/<TAG>-<UTC time>.xml for local use
only: they may hold real names and addresses. A rejected login stops at once.

    python3 -I xgs_get.py HOST USER OUT_DIR TAG [TAG ...]

The certificate fingerprint is pinned on first use (OUT_DIR/../pin.txt);
a different certificate later stops the script.
"""

from __future__ import annotations

import getpass
import hashlib
import http.client
import ssl
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

PATH = "/webconsole/APIController"
MAX_ANSWER = 10 * 1024 * 1024


def keychain_password(user: str) -> str:
    found = subprocess.run(
        ["security", "find-generic-password", "-s", "sophos-xgs-api", "-a", user, "-w"],
        check=False, capture_output=True, text=True,
    )
    if found.returncode == 0:
        return found.stdout.rstrip("\n")
    return getpass.getpass(f"Password of {user} (not shown): ")


def get(host: str, user: str, password: str, tag: str, out: Path, pin_file: Path) -> bool:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # self-signed; pinned below instead
    conn = http.client.HTTPSConnection(host, 4444, timeout=120, context=context)
    conn.connect()
    seen = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
    if pin_file.exists():
        if pin_file.read_text().strip() != seen:
            print("The firewall shows another certificate than the pinned one. Stopped.")
            conn.close()
            return False
    else:
        pin_file.write_text(seen + "\n")
        print(f"Pinned certificate {seen[:16]}...")

    request = (
        f"<Request><Login><Username>{escape(user)}</Username>"
        f"<Password>{escape(password)}</Password></Login>"
        f"<Get><{tag}/></Get></Request>"
    )
    started = time.monotonic()
    try:
        conn.request(
            "POST", PATH, body=urllib.parse.urlencode({"reqxml": request}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        answer = conn.getresponse().read(MAX_ANSWER + 1)
    finally:
        conn.close()
    seconds = round(time.monotonic() - started, 1)
    if len(answer) > MAX_ANSWER:
        print("Answer too long. Stopped.")
        return False
    root = ET.fromstring(answer)
    if "success" not in (root.findtext("Login/status") or "").lower():
        print("Login rejected. Stopped, not tried again.")
        return False
    name = out / f"{tag}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.xml"
    name.write_bytes(answer)
    print(f"{tag}: answered in {seconds} s, APIVersion {root.get('APIVersion')}, saved {name}")
    return True


def main() -> int:
    if len(sys.argv) < 5:
        print(__doc__)
        return 2
    host, user, out, tags = sys.argv[1], sys.argv[2], Path(sys.argv[3]), sys.argv[4:]
    if not all(tag.isalnum() for tag in tags):
        print("TAG must be letters and digits only.")
        return 2
    out.mkdir(parents=True, exist_ok=True)
    pin_file = out.parent / "pin.txt"
    password = keychain_password(user)
    for tag in tags:
        if not get(host, user, password, tag, out, pin_file):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
