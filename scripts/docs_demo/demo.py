"""The documentation demo: one Home Assistant, one simulated firewall.

Steps for run.sh, each a subcommand. Run with the Python that has Home
Assistant, home-assistant-frontend, pytest-homeassistant-custom-component
(for the fakes), playwright and Pillow installed.

    python demo.py onboard <demo_dir>          first user and an access token
    python demo.py shots <demo_dir>            set up and configure the firewall
                                               in the browser, every screenshot
                                               into <demo_dir>/shots
    python demo.py images <demo_dir> <target>  crop and shrink them for docs/images

Everything in the demo is made up: the firewall is the test fakes, its
address is 127.0.0.1, and the passwords exist only here.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any


HA = "http://127.0.0.1:8123"
#: The demo's own login, used by nobody else.
USER, PASSWORD = "demo", "demo-demo-demo"


# ── Home Assistant API ────────────────────────────────────────────────────────

def _post(path: str, data: dict[str, Any], token: str | None = None, form: bool = False) -> Any:
    if form:
        body = "&".join(f"{k}={v}" for k, v in data.items()).encode()
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
    else:
        body = json.dumps(data).encode()
        headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    with urllib.request.urlopen(urllib.request.Request(HA + path, body, headers)) as r:
        raw = r.read()
    return json.loads(raw) if raw else {}


def _device_id(demo: Path) -> str:
    """The firewall's device, from the device registry (websocket only)."""
    import aiohttp  # noqa: PLC0415 -- installed with Home Assistant

    token = json.loads((demo / "token.json").read_text())["access_token"]

    async def run() -> str:
        async with aiohttp.ClientSession() as session:
            async with session.ws_connect(HA + "/api/websocket", max_msg_size=0) as ws:
                await ws.receive_json()
                await ws.send_json({"type": "auth", "access_token": token})
                await ws.receive_json()
                await ws.send_json({"id": 1, "type": "config/device_registry/list"})
                devices = (await ws.receive_json())["result"]
        return next(
            d["id"] for d in devices if any(i[0] == "sophos_firewall" for i in d["identifiers"])
        )

    return asyncio.run(run())


def onboard(demo: Path) -> None:
    """The first user, the rest of onboarding, and a token for the browser."""
    client = HA + "/"
    code = _post("/api/onboarding/users", {
        "client_id": client, "name": "Demo", "username": USER,
        "password": PASSWORD, "language": "en",
    })["auth_code"]
    token = _post("/auth/token", {
        "grant_type": "authorization_code", "code": code, "client_id": client,
    }, form=True)
    access = token["access_token"]
    _post("/api/onboarding/core_config", {}, access)
    _post("/api/onboarding/analytics", {}, access)
    _post("/api/onboarding/integration", {
        "client_id": client, "redirect_uri": HA + "/?auth_callback=1",
    }, access)
    (demo / "token.json").write_text(json.dumps(token))
    _add_household(access)
    print("onboarded")


#: People without admin rights, for "Also allowed for" (#104). Made up.
HOUSEHOLD = ("Alex", "Sam")


def _add_household(token: str) -> None:
    """Users without admin rights, without a login: the options list them."""
    import aiohttp  # noqa: PLC0415 -- installed with Home Assistant

    async def run() -> None:
        async with aiohttp.ClientSession() as session:
            async with session.ws_connect(HA + "/api/websocket") as ws:
                await ws.receive_json()
                await ws.send_json({"type": "auth", "access_token": token})
                await ws.receive_json()
                for n, name in enumerate(HOUSEHOLD, start=1):
                    await ws.send_json({
                        "id": n, "type": "config/auth/create",
                        "name": name, "group_ids": ["system-users"],
                    })
                    assert (await ws.receive_json())["success"], name

    asyncio.run(run())


# ── screenshots ──────────────────────────────────────────────────────────────

def shots(demo: Path, chrome: str) -> None:
    """Set the firewall up and configure it the way a user does, in the
    browser, and take the screenshots on the way. A dialog is shot on its
    own; pages are shot whole."""
    from playwright.async_api import Page, async_playwright  # noqa: PLC0415

    token = json.loads((demo / "token.json").read_text())
    out = demo / "shots"
    out.mkdir(exist_ok=True)

    async def dialog(page: Page, name: str) -> None:
        await page.wait_for_timeout(1500)
        box = await page.get_by_role("dialog").last.bounding_box()
        assert box, f"no dialog for {name}"
        await page.screenshot(path=str(out / f"{name}.png"), clip=box)
        print("shot", name)

    async def next_step(page: Page) -> None:
        await page.get_by_role("button", name="Submit").click()

    async def options(page: Page) -> None:
        await page.goto(HA + "/config/integrations/integration/sophos_firewall")
        await page.get_by_role("button", name="Configure").first.click()
        await page.get_by_text("Data and intervals").wait_for()

    async def take() -> None:
        async with async_playwright() as p:
            browser = await p.chromium.launch(executable_path=chrome, args=["--no-sandbox"])
            tokens = {"access_token": token["access_token"], "token_type": "Bearer",
                      "expires_in": 1800, "hassUrl": HA, "clientId": HA + "/",
                      "expires": 4102444800000, "refresh_token": token["refresh_token"]}
            ctx = await browser.new_context(viewport={"width": 1280, "height": 1100},
                                            device_scale_factor=2, locale="en-US",
                                            timezone_id="Europe/Berlin")
            await ctx.add_init_script(
                f"localStorage.setItem('hassTokens', {json.dumps(json.dumps(tokens))});"
                "localStorage.setItem('selectedLanguage', '\"en\"');"
                "localStorage.setItem('dockedSidebar', '\"always_hidden\"');"
            )
            page = await ctx.new_page()

            # Setup: the connection, the certificate, what Home Assistant may do,
            # its own account, done.
            await page.goto(HA + "/config/integrations/dashboard/add?domain=sophos_firewall")
            # A freshly installed Home Assistant can take a while to get here.
            await page.get_by_role("button", name="OK", exact=True).click(timeout=120000)
            await page.get_by_role("textbox", name="Host").fill("127.0.0.1")
            await page.get_by_role("textbox", name="Username").fill("admin")
            await page.get_by_role("textbox", name="Password").fill("secret")
            await next_step(page)
            # Verification off: the certificate is shown before the login (#151).
            await page.get_by_text("Confirm the firewall's certificate").wait_for(timeout=30000)
            await dialog(page, "setup_certificate")
            await next_step(page)
            await page.get_by_text("What may Home Assistant do?").wait_for(timeout=30000)
            await page.get_by_text("View and switch").click()
            await page.get_by_role("checkbox", name="Report failed sign-ins").click(force=True)
            await page.get_by_role("checkbox", name="Receive NetFlow").click(force=True)
            await dialog(page, "setup_scope")
            # The address as firewall.py sees it, not this machine's 127.0.0.1.
            await page.get_by_text("Details", exact=True).click()
            await page.get_by_role("textbox", name="IPv4 address").fill("192.0.2.10")
            await next_step(page)
            # The firewall's zone is closed for SNMP.
            await page.get_by_text("Show system values?").wait_for(timeout=30000)
            await dialog(page, "setup_snmp")
            await page.get_by_text("Yes, only for Home Assistant").click()
            # Over TLS, the longer way: a certificate, its import, a connection.
            await page.get_by_text("How syslog arrives").wait_for(timeout=30000)
            await page.get_by_text("TLS, encrypted").click()
            await dialog(page, "setup_transport")
            await next_step(page)
            await page.get_by_text("Ports of Home Assistant", exact=True).wait_for(timeout=30000)
            await dialog(page, "setup_reception")
            await next_step(page)
            # What will be added, a page for each. "Continue" leads to the next.
            await page.get_by_text("Add this syslog server?").wait_for(timeout=60000)
            await page.get_by_text("Continue to NetFlow").click()
            await page.get_by_text("Add this NetFlow server?").wait_for(timeout=60000)
            await dialog(page, "setup_preview")
            await page.get_by_text("Write this to the firewall").click()
            await page.get_by_text("Home Assistant now has its own account").wait_for(timeout=120000)
            await dialog(page, "setup_done")
            await next_step(page)
            await page.get_by_text("Connected to").wait_for(timeout=60000)
            await page.keyboard.press("Escape")

            # Options: the menu, Allow changes (on since the setup), Data and intervals.
            await options(page)
            await dialog(page, "options_menu")
            await page.get_by_text("Allow changes").first.click()
            await page.get_by_text("Who can switch?").click()  # collapsed: nobody is ticked
            await page.wait_for_timeout(600)  # until it is open
            await page.get_by_role("checkbox", name=HOUSEHOLD[1]).click(force=True)
            await dialog(page, "options_write_access")
            await next_step(page)
            await page.wait_for_timeout(3000)
            await options(page)
            await page.get_by_text("Syslog", exact=True).click()
            await page.get_by_text("Only in Home Assistant").click()
            await page.get_by_text("Receive syslog").wait_for()
            await dialog(page, "options_syslog")
            await page.keyboard.press("Escape")
            # The server alone, also on the firewall, up to the end.
            await options(page)
            await page.get_by_text("Syslog", exact=True).click()
            await page.get_by_text("Set up, also on the firewall").click()
            await page.get_by_role("textbox", name="Username").fill("admin", timeout=60000)
            await page.get_by_role("textbox", name="Password").fill("secret")
            await next_step(page)
            await page.get_by_text("How syslog arrives").wait_for(timeout=60000)
            await next_step(page)
            await page.get_by_text("Where the firewall sends").wait_for(timeout=60000)
            await page.get_by_role("textbox", name="IPv4 address").fill("192.0.2.10")
            await dialog(page, "options_syslog_firewall")
            await next_step(page)
            await page.get_by_text("Write this to the firewall").click(timeout=60000)
            await page.get_by_text("Syslog is set up.").wait_for(timeout=120000)
            await page.keyboard.press("Escape")
            # Tall enough for the whole page without scrolling inside the dialog.
            await page.set_viewport_size({"width": 1280, "height": 2700})
            await options(page)
            await page.get_by_text("Data and intervals").click()
            await page.get_by_text("Polling intervals").wait_for()
            await page.get_by_text("Rules and web filter").click()  # one open, as an example
            await dialog(page, "options_data")
            await page.keyboard.press("Escape")

            # The device, after the reload that the options started, and
            # once traffic rates have their second sample (30 s polling).
            await page.wait_for_timeout(75000)
            await page.set_viewport_size({"width": 940, "height": 1100})
            device = await asyncio.to_thread(_device_id, demo)
            await page.goto(HA + f"/config/devices/device/{device}")
            await page.wait_for_timeout(8000)
            await page.screenshot(path=str(out / "device.png"), full_page=True)
            print("shot device")
            await browser.close()

    asyncio.run(take())


#: shot: file in docs/images, width in pixels
IMAGES: dict[str, tuple[str, int]] = {
    "setup_certificate": ("setup-certificate.png", 900),
    "setup_scope": ("setup-scope.png", 900),
    "setup_snmp": ("setup-snmp.png", 900),
    "setup_transport": ("setup-transport.png", 900),
    "setup_reception": ("setup-reception.png", 900),
    "setup_preview": ("setup-preview.png", 900),
    "setup_done": ("setup-done.png", 900),
    "options_menu": ("options-menu.png", 900),
    "options_write_access": ("options-allow-changes.png", 900),
    "options_syslog": ("options-syslog.png", 900),
    "options_syslog_firewall": ("options-syslog-firewall.png", 900),
    "options_data": ("options-data.png", 900),
    "device": ("device-page.png", 940),
}


def images(demo: Path, target: Path) -> None:
    """Shrink the shots and reduce them to 256 colours for docs/images."""
    from PIL import Image  # noqa: PLC0415

    target.mkdir(parents=True, exist_ok=True)
    for shot, (name, width) in IMAGES.items():
        img = Image.open(demo / "shots" / f"{shot}.png").convert("RGB")
        if img.width > width:
            img = img.resize((width, round(img.height * width / img.width)), Image.Resampling.LANCZOS)
        img.quantize(colors=256, method=Image.Quantize.MEDIANCUT,
                     dither=Image.Dither.NONE).save(target / name, optimize=True)
        print(name, img.size, (target / name).stat().st_size // 1024, "KB")


def main(argv: list[str]) -> None:
    cmd = argv[1] if len(argv) > 1 else ""
    demo = Path(argv[2]).resolve() if len(argv) > 2 else Path()
    if cmd == "onboard":
        onboard(demo)
    elif cmd == "shots":
        shots(demo, chrome=os.environ.get("CHROME", "/usr/bin/google-chrome"))
    elif cmd == "images":
        images(demo, Path(argv[3]))
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
