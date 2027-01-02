"""A simulated Sophos Firewall for the documentation demo.

It serves the test fakes on the ports the integration uses:

* the XML API (tests/fake_sophos.py) over HTTPS on 127.0.0.1:4444, with a
  self-signed certificate;
* the SNMP agent (tests/fake_snmp.py) on UDP 127.0.0.1:161, with the
  community "public" and the SNMPv3 users created over the XML API, as the
  setup does;
* syslog, sent to the servers the setup creates, over UDP or TLS: a line for
  each login over the XML API, like the real one with *Admin events* ticked.

So the firewall in the screenshots is the one the tests talk to: a virtual
appliance named MyFirewall with the rules, interfaces and SNMP values of the
fakes. Port 161 needs root.

    python scripts/docs_demo/firewall.py <cert.pem> <key.pem>
"""
from __future__ import annotations

import asyncio
import socket
import ssl
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from aiohttp import FormData, web  # noqa: E402
from yarl import URL  # noqa: E402

import tests.fake_snmp as fake_snmp  # noqa: E402
from tests.fake_sophos import URL_API, FakeSophosApi  # noqa: E402
from tests.test_syslog import LOGIN  # noqa: E402


#: Home Assistant's address as this firewall sees it, in the zone LAN.
ADDRESS = "192.0.2.10"


class _Port161(socket.socket):
    """The fake agent binds a free port for the tests; the integration asks 161."""

    def bind(self, address: Any) -> None:
        super().bind((address[0], 161))


class _Socket:
    """Stands in for the socket module inside tests/fake_snmp.py."""

    AF_INET = socket.AF_INET
    SOCK_DGRAM = socket.SOCK_DGRAM
    socket = _Port161


class _Syslog:
    """Sends the line of a login. Over TLS it connects only once, when the
    server is saved, as measured on SFOS 22.0.3."""

    def __init__(self) -> None:
        self._writers: dict[int, asyncio.StreamWriter | None] = {}
        self._tasks: set[asyncio.Task[None]] = set()

    def __call__(self, server: dict[str, Any], trusted: str) -> None:
        line = LOGIN.format(name="homeassistant").encode()
        if server["EnableSecureConnection"] != "Enable":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.sendto(line, ("127.0.0.1", int(server["Port"])))
            return
        task = asyncio.get_running_loop().create_task(self._send_tls(server, trusted, line))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _send_tls(self, server: dict[str, Any], trusted: str, line: bytes) -> None:
        saved = id(server)
        if saved not in self._writers:
            self._writers[saved] = None
            try:
                _, self._writers[saved] = await asyncio.open_connection(
                    "127.0.0.1", int(server["Port"]),
                    ssl=ssl.create_default_context(cadata=trusted or None),
                    server_hostname=server["ServerAddress"],
                )
                print("syslog: connected over TLS", flush=True)
            except OSError as err:
                print("syslog: no TLS connection:", err, flush=True)
        if (writer := self._writers[saved]) is not None and not writer.is_closing():
            writer.write(line + b"\n")


async def main(cert: Path, key: Path) -> None:
    fake_snmp.socket = _Socket  # type: ignore[assignment]
    agent = fake_snmp.FakeSnmpAgent(fake_snmp.sophos_mib())
    await agent.start()

    api = FakeSophosApi()
    api.send_syslog = _Syslog()
    api.netflow = [("Collector", "192.0.2.50", "2055")]  # somebody else's
    # Everything runs on this machine, but the pictures show an address as in a
    # network: demo.py enters this one, as a user in a container does.
    assert api.client_address == ADDRESS
    known = {user["Name"] for user in api.records["SNMPv3User"]}

    async def handle(request: web.Request) -> web.Response:
        form = dict(await request.post())
        # The fake parses the request with ElementTree, which expands
        # entities. The integration never sends a DTD, so refuse any request
        # that carries one: no entity expansion on input from the socket
        # (CodeQL py/xml-bomb). The server listens on 127.0.0.1 only.
        reqxml = str(form.get("reqxml", ""))
        if "<!DOCTYPE" in reqxml.upper() or "<!ENTITY" in reqxml.upper():
            return web.Response(status=400, text="DTDs are not accepted")
        data: Any = form
        if any(isinstance(part, web.FileField) for part in form.values()):
            # The upload of a certificate authority, as the client sends it.
            data = FormData()
            for name, part in form.items():
                if isinstance(part, web.FileField):
                    data.add_field(name, part.file.read().decode(), filename=part.filename,
                                   content_type=part.content_type)
                else:
                    # aiohttp leaves a part that isn't text/* as bytes, and
                    # add_field would turn bytes into a file.
                    text = part if isinstance(part, str) else bytes(part).decode()
                    data.add_field(name, text, content_type="application/xml")
        answer = await api.handle("post", URL(URL_API), data)
        for user in api.records["SNMPv3User"]:
            if user["Name"] not in known:
                known.add(user["Name"])
                agent.add_v3_user(user["Name"], "sha256", user["AuthenticationPassword"],
                                  "aes", user["EncryptionPassword"])
        return web.Response(
            status=answer.status, text=await answer.text(), content_type="application/xml"
        )

    app = web.Application()
    app.router.add_post("/webconsole/APIController", handle)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(cert, key)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 4444, ssl_context=context).start()
    print("firewall: XML API on 127.0.0.1:4444, SNMP on 127.0.0.1:161", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main(Path(sys.argv[1]), Path(sys.argv[2])))
