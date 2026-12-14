"""Certificate pinning, client side (#151): the handshake helpers, the
pinned session and the error for a changed certificate, on real TLS."""
from __future__ import annotations

import asyncio
import ssl
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives import hashes
from homeassistant.core import HomeAssistant

from custom_components.sophos_firewall import certificate
from custom_components.sophos_firewall import session as session_module
from custom_components.sophos_firewall.certificate import (
    async_certificate_verifies,
    async_read_fingerprint,
    fingerprint_of,
)
from custom_components.sophos_firewall.diagnostics import async_get_config_entry_diagnostics
from custom_components.sophos_firewall.session import create_xml_session
from custom_components.sophos_firewall.sophos_client import (
    SophosCertificateChangedError,
    SophosCertificateError,
    SophosClient,
    SophosConnectionError,
)

from .conftest import make_entry, setup_entry
from .fake_sophos import PASSWORD, USERNAME, FakeSophosApi
from .tls_server import Cert, TlsServer, make_cert

pytestmark = pytest.mark.usefixtures("socket_enabled")


@pytest.fixture
async def server_a(tmp_path: Path):
    server = await TlsServer(make_cert(tmp_path, "a")).start()
    yield server
    await server.stop()


async def _login(server: TlsServer, verify_ssl: bool, fingerprint: str | None) -> str:
    session = create_xml_session(verify_ssl, fingerprint=fingerprint)
    try:
        client = SophosClient(session, "127.0.0.1", server.port, USERNAME, PASSWORD, timeout=5)
        return await client.test_connection()
    finally:
        await session.close()


def test_fingerprint_is_the_sha256_of_the_der(tmp_path: Path) -> None:
    """The value openssl shows (without colons) and aiohttp compares."""
    cert = make_cert(tmp_path, "a")
    assert fingerprint_of(cert.der) == cert.obj.fingerprint(hashes.SHA256()).hex()


async def test_read_fingerprint_sends_no_request(server_a: TlsServer) -> None:
    """Setup reads the certificate before any credentials go out."""
    assert await async_read_fingerprint("127.0.0.1", server_a.port) == fingerprint_of(
        server_a.cert.der
    )
    await asyncio.sleep(0.05)
    assert server_a.requests == 0


async def test_self_signed_certificate_does_not_verify(server_a: TlsServer) -> None:
    assert await async_certificate_verifies("127.0.0.1", server_a.port) is False


async def test_certificate_from_a_trusted_ca_verifies(tmp_path: Path) -> None:
    """Verification first: a certificate Home Assistant trusts (Let's
    Encrypt, or the user's own CA) verifies, and setup recommends turning
    verification on instead of pinning."""
    ca = make_cert(tmp_path, "ca", is_ca=True)
    server = await TlsServer(make_cert(tmp_path, "leaf", ca=ca)).start()
    trusting = ssl.create_default_context(cafile=str(ca.cert))
    try:
        with patch.object(certificate, "get_default_context", return_value=trusting):
            assert await async_certificate_verifies("127.0.0.1", server.port) is True
    finally:
        await server.stop()


async def test_host_with_a_trailing_dot_verifies_like_the_session(tmp_path: Path) -> None:
    """aiohttp strips a trailing dot from the host before SNI and the name
    check (connector.py: _create_direct_connection); the handshake
    helper does the same, or "fw.example." would not verify here but would in
    the session."""
    ca = make_cert(tmp_path, "ca", is_ca=True)
    server = await TlsServer(make_cert(tmp_path, "leaf", ca=ca)).start()
    trusting = ssl.create_default_context(cafile=str(ca.cert))
    loop = asyncio.get_running_loop()
    connect = loop.create_connection

    async def to_loopback(factory: Any, host: str, port: int, **kwargs: Any) -> Any:
        # The test harness refuses DNS: connect to the address "localhost"
        # stands for, with SNI and the name check left to the helper.
        assert host == "localhost."
        return await connect(factory, "127.0.0.1", port, **kwargs)

    try:
        with (
            patch.object(certificate, "get_default_context", return_value=trusting),
            patch.object(loop, "create_connection", to_loopback),
        ):
            assert await async_certificate_verifies("localhost.", server.port) is True
    finally:
        await server.stop()


async def test_handshake_to_a_closed_port_is_a_connection_error(tmp_path: Path) -> None:
    server = await TlsServer(make_cert(tmp_path, "a")).start()
    port = server.port
    await server.stop()
    with pytest.raises(SophosConnectionError):
        await async_read_fingerprint("127.0.0.1", port)
    with pytest.raises(SophosConnectionError):
        await async_certificate_verifies("127.0.0.1", port)


async def test_handshake_that_never_completes_times_out() -> None:
    """A server that accepts TCP but never speaks TLS."""

    done = asyncio.Event()

    async def silent(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await done.wait()
        writer.close()

    server = await asyncio.start_server(silent, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        with patch.object(certificate, "HANDSHAKE_TIMEOUT", 0.2), pytest.raises(
            SophosConnectionError, match="No TLS handshake"
        ):
            await async_read_fingerprint("127.0.0.1", port)
    finally:
        done.set()
        server.close()
        await server.wait_closed()


async def test_no_certificate_is_a_connection_error(server_a: TlsServer) -> None:
    """Defensive: a transport without a peer certificate is never pinned."""

    class NoCert:
        def getpeercert(self, binary_form: bool = False) -> None:
            return None

    real = certificate._handshake

    async def handshake(host: str, port: int, context: ssl.SSLContext) -> Any:
        transport = await real(host, port, context)
        orig = transport.get_extra_info
        transport.get_extra_info = lambda name, default=None: (  # type: ignore[method-assign]
            NoCert() if name == "ssl_object" else orig(name, default)
        )
        return transport

    with patch.object(certificate, "_handshake", handshake), pytest.raises(
        SophosConnectionError, match="no certificate"
    ):
        await async_read_fingerprint("127.0.0.1", server_a.port)


async def test_pinned_certificate_is_accepted(server_a: TlsServer) -> None:
    assert await _login(server_a, False, fingerprint_of(server_a.cert.der)) == "2200.1"
    assert server_a.requests == 1


async def test_changed_certificate_is_refused_before_the_request(
    server_a: TlsServer, tmp_path: Path
) -> None:
    """Regression for #151: with verification off, any certificate was
    accepted, so whoever sat in between got the credentials. Pinned to
    another certificate, the client refuses before writing the request."""
    other: Cert = make_cert(tmp_path, "b")
    with pytest.raises(SophosCertificateChangedError) as err:
        await _login(server_a, False, fingerprint_of(other.der))
    assert err.value.expected == fingerprint_of(other.der)
    assert err.value.got == fingerprint_of(server_a.cert.der)
    assert not isinstance(err.value, SophosConnectionError)  # not an outage
    await asyncio.sleep(0.05)
    assert server_a.requests == 0


async def test_without_a_pin_any_certificate_is_accepted(server_a: TlsServer) -> None:
    """Today's behaviour, kept until setup stores a pin (PR 2 of #151)."""
    assert await _login(server_a, False, None) == "2200.1"


async def test_verification_on_ignores_the_pin(server_a: TlsServer) -> None:
    """With verification on, the chain is checked and a pin plays no part."""
    with pytest.raises(SophosCertificateError):
        await _login(server_a, True, fingerprint_of(server_a.cert.der))
    assert server_a.requests == 0


async def test_setup_passes_the_stored_pin(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    calls: list[dict[str, Any]] = []
    create = session_module.create_xml_session  # the fixture's patched factory

    def capture(verify_ssl: bool, **kwargs: Any) -> Any:
        calls.append({"verify_ssl": verify_ssl, **kwargs})
        return create(verify_ssl, **kwargs)

    entry = make_entry(snmp_enabled=False)
    entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(
        entry, data={**entry.data, "certificate_sha256": "ab" * 32}
    )
    with patch.object(session_module, "create_xml_session", side_effect=capture):
        await setup_entry(hass, entry)
    assert calls == [{"verify_ssl": False, "fingerprint": "ab" * 32}]


async def test_diagnostics_redact_the_pin(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """The fingerprint identifies the device, like a serial."""
    entry = make_entry(snmp_enabled=False)
    entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(
        entry, data={**entry.data, "certificate_sha256": "ab" * 32}
    )
    await setup_entry(hass, entry)
    diag = await async_get_config_entry_diagnostics(hass, entry)
    assert "ab" * 32 not in str(diag)
    assert diag["entry"]["data"]["certificate_sha256"] == "**REDACTED**"
