"""Read the firewall's TLS certificate before any credentials are sent (#151).

Two bare TLS handshakes, no HTTP request: one that accepts any certificate
and returns its SHA-256, the pin to show and store; and one with Home
Assistant's verifying context, to tell whether the certificate would verify,
in which case setup recommends turning "Verify TLS certificate" on instead
of pinning ("verification first", agreed in #151).

Both use Home Assistant's cached SSL contexts: creating a context loads the
CA store, which blocks the event loop (review on #151).
"""
from __future__ import annotations

import asyncio
import hashlib
import ssl

from homeassistant.util.ssl import get_default_context, get_default_no_verify_context

from .sophos_client import SophosConnectionError

# A handshake is one round trip or two. Three handshakes on SFOS 22.0.1
# answered at once (#151), but none was timed while an XML request, above all
# a write of up to 60 s, was in progress: unmeasured. Reconfigure runs one
# while the entry polls; if the firewall held it behind a write, it would end
# here as "cannot connect".
HANDSHAKE_TIMEOUT = 10


def fingerprint_of(der: bytes) -> str:
    """The pin of a certificate: SHA-256 of its DER bytes, lower-case hex.

    The same value as ``openssl x509 -noout -fingerprint -sha256`` without
    the colons, and what aiohttp.Fingerprint compares (it hashes the DER).
    """
    return hashlib.sha256(der).hexdigest()


def format_fingerprint(fingerprint: str) -> str:
    """Upper-case hex in colon-separated pairs, as SFOS and browsers show it.

    SFOS 22.0.1 MR-1 shows the certificate's SHA-256 this way under
    Certificates (field check, #151). The Certificates page of SFOS 22.0.3
    showed none (field check), so the texts also name ``compare_command``.
    """
    hex_upper = fingerprint.upper()
    return ":".join(hex_upper[i:i + 2] for i in range(0, len(hex_upper), 2))


def compare_command(host: str, port: int) -> str:
    """The command that prints the same fingerprint from another computer."""
    address = f"[{host}]" if ":" in host else host
    return (
        f"openssl s_client -connect {address}:{port} </dev/null 2>/dev/null"
        " | openssl x509 -noout -fingerprint -sha256"
    )


async def async_read_fingerprint(host: str, port: int) -> str:
    """The SHA-256 of the certificate the firewall presents, unverified."""
    transport = await _handshake(host, port, get_default_no_verify_context())
    try:
        ssl_object = transport.get_extra_info("ssl_object")
        der = ssl_object.getpeercert(binary_form=True) if ssl_object else None
    finally:
        transport.close()
    if not der:
        raise SophosConnectionError(f"{host}:{port} presented no certificate")
    return fingerprint_of(der)


async def async_certificate_verifies(host: str, port: int) -> bool:
    """Whether the certificate verifies with Home Assistant's trust store."""
    try:
        transport = await _handshake(host, port, get_default_context())
    except _VerificationFailed:
        return False
    transport.close()
    return True


class _VerificationFailed(Exception):
    """The handshake reached the certificate check, and the check failed."""


async def _handshake(host: str, port: int, context: ssl.SSLContext) -> asyncio.BaseTransport:
    loop = asyncio.get_running_loop()
    try:
        async with asyncio.timeout(HANDSHAKE_TIMEOUT):
            transport, _ = await loop.create_connection(
                asyncio.Protocol, host, port, ssl=context,
                # SNI and the name check use the host as the session does:
                # aiohttp strips a trailing dot (connector.py,
                # _create_direct_connection, aiohttp 3.14). For an IP
                # address Python sends no SNI.
                server_hostname=host.rstrip("."),
            )
    except ssl.SSLCertVerificationError as exc:
        raise _VerificationFailed from exc
    except TimeoutError as exc:
        raise SophosConnectionError(f"No TLS handshake with {host}:{port}") from exc
    except OSError as exc:  # also ssl.SSLError: TLS failed below the certificate check
        raise SophosConnectionError(f"Cannot reach {host}:{port}: {exc}") from exc
    return transport
