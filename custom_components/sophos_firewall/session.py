"""HTTP session for the XML API.

The Sophos firewall mishandles reused keep-alive connections: a request sent
on a pooled connection hangs until the timeout (field test of the first 1.1
beta: the last request of the startup burst timed out after 20 s, twice) or
fails with "Server disconnected" (v1.0.x). A ``Connection: close`` request
header does not help — aiohttp pools a connection based on the server's
response, and a server that keeps the connection open gets it reused
(reproduced in tests/test_sophos_client.py).

Home Assistant's shared session cannot be told not to pool, so the
integration injects a dedicated session whose connector closes every
connection after its response. SophosClient itself accepts any session.
"""
from __future__ import annotations

import ssl

import aiohttp
from homeassistant.util.ssl import get_default_context, get_default_no_verify_context

from .const import XML_MAX_CONCURRENT_REQUESTS


def create_xml_session(
    verify_ssl: bool, *, fingerprint: str | None = None
) -> aiohttp.ClientSession:
    """Return a session that never reuses a connection.

    The caller owns the session and must close it. HA's pre-built SSL
    contexts are used, so no certificate store is loaded in the event loop.

    With verification off and a pinned ``fingerprint`` (SHA-256 of the
    certificate, hex), aiohttp accepts only that certificate (#151): it
    compares the hash right after the handshake, before the request is
    written, and raises ServerFingerprintMismatch otherwise (aiohttp
    3.14.5, TCPConnector._create_direct_connection → Fingerprint.check).
    With verification on, the pin is not used: the chain is checked.
    """
    connector = aiohttp.TCPConnector(
        force_close=True,
        limit=XML_MAX_CONCURRENT_REQUESTS,
        ssl=_ssl_setting(verify_ssl, fingerprint),
    )
    return aiohttp.ClientSession(connector=connector)


def _ssl_setting(verify_ssl: bool, fingerprint: str | None) -> ssl.SSLContext | aiohttp.Fingerprint:
    if verify_ssl:
        return get_default_context()
    if fingerprint:
        # Fingerprint takes the raw digest; only SHA-256 is accepted (aiohttp
        # raises ValueError for MD5 and SHA-1 lengths).
        return aiohttp.Fingerprint(bytes.fromhex(fingerprint))
    return get_default_no_verify_context()
