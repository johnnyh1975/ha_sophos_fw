"""A local TLS server for tests that need a real handshake (#151).

It answers every request with the bare SFOS login response and counts the
requests it receives, so a test can check that a refused certificate saw no
request at all. Certificates are made with ``cryptography`` (installed with
Home Assistant); a test can make a CA and sign the server certificate with
it, to try the verifying path.
"""
from __future__ import annotations

import asyncio
import datetime
import ssl
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

LOGIN_OK = (
    b'<?xml version="1.0" encoding="UTF-8"?><Response APIVersion="2200.1">'
    b"<Login><status>Authentication Successful</status></Login></Response>"
)


@dataclass
class Cert:
    """A certificate and its key, as PEM files, and its DER bytes."""

    cert: Path
    key: Path
    der: bytes
    obj: x509.Certificate
    private_key: ec.EllipticCurvePrivateKey


def make_cert(
    tmp_path: Path, name: str, *, ca: Cert | None = None, is_ca: bool = False
) -> Cert:
    """A certificate for 127.0.0.1, self-signed or signed by ``ca``."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"test {name}")])
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder().subject_name(subject)
        .issuer_name(ca.obj.subject if ca else subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if is_ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True,
                content_commitment=False, key_encipherment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        ).add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
    else:
        import ipaddress

        builder = builder.add_extension(
            x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                x509.DNSName("localhost"),
            ]),
            critical=False,
        )
        if ca is not None:
            builder = builder.add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.private_key.public_key()),
                critical=False,
            )
    cert = builder.sign(ca.private_key if ca else key, hashes.SHA256())
    cert_path, key_path = tmp_path / f"{name}.pem", tmp_path / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    return Cert(cert_path, key_path, cert.public_bytes(serialization.Encoding.DER), cert, key)


class TlsServer:
    """Serves ``cert`` on a free port of 127.0.0.1 and counts requests."""

    def __init__(self, cert: Cert) -> None:
        self.cert = cert
        self.requests = 0
        self.port = 0
        self._server: asyncio.Server | None = None
        self._ctx: ssl.SSLContext | None = None

    async def start(self) -> TlsServer:
        self._ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        self._ctx.load_cert_chain(self.cert.cert, self.cert.key)
        # Plain TCP, TLS started in the handler: a client that refuses the
        # certificate then aborts inside our try block, instead of an error
        # that asyncio reports to the loop (which fails Home Assistant tests).
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await writer.start_tls(self._ctx)
            head = await reader.readuntil(b"\r\n\r\n")
            self.requests += 1
            length = next(
                (int(line.split(b":", 1)[1]) for line in head.split(b"\r\n")
                 if line.lower().startswith(b"content-length:")),
                0,
            )
            await reader.readexactly(length)
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n"
                b"Content-Length: " + str(len(LOGIN_OK)).encode() + b"\r\n"
                b"Connection: close\r\n\r\n" + LOGIN_OK
            )
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError, OSError):
            pass
        finally:
            writer.close()

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
