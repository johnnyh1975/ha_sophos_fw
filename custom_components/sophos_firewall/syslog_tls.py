"""The certificate Home Assistant shows the firewall for syslog over TLS (#125).

The firewall checks the receiver's certificate: it must come from a CA the
firewall knows, and its common name must be the address entered for the syslog
server (community reports; measured on SFOS 22.0.3 on 27.12.2026 with an own
CA and the address as common name and alternative name: the first line came a
second after saving, over TLS 1.3).

So a CA is made only for this. Its key signs one certificate and is thrown
away: whoever reads Home Assistant's storage can't make another certificate
the firewall would trust. The price is a new CA on the firewall when Home
Assistant's address changes, or after ten years.

RSA 2048 because that is what was measured.
"""
from __future__ import annotations

import ipaddress
import secrets
import shutil
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

import aio_syslog_netflow as asnf
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

VALID_FOR: Final = timedelta(days=3650)
#: A certificate that ends sooner is replaced when the options page is used.
RENEW_BEFORE: Final = timedelta(days=90)

#: Keys of the stored certificate (entry.options[CONF_SYSLOG_TLS]).
ADDRESS: Final = "address"
AUTHORITY: Final = "authority"
CERTIFICATE: Final = "certificate"
KEY: Final = "key"


def _pem(certificate: x509.Certificate) -> str:
    return certificate.public_bytes(serialization.Encoding.PEM).decode()


def make_certificate(address: str) -> dict[str, str]:
    """A CA and a certificate for ``address``, as PEM (blocking)."""
    now = datetime.now(UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Home Assistant syslog CA")])
    ca_id = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())

    def signed(
        subject: x509.Name, public: rsa.RSAPublicKey, *, ca: bool,
        extra: tuple[tuple[x509.ExtensionType, bool], ...],
    ) -> x509.Certificate:
        builder = (
            x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
            .public_key(public).serial_number(x509.random_serial_number())
            # A day back: the firewall's clock may be behind.
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + VALID_FOR)
            .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), True)
            .add_extension(x509.KeyUsage(
                digital_signature=not ca, key_encipherment=not ca, key_cert_sign=ca, crl_sign=ca,
                content_commitment=False, data_encipherment=False, key_agreement=False,
                encipher_only=False, decipher_only=False,
            ), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), False)
        )
        for extension, critical in extra:
            builder = builder.add_extension(extension, critical)
        return builder.sign(ca_key, hashes.SHA256())

    authority = signed(ca_name, ca_key.public_key(), ca=True, extra=())
    certificate = signed(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, address)]), key.public_key(), ca=False,
        extra=(
            (x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(address))]), False),
            (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False),
            (x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_id), False),
        ),
    )
    return {
        ADDRESS: address,
        AUTHORITY: _pem(authority),
        CERTIFICATE: _pem(certificate),
        KEY: key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
    }


def usable_for(stored: Mapping[str, Any] | None, address: str) -> bool:
    """Whether the stored certificate is for ``address`` and still good for a while."""
    if not stored or stored.get(ADDRESS) != address:
        return False
    ends = x509.load_pem_x509_certificate(stored[CERTIFICATE].encode()).not_valid_after_utc
    return ends - datetime.now(UTC) > RENEW_BEFORE


class CertificateFiles:
    """The stored certificate as files, which the library asks for.

    A folder only this user can read (``mkdtemp``). It has to stay while the
    port is open: the library looks at the files again to notice a renewal.
    """

    def __init__(self, stored: Mapping[str, Any]) -> None:
        """Write the files (blocking)."""
        password = secrets.token_urlsafe(32)
        encrypted = serialization.load_pem_private_key(
            stored[KEY].encode(), password=None
        ).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password.encode()),
        )
        self._folder = Path(tempfile.mkdtemp(prefix="sophos_firewall_syslog_"))
        chain, key = self._folder / "chain.pem", self._folder / "key.pem"
        chain.write_text(stored[CERTIFICATE] + stored[AUTHORITY], encoding="ascii")
        key.write_bytes(encrypted)
        self.settings = asnf.TlsSettings(chain, key, key_password=password)

    def remove(self) -> None:
        """Delete the folder (blocking)."""
        shutil.rmtree(self._folder, ignore_errors=True)
