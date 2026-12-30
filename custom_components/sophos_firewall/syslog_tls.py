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

import asyncio
import ipaddress
import os
import secrets
import shutil
import tempfile
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

import aio_syslog_netflow as asnf
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from homeassistant.core import HomeAssistant
from homeassistant.util.hass_dict import HassKey

VALID_FOR: Final = timedelta(days=3650)
#: A certificate that ends sooner is replaced when the options page is used.
RENEW_BEFORE: Final = timedelta(days=90)

#: Keys of the stored certificate (entry.options[CONF_SYSLOG_TLS]).
ADDRESS: Final = "address"
AUTHORITY: Final = "authority"
CERTIFICATE: Final = "certificate"
KEY: Final = "key"
#: Only with a certificate the user uploaded (own_certificate.py).
OWN: Final = "own"


def as_pem(certificate: x509.Certificate) -> str:
    """The certificate as text."""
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
        AUTHORITY: as_pem(authority),
        CERTIFICATE: as_pem(certificate),
        KEY: key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
    }


def authority_name(stored: Mapping[str, Any]) -> str:
    """A name for the CA on the firewall that nothing else there can have.

    The firewall answers a <Get> for its certificates with an archive, not
    with XML, so whether a name is free can't be asked. A CA of the user's
    may be there already, also from another Home Assistant that adds it like
    this one: with a random part nobody removes what somebody else needs.
    """
    name = _name_of(stored)
    return f"{name}_{secrets.token_hex(3)}" if stored.get(OWN) else name


def _name_of(stored: Mapping[str, Any]) -> str:
    authority = x509.load_pem_x509_certificate(stored[AUTHORITY].encode())
    return f"HomeAssistant_syslog_{authority.fingerprint(hashes.SHA256()).hex()[:12]}"


def is_named_after(name: str | None, stored: Mapping[str, Any]) -> bool:
    """Whether ``name`` on the firewall is the CA of ``stored``."""
    return name is not None and name.startswith(_name_of(stored))


def usable_for(stored: Mapping[str, Any] | None, address: str) -> bool:
    """Whether the certificate made earlier is for ``address`` and still good
    for a while. One the user uploaded is not meant here."""
    if not stored or stored.get(OWN) or stored.get(ADDRESS) != address:
        return False
    return valid_until(stored) - datetime.now(UTC) > RENEW_BEFORE


def own_for(stored: Mapping[str, Any] | None, address: str) -> bool:
    """Whether it is the user's own, for ``address``, and has not ended."""
    return bool(
        stored and stored.get(OWN) and stored.get(ADDRESS) == address
        and valid_until(stored) > datetime.now(UTC)
    )


def valid_until(stored: Mapping[str, Any]) -> datetime:
    """When the certificate or its CA ends, whichever is first."""
    return min(
        x509.load_pem_x509_certificate(stored[part].encode()).not_valid_after_utc
        for part in (CERTIFICATE, AUTHORITY)
    )


_FOLDER: Final = "sophos_firewall_syslog_"


def _remove_stale_folders() -> None:
    """Delete what a killed Home Assistant left, with its key (blocking).

    The process id is part of the name: a second Home Assistant on the same
    machine keeps its files. Our own id can only be an old one's, because
    this runs before the first folder is made.
    """
    for folder in Path(tempfile.gettempdir()).glob(f"{_FOLDER}*"):
        process = folder.name.removeprefix(_FOLDER).partition("_")[0]
        try:
            if process.isdecimal() and int(process) != os.getpid():
                os.kill(int(process), 0)  # sends nothing, only asks
                continue
        except ProcessLookupError:
            pass
        except (OSError, OverflowError):
            continue
        shutil.rmtree(folder, ignore_errors=True)


class _CertificateFiles:
    """The stored certificate as files, which the library asks for.

    In a folder only this user can read (``mkdtemp``). The key is encrypted
    with a password that is only in memory, so a copy of the folder, or one
    that a killed Home Assistant left, holds no key anybody can use.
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
        self._folder = Path(tempfile.mkdtemp(prefix=f"{_FOLDER}{os.getpid()}_"))
        chain, key = self._folder / "chain.pem", self._folder / "key.pem"
        try:
            chain.write_text(stored[CERTIFICATE] + stored[AUTHORITY], encoding="ascii")
            key.touch(mode=0o600)
            key.write_bytes(encrypted)
        except BaseException:
            self.remove()
            raise
        self.settings = asnf.TlsSettings(chain, key, key_password=password)
        self.users = 0

    def remove(self) -> None:
        """Delete the folder (blocking)."""
        shutil.rmtree(self._folder, ignore_errors=True)


class _Shared:
    """The files in use, by certificate."""

    def __init__(self) -> None:
        self.files: dict[str, _CertificateFiles] = {}
        self.making = asyncio.Lock()
        self.cleaned = False


_SHARED: HassKey[_Shared] = HassKey("sophos_firewall_syslog_tls")


@asynccontextmanager
async def certificate_files(
    hass: HomeAssistant, stored: Mapping[str, Any]
) -> AsyncIterator[asnf.TlsSettings]:
    """The certificate as files, for as long as the port is open.

    The library looks at them again and again to notice a renewal. The same
    certificate gives the same files, also to a second user: only then does
    the library share the port, and the setup can hand its connection with
    the firewall over to the new entry.
    """
    if _SHARED not in hass.data:
        hass.data[_SHARED] = _Shared()
    shared = hass.data[_SHARED]
    certificate = stored[CERTIFICATE]
    async with shared.making:
        if not shared.cleaned:
            await hass.async_add_executor_job(_remove_stale_folders)
            shared.cleaned = True
        if certificate not in shared.files:
            shared.files[certificate] = await hass.async_add_executor_job(
                _CertificateFiles, stored
            )
        files = shared.files[certificate]
        files.users += 1
    try:
        yield files.settings
    finally:
        files.users -= 1
        if not files.users:
            del shared.files[certificate]
            await hass.async_add_executor_job(files.remove)
