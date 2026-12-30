"""An own certificate for syslog over TLS, uploaded by the user.

Instead of the one Home Assistant makes (syslog_tls.py), for a home with a
CA of its own: then every device that sends its log trusts the same one.
Everything the firewall would object to later without a word is checked here,
because all it does then is not to connect.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Final

import voluptuous as vol
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from homeassistant.components.file_upload import process_uploaded_file
from homeassistant.core import HomeAssistant
from homeassistant.helpers.selector import (
    FileSelector,
    FileSelectorConfig,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .syslog_tls import ADDRESS, AUTHORITY, CERTIFICATE, KEY, OWN, as_pem

#: Fields of the page.
FILE_CERTIFICATE: Final = "certificate_file"
FILE_KEY: Final = "key_file"
FILE_AUTHORITY: Final = "authority_file"
KEY_PASSWORD: Final = "key_password"
_FILES: Final = (FILE_CERTIFICATE, FILE_KEY, FILE_AUTHORITY)

#: No PEM of this kind is larger; the upload itself allows 100 MB.
_MAX_BYTES: Final = 64 * 1024
_MIN_RSA_BITS: Final = 2048
#: The curves TLS 1.2 and 1.3 have in common (RFC 8446, 4.2.3).
_CURVES: Final = (ec.SECP256R1, ec.SECP384R1, ec.SECP521R1)


class OwnCertificateError(Exception):
    """Not usable. ``field`` and ``key``: the form's error."""

    def __init__(self, field: str, key: str) -> None:
        super().__init__(key)
        self.field, self.key = field, key


def page_schema(sent: Mapping[str, Any], errors: Mapping[str, str]) -> vol.Schema:
    """Three files, and the password of the key if it has one.

    After an error the browser shows the page empty. The files ``sent`` that
    are not to blame are filled in again: a mistyped password is no reason to
    choose all three once more.
    """
    def again(field: str) -> dict[str, Any] | None:
        return {"suggested_value": sent[field]} if field in sent and field not in errors else None

    return vol.Schema({
        vol.Required(FILE_CERTIFICATE, description=again(FILE_CERTIFICATE)): _file(".pem,.crt,.cer"),
        vol.Required(FILE_KEY, description=again(FILE_KEY)): _file(".pem,.key"),
        vol.Optional(KEY_PASSWORD): TextSelector(
            TextSelectorConfig(type=TextSelectorType.PASSWORD, autocomplete="off")
        ),
        vol.Required(FILE_AUTHORITY, description=again(FILE_AUTHORITY)): _file(".pem,.crt,.cer"),
    })


def _file(accept: str) -> FileSelector:
    return FileSelector(FileSelectorConfig(accept=accept))


class Uploads:
    """The files of one dialog.

    Home Assistant deletes an uploaded file once it was read. After an error
    the browser may send the same ones again, so their content stays here
    as long as the dialog.
    """

    def __init__(self) -> None:
        self._read: dict[str, bytes] = {}

    async def async_certificate(
        self, hass: HomeAssistant, entered: Mapping[str, Any], address: str
    ) -> dict[str, Any]:
        """The certificate to store. Raises OwnCertificateError."""
        return await hass.async_add_executor_job(self._certificate, hass, dict(entered), address)

    def _certificate(
        self, hass: HomeAssistant, entered: dict[str, Any], address: str
    ) -> dict[str, Any]:
        files = {field: self._content(hass, field, entered[field]) for field in _FILES}
        return check(
            files[FILE_CERTIFICATE], files[FILE_KEY], files[FILE_AUTHORITY],
            entered.get(KEY_PASSWORD) or None, address,
        )

    def _content(self, hass: HomeAssistant, field: str, file_id: str) -> bytes:
        if file_id not in self._read:
            try:
                with process_uploaded_file(hass, file_id) as path:
                    if path.stat().st_size > _MAX_BYTES:
                        raise OwnCertificateError(field, "own_certificate_unreadable")
                    self._read[file_id] = path.read_bytes()
            except (ValueError, OSError) as err:  # gone, e.g. after a restart
                raise OwnCertificateError(field, "own_certificate_upload_again") from err
        return self._read[file_id]


def check(
    certificate_pem: bytes, key_pem: bytes, authority_pem: bytes,
    password: str | None, address: str, now: datetime | None = None,
) -> dict[str, Any]:
    """The three belong together and suit ``address`` (blocking).

    Returns them the way syslog_tls.py stores its own. The common name has to
    be the address of the syslog server on the firewall, and the CA one the
    firewall knows (syslog_tls.py); a CA in between is not tried on SFOS, so
    the certificate must come from the uploaded one itself.
    """
    certificate = _certificates(certificate_pem, FILE_CERTIFICATE)[0]
    if isinstance(certificate.signature_hash_algorithm, (hashes.MD5, hashes.SHA1)):
        raise OwnCertificateError(FILE_CERTIFICATE, "own_certificate_signature")
    authorities = _certificates(authority_pem, FILE_AUTHORITY)
    key = _private_key(key_pem, password)
    if key.public_key() != certificate.public_key():
        raise OwnCertificateError(FILE_KEY, "own_certificate_other_key")
    # Only a root: a client that is given nothing but one in between, like
    # OpenSSL's, looks for the one above and refuses. How a root signed itself
    # does not matter, nobody relies on that (RFC 5280, 6.1).
    authority = next((
        ca for ca in authorities if ca.issuer == ca.subject and _issued(certificate, ca)
    ), None)
    if authority is None:
        raise OwnCertificateError(FILE_AUTHORITY, "own_certificate_other_authority")
    now = now or datetime.now(UTC)
    for field, item in ((FILE_CERTIFICATE, certificate), (FILE_AUTHORITY, authority)):
        if not item.not_valid_before_utc <= now < item.not_valid_after_utc:
            raise OwnCertificateError(field, "own_certificate_dates")
    names = [
        str(name.value) for name in certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    ]
    if names != [address]:
        raise OwnCertificateError(FILE_CERTIFICATE, "own_certificate_address")
    if not _names_address(certificate, address):
        raise OwnCertificateError(FILE_CERTIFICATE, "own_certificate_san")
    if not _for_servers(certificate):
        raise OwnCertificateError(FILE_CERTIFICATE, "own_certificate_usage")
    return {
        OWN: True,
        ADDRESS: address,
        AUTHORITY: as_pem(authority),
        CERTIFICATE: as_pem(certificate),
        KEY: key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
    }


def _certificates(pem: bytes, field: str) -> list[x509.Certificate]:
    try:
        return x509.load_pem_x509_certificates(pem)
    except ValueError as err:
        raise OwnCertificateError(field, "own_certificate_unreadable") from err


def _private_key(
    pem: bytes, password: str | None
) -> rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey:
    try:
        try:
            key = serialization.load_pem_private_key(
                pem, None if password is None else password.encode()
            )
        except TypeError:  # a password missing, or one for a key without
            if password is None:
                raise OwnCertificateError(KEY_PASSWORD, "own_certificate_password") from None
            key = serialization.load_pem_private_key(pem, None)
    except (ValueError, UnsupportedAlgorithm) as err:
        # A wrong password and a damaged file look the same.
        if password is not None:
            raise OwnCertificateError(KEY_PASSWORD, "own_certificate_password") from err
        raise OwnCertificateError(FILE_KEY, "own_certificate_unreadable") from err
    if (isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, _CURVES)) or (
        isinstance(key, rsa.RSAPrivateKey) and key.key_size >= _MIN_RSA_BITS
    ):
        return key
    raise OwnCertificateError(FILE_KEY, "own_certificate_weak_key")


def _issued(certificate: x509.Certificate, authority: x509.Certificate) -> bool:
    try:
        certificate.verify_directly_issued_by(authority)
        limits = authority.extensions.get_extension_for_class(x509.BasicConstraints).value
        uses = [e.value for e in authority.extensions if isinstance(e.value, x509.KeyUsage)]
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound):
        return False
    return limits.ca and all(use.key_cert_sign for use in uses)


def _names_address(certificate: x509.Certificate, address: str) -> bool:
    """Alternative names, if there are any, have to include it: then a client
    may look at nothing else (RFC 6125, 6.4.4). What SFOS does is not known;
    measured was a certificate with both."""
    try:
        names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return True
    except ValueError:
        return False
    return ipaddress.ip_address(address) in names.get_values_for_type(x509.IPAddress)


def _for_servers(certificate: x509.Certificate) -> bool:
    """Without the extension a certificate is for everything (RFC 5280, 4.2.1.12)."""
    try:
        usage = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return True
    except ValueError:
        return False
    return (
        ExtendedKeyUsageOID.SERVER_AUTH in usage
        or ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE in usage
    )
