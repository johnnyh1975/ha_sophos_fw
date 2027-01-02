"""The user's own certificate for syslog over TLS.

Files go through Home Assistant's real upload. The fake firewall connects as
in test_setup_syslog.py: it checks the chain and the name.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from unittest.mock import AsyncMock

import pytest
from aiohttp import FormData
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from homeassistant.setup import async_setup_component
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import async_fire_time_changed

from custom_components.sophos_firewall import setup_flow
from custom_components.sophos_firewall.const import DOMAIN
from custom_components.sophos_firewall.diagnostics import async_get_config_entry_diagnostics
from custom_components.sophos_firewall.own_certificate import OwnCertificateError, check
from custom_components.sophos_firewall.sophos_client import SophosAPIError
from custom_components.sophos_firewall.syslog_tls import make_certificate

from .conftest import make_entry, setup_entry
from .fake_sophos import HOST, FakeSophosApi
from .setup_pages import HERE, check_texts, first_page, login, next_page
from .test_setup_syslog import (
    PORT,
    Sender,
    made,
    only_server,
    own_entry,
    past_the_handover,
    sender,
    syslog_scope,
    tcp_port_is_free,
)
from .test_syslog import own_temporary_folder, send_tls, submit

__all__ = ["own_temporary_folder", "sender"]  # fixtures

pytestmark = pytest.mark.usefixtures("socket_enabled", "full_admin", "no_waiting")

type PrivateKey = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey
NOW = datetime.now(UTC)
#: cryptography no longer signs like this: openssl req -x509 -sha1, for HERE.
SHA1 = b"""-----BEGIN CERTIFICATE-----
MIIBfjCCASagAwIBAgIUZXQ5E7PVNkbcPJkSVLGlZD1yDjkwCQYHKoZIzj0EATAV
MRMwEQYDVQQDDAoxOTIuMC4yLjEwMCAXDTI2MTIzMDE1NTcyMFoYDzIxMjYxMjA2
MTU1NzIwWjAVMRMwEQYDVQQDDAoxOTIuMC4yLjEwMFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAE+LIXFuOguoIztUnr2/Uyp7Lj+mMENLNFzlPpDyXQOkaEhb+r6dUn
wC7s1ACa0LY9RATmHuPv52r7rhxwoNafDqNTMFEwHQYDVR0OBBYEFL0Ih+BvrQES
UehODd34ywGW3BADMB8GA1UdIwQYMBaAFL0Ih+BvrQESUehODd34ywGW3BADMA8G
A1UdEwEB/wQFMAMBAf8wCQYHKoZIzj0EAQNHADBEAiBhZmB2luIOT9J/fxQUF6Pr
FNByi3KV5d7XjYTBI66P6AIgFoAER7n8tRdCqatQlIrkUe1kwIM351xUk/HiaMW6
nVs=
-----END CERTIFICATE-----
"""
SOON = NOW + timedelta(days=29)


def rsa_key(bits: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def pem(item: x509.Certificate) -> bytes:
    return item.public_bytes(serialization.Encoding.PEM)


def key_pem(key: PrivateKey, password: str | None = None) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode())
        if password else serialization.NoEncryption(),
    )


class Home:
    """A certificate authority like the one somebody runs at home."""

    def __init__(
        self, *, ca: bool = True, signs: bool = True,
        until: datetime = NOW + timedelta(days=3650), above: Home | None = None,
    ) -> None:
        """``above``: one in between, signed by that one."""
        self.key = rsa_key()
        name = "Home CA" if above is None else "Home CA 2"
        self.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        self.certificate = (
            x509.CertificateBuilder().subject_name(self.name)
            .issuer_name((above or self).name)
            .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - timedelta(days=1)).not_valid_after(until)
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
            .add_extension(x509.KeyUsage(
                key_cert_sign=signs, crl_sign=True, digital_signature=False,
                content_commitment=False, key_encipherment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False,
            ), True)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), False
            )
            .sign((above or self).key, hashes.SHA256())
        )
        self.pem = pem(self.certificate)

    def issue(
        self, name: str = HERE, *, key: PrivateKey | None = None,
        since: datetime = NOW - timedelta(days=1), until: datetime = NOW + timedelta(days=365),
        usage: x509.ObjectIdentifier | None = ExtendedKeyUsageOID.SERVER_AUTH,
        san: str | None = None,
    ) -> tuple[bytes, PrivateKey]:
        key = key or rsa_key()
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(self.name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(since).not_valid_after(until)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                self.key.public_key()
            ), False)
        )
        try:
            address = x509.IPAddress(ipaddress.ip_address(name if san is None else san))
            builder = builder.add_extension(x509.SubjectAlternativeName([address]), False)
        except ValueError:
            pass
        if usage is not None:
            builder = builder.add_extension(x509.ExtendedKeyUsage([usage]), False)
        return pem(builder.sign(self.key, hashes.SHA256())), key


@pytest.fixture(scope="module")
def home() -> Home:
    return Home()


# ── What is checked ──────────────────────────────────────────────────────────


def test_what_belongs_together_is_taken(home: Home) -> None:
    certificate, key = home.issue()
    stored = check(certificate, key_pem(key, "secret"), home.pem, "secret", HERE)
    assert stored["own"] is True
    assert stored["address"] == HERE
    assert stored["certificate"].encode() == certificate
    assert stored["authority"].encode() == home.pem
    assert stored["key"].encode() == key_pem(key)  # not encrypted, like the one made here


@pytest.mark.parametrize("usage", [None, ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE])
def test_elliptic_keys_chains_and_no_usage_are_fine(
    home: Home, usage: x509.ObjectIdentifier | None
) -> None:
    """The authority's file may hold more than one, a password too many is no harm."""
    certificate, key = home.issue(key=ec.generate_private_key(ec.SECP256R1()), usage=usage)
    # ``home`` is not the first one in the file.
    stored = check(certificate + home.pem, key_pem(key), Home().pem + home.pem, "unused", HERE)
    assert stored["certificate"].encode() == certificate
    assert stored["authority"].encode() == home.pem


@pytest.mark.parametrize(("change", "field", "error"), [
    ({"certificate": b"no PEM"}, "certificate_file", "unreadable"),
    ({"certificate": b"-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"},
     "certificate_file", "unreadable"),
    ({"key": b"no PEM"}, "key_file", "unreadable"),
    ({"authority": b""}, "authority_file", "unreadable"),
    ({"key": "other"}, "key_file", "other_key"),
    ({"key": "encrypted"}, "key_password", "password"),
    ({"key": "encrypted", "password": "wrong"}, "key_password", "password"),
    ({"key": "small"}, "key_file", "weak_key"),
    ({"key": "curve"}, "key_file", "weak_key"),
    ({"san": "192.0.2.99"}, "certificate_file", "san"),
    ({"certificate": SHA1}, "certificate_file", "signature"),
    ({"authority": "other"}, "authority_file", "other_authority"),
    ({"authority": "itself"}, "authority_file", "other_authority"),
    ({"name": "homeassistant.example"}, "certificate_file", "address"),
    ({"until": NOW - timedelta(hours=1)}, "certificate_file", "dates"),
    ({"since": NOW + timedelta(hours=1)}, "certificate_file", "dates"),
    ({"usage": ExtendedKeyUsageOID.CLIENT_AUTH}, "certificate_file", "usage"),
])
def test_what_the_firewall_would_refuse_is_refused(
    home: Home, change: dict[str, Any], field: str, error: str
) -> None:
    given = {k: v for k, v in change.items() if k in ("name", "until", "since", "usage", "san")}
    if change.get("key") == "small":
        given["key"] = rsa_key(1024)
    if change.get("key") == "curve":
        given["key"] = ec.generate_private_key(ec.SECP256K1())
    certificate, key = home.issue(**given)
    keys = {"other": lambda: key_pem(rsa_key()), "encrypted": lambda: key_pem(key, "secret")}
    sent = change.get("key")
    authority = change.get("authority", home.pem)
    with pytest.raises(OwnCertificateError) as refused:
        check(
            change.get("certificate", certificate),
            sent if isinstance(sent, bytes) else keys.get(str(sent), lambda: key_pem(key))(),
            {"other": Home().pem, "itself": certificate}.get(authority, authority),
            change.get("password"), HERE,
        )
    assert (refused.value.field, refused.value.key) == (field, f"own_certificate_{error}")


def test_without_alternative_names(home: Home) -> None:
    """Not measured with SFOS, so it is not refused."""
    certificate, key = home.issue(san="", usage=None)
    names = x509.load_pem_x509_certificate(certificate).extensions
    assert not [e for e in names if isinstance(e.value, x509.SubjectAlternativeName)]
    assert check(certificate, key_pem(key), home.pem, None, HERE)["address"] == HERE


def test_an_authority_that_may_not_sign_or_has_ended() -> None:
    for authority, error in (
        (Home(ca=False), "other_authority"),
        (Home(signs=False), "other_authority"),
        (Home(until=NOW - timedelta(hours=1)), "dates"),
    ):
        certificate, key = authority.issue()
        with pytest.raises(OwnCertificateError) as refused:
            check(certificate, key_pem(key), authority.pem, None, HERE)
        assert refused.value.field == "authority_file"
        assert refused.value.key == f"own_certificate_{error}"


def test_an_authority_in_between(home: Home) -> None:
    """Alone or with the one above, a client given only that one refuses."""
    between = Home(above=home)
    certificate, key = between.issue()
    for file in (between.pem, between.pem + home.pem):
        with pytest.raises(OwnCertificateError) as refused:
            check(certificate, key_pem(key), file, None, HERE)
        assert refused.value.key == "own_certificate_other_authority"


# ── The pages ────────────────────────────────────────────────────────────────


class Upload(Protocol):
    """Uploads the three files, returns what the form sends."""

    def __call__(
        self, certificate: bytes, key: PrivateKey | bytes, authority: bytes
    ) -> Awaitable[dict[str, str]]: ...


@pytest.fixture
async def upload(hass: HomeAssistant, hass_client: Callable[[], Awaitable[Any]]) -> Upload:
    assert await async_setup_component(hass, "file_upload", {})
    client = await hass_client()

    async def one(content: bytes) -> str:
        form = FormData()
        form.add_field("file", content, filename="file.pem")
        answer = await client.post("/api/file_upload", data=form)
        assert answer.status == 200
        return str((await answer.json())["file_id"])

    async def files(
        certificate: bytes, key: PrivateKey | bytes, authority: bytes
    ) -> dict[str, str]:
        return {
            "certificate_file": await one(certificate),
            "key_file": await one(key if isinstance(key, bytes) else key_pem(key)),
            "authority_file": await one(authority),
        }

    return files


def choices(result: Any) -> list[str]:
    field = result["data_schema"].schema["certificate"]
    return list(field.config["options"])


def shown_choice(result: Any) -> str:
    return str(next(k for k in result["data_schema"].schema if k == "certificate").default())


def filled_in(result: Any) -> dict[str, str]:
    """The browser shows a page empty after an error, but for these."""
    return {
        str(key): key.description["suggested_value"]
        for key in result["data_schema"].schema if key.description
    }


async def to_the_files(hass: HomeAssistant) -> Any:
    """A new firewall, up to the page for the files."""
    first = await next_page(hass, await login(hass), first_page(syslog_scope("tls")))
    assert first["step_id"] == "syslog_transport"
    ports = await next_page(hass, first, {"syslog_transport": "tls"})
    assert choices(ports) == ["made", "own"]
    assert shown_choice(ports) == "made"
    check_texts(ports)
    result = await next_page(hass, ports, {"syslog_port": PORT, "certificate": "own"})
    assert result["step_id"] == "own_certificate"
    assert result["description_placeholders"] == {"address": HERE}
    check_texts(result)
    return result


async def entry_with_own(hass: HomeAssistant, home: Home, upload: Upload, **given: Any) -> Any:
    result = await to_the_files(hass)
    certificate, key = home.issue(**given)
    result = await next_page(hass, result, await upload(certificate, key, home.pem))
    assert result["step_id"] == "done"
    entry = (await next_page(hass, result, {}))["result"]
    await past_the_handover(hass)
    return entry


async def test_from_the_files_to_the_first_line(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, home: Home, upload: Upload
) -> None:
    result = await to_the_files(hass)
    certificate, key = home.issue()
    files = await upload(certificate, key_pem(key, "secret"), home.pem)
    # Home Assistant deleted the files by now; the browser sends the same ones.
    result = await next_page(hass, result, files)
    assert result["errors"] == {"key_password": "own_certificate_password"}
    check_texts(result)
    assert filled_in(result) == files
    result = await next_page(hass, result, {**files, "key_password": "secret"}, confirm=False)
    assert result["step_id"] == "preview_syslog_own"
    check_texts(result)
    assert not made(xml_api)
    result = await next_page(hass, result, {"next_step_id": "write"})
    assert result["step_id"] == "done"
    entry = (await next_page(hass, result, {}))["result"]
    await past_the_handover(hass)
    assert sender.connected == 1
    [authority] = xml_api.records["CertificateAuthority"]
    assert authority["content"].encode() == home.pem
    assert entry.data["account"]["syslog_ca"] == authority["Name"]
    assert entry.options["syslog_tls"]["certificate"].encode() == certificate
    everything = str({**entry.data, **entry.options})
    assert "secret" not in everything
    diagnostics = repr(await async_get_config_entry_diagnostics(hass, entry))
    assert "BEGIN" not in diagnostics
    assert authority["Name"] not in diagnostics
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_file_that_is_too_large_or_gone(
    hass: HomeAssistant, xml_api: FakeSophosApi, home: Home, upload: Upload
) -> None:
    result = await to_the_files(hass)
    certificate, key = home.issue()
    files = await upload(certificate + b"\n" * 70_000, key, home.pem)
    result = await next_page(hass, result, files)
    assert result["errors"] == {"certificate_file": "own_certificate_unreadable"}
    assert set(filled_in(result)) == {"key_file", "authority_file"}
    result = await next_page(hass, result, files)  # by now Home Assistant deleted it
    assert result["errors"] == {"certificate_file": "own_certificate_upload_again"}
    hass.config_entries.flow.async_abort(result["flow_id"])


async def test_an_authority_the_firewall_has_already(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, home: Home, upload: Upload
) -> None:
    """The user imported it. What SFOS answers to a second one is not known;
    should it refuse, the first line decides."""
    xml_api.records["CertificateAuthority"] = [{"Name": "Mine", "content": home.pem.decode()}]
    xml_api.reject_sets = {"CertificateAuthority"}
    entry = await entry_with_own(hass, home, upload)
    assert made(xml_api) == ["HomeAssistant", "Mine"]
    assert entry.data["account"]["syslog_ca"] is None
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_refused_authority_the_firewall_does_not_have(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, home: Home, upload: Upload
) -> None:
    """The reason is on the page; another try still has the files."""
    xml_api.reject_sets = {"CertificateAuthority"}
    result = await to_the_files(hass)
    certificate, key = home.issue()
    result = await next_page(hass, result, await upload(certificate, key, home.pem))
    assert result["step_id"] == "syslog_missing"
    assert "certificate authority refused" in result["description_placeholders"]["error"]
    assert not made(xml_api)
    xml_api.reject_sets = set()
    result = await next_page(hass, result, {
        "next": "retry", "syslog_transport": "tls", "syslog_port": PORT + 1000,
    })
    assert result["step_id"] == "done"
    [authority] = xml_api.records["CertificateAuthority"]
    assert authority["content"].encode() == home.pem
    await next_page(hass, result, {})
    await past_the_handover(hass)


async def test_cancelling_removes_the_authority_again(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, home: Home, upload: Upload
) -> None:
    result = await to_the_files(hass)
    certificate, key = home.issue()
    result = await next_page(hass, result, await upload(certificate, key, home.pem))
    assert len(made(xml_api)) == 2
    hass.config_entries.flow.async_abort(result["flow_id"])
    await hass.async_block_till_done(wait_background_tasks=True)
    assert not made(xml_api)
    assert tcp_port_is_free()


@pytest.mark.parametrize("choice", ["kept", "own"])
async def test_the_same_authority_stays_on_the_firewall(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, home: Home, upload: Upload,
    choice: str,
) -> None:
    """Another port, with the files in use or new ones."""
    entry = await entry_with_own(hass, home, upload)
    before = dict(entry.options["syslog_tls"])
    [authority] = xml_api.records["CertificateAuthority"]
    result = await only_server(hass, entry, "syslog", "tls")
    assert choices(result) == ["kept", "made", "own"]
    assert shown_choice(result) == "kept"
    result = await next_page(hass, result, {
        "syslog_port": PORT + 1000, "certificate": choice, "address": HERE,
    }, confirm=False)
    if choice == "own":
        assert result["step_id"] == "own_certificate"
        certificate, key = home.issue()
        result = await next_page(
            hass, result, await upload(certificate, key, home.pem), confirm=False
        )
    assert result["step_id"] == "preview_syslog_own"
    result = await next_page(hass, result, {"next_step_id": "write"})
    await hass.async_block_till_done(wait_background_tasks=True)
    await past_the_handover(hass)
    assert xml_api.records["CertificateAuthority"] == [authority]
    [server] = xml_api.records["SyslogServers"]
    assert server["Port"] == str(PORT + 1000)
    assert entry.data["account"]["syslog_ca"] == authority["Name"]
    assert (entry.options["syslog_tls"] == before) is (choice == "kept")
    await hass.config_entries.async_unload(entry.entry_id)


async def test_an_authority_that_is_gone_from_the_firewall(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, home: Home, upload: Upload
) -> None:
    """Whether it is there can't be asked, so another try adds it again."""
    entry = await entry_with_own(hass, home, upload)
    xml_api.records["CertificateAuthority"].clear()
    result = await only_server(hass, entry, "syslog", "tls")
    result = await next_page(hass, result, {
        "syslog_port": PORT + 1000, "certificate": "kept", "address": HERE,
    })
    assert result["step_id"] == "syslog_missing"
    check_texts(result)
    await next_page(hass, result, {
        "next": "retry", "syslog_transport": "tls", "syslog_port": PORT + 1000,
        "certificate": "kept",
    })
    await hass.async_block_till_done(wait_background_tasks=True)
    await past_the_handover(hass)
    [authority] = xml_api.records["CertificateAuthority"]
    assert authority["content"].encode() == home.pem
    assert entry.data["account"]["syslog_ca"] == authority["Name"]
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_second_try_does_not_remove_the_authority_in_use(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, home: Home, upload: Upload
) -> None:
    """The first one failed for another reason, and the firewall refuses the
    same authority again: then the server uses the one of before."""
    entry = await entry_with_own(hass, home, upload)
    [authority] = xml_api.records["CertificateAuthority"]
    xml_api.send_syslog = None
    result = await only_server(hass, entry, "syslog", "tls")
    result = await next_page(hass, result, {
        "syslog_port": PORT + 1000, "certificate": "kept", "address": HERE,
    })
    assert result["step_id"] == "syslog_missing"
    xml_api.send_syslog = sender
    xml_api.reject_sets = {"CertificateAuthority"}
    await next_page(hass, result, {
        "next": "retry", "syslog_transport": "tls", "syslog_port": PORT + 1000,
        "certificate": "kept",
    })
    await hass.async_block_till_done(wait_background_tasks=True)
    await past_the_handover(hass)
    assert xml_api.records["CertificateAuthority"] == [authority]
    assert entry.data["account"]["syslog_ca"] == authority["Name"]
    assert entry.options["syslog_port"] == PORT + 1000
    await hass.config_entries.async_unload(entry.entry_id)


async def test_kept_after_a_look_at_made(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, home: Home, upload: Upload
) -> None:
    xml_api.reject_sets = {"CertificateAuthority"}
    result = await to_the_files(hass)
    certificate, key = home.issue()
    result = await next_page(hass, result, await upload(certificate, key, home.pem))
    xml_api.reject_sets = set()
    again = {"next": "retry", "syslog_transport": "tls", "syslog_port": PORT + 1000}
    result = await next_page(hass, result, {**again, "certificate": "made"}, confirm=False)
    assert result["step_id"] == "preview_syslog_tls"
    result = await next_page(hass, result, {"next_step_id": "syslog_missing"})
    result = await next_page(hass, result, {**again, "certificate": "kept"})
    assert result["step_id"] == "done"
    [authority] = xml_api.records["CertificateAuthority"]
    assert authority["content"].encode() == home.pem
    await next_page(hass, result, {})
    await past_the_handover(hass)


async def test_the_options_have_another_authority_than_the_firewall(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, home: Home, upload: Upload
) -> None:
    """"Only in Home Assistant" changes just the options."""
    entry = await entry_with_own(hass, home, upload)
    other = Home()
    certificate, key = other.issue()
    hass.config_entries.async_update_entry(entry, options={
        **entry.options, "syslog_tls": check(certificate, key_pem(key), other.pem, None, HERE),
    })
    result = await only_server(hass, entry, "syslog", "tls")
    await next_page(hass, result, {
        "syslog_port": PORT + 1000, "certificate": "kept", "address": HERE,
    })
    await hass.async_block_till_done(wait_background_tasks=True)
    await past_the_handover(hass)
    [authority] = xml_api.records["CertificateAuthority"]
    assert authority["content"].encode() == other.pem
    assert entry.data["account"]["syslog_ca"] == authority["Name"]
    await hass.config_entries.async_unload(entry.entry_id)


async def test_own_after_kept_asks_for_the_files(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, home: Home, upload: Upload,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entry = await entry_with_own(hass, home, upload)
    result = await only_server(hass, entry, "syslog", "tls")
    entered = {"syslog_port": PORT + 1000, "certificate": "kept", "address": HERE}
    with monkeypatch.context() as patch:
        patch.setattr(setup_flow, "syslog_servers", AsyncMock(side_effect=SophosAPIError("busy")))
        result = await next_page(hass, result, entered, confirm=False)
    assert result["errors"]
    result = await next_page(hass, result, {**entered, "certificate": "own"}, confirm=False)
    assert result["step_id"] == "own_certificate"
    hass.config_entries.flow.async_abort(result["flow_id"])
    await hass.async_block_till_done(wait_background_tasks=True)
    await hass.config_entries.async_unload(entry.entry_id)


async def test_going_back_to_the_first_page_asks_for_the_files_again(
    hass: HomeAssistant, xml_api: FakeSophosApi, home: Home, upload: Upload
) -> None:
    result = await to_the_files(hass)
    certificate, key = home.issue()
    result = await next_page(hass, result, await upload(certificate, key, home.pem), confirm=False)
    result = await next_page(hass, result, {"next_step_id": "scope"})
    result = await next_page(hass, result, first_page(syslog_scope("tls")))
    result = await next_page(hass, result, {"syslog_transport": "tls"})
    result = await next_page(hass, result, {"syslog_port": PORT, "certificate": "own"})
    assert result["step_id"] == "own_certificate"
    hass.config_entries.flow.async_abort(result["flow_id"])


@pytest.mark.parametrize("choice", ["own", "made"])
async def test_another_certificate_after_a_failure(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, home: Home, upload: Upload,
    choice: str,
) -> None:
    """The account that was made by then stays."""
    xml_api.reject_sets = {"CertificateAuthority"}
    result = await to_the_files(hass)
    certificate, key = home.issue()
    result = await next_page(hass, result, await upload(certificate, key, home.pem))
    assert result["step_id"] == "syslog_missing"
    assert choices(result) == ["kept", "made", "own"]
    xml_api.reject_sets = set()
    result = await next_page(hass, result, {
        "next": "retry", "syslog_transport": "tls", "syslog_port": PORT + 1000,
        "certificate": choice,
    })
    other = Home()
    if choice == "own":
        assert result["step_id"] == "own_certificate"
        result = await next_page(hass, result, await upload(*other.issue(), other.pem))
    assert result["step_id"] == "done"
    [authority] = xml_api.records["CertificateAuthority"]
    assert authority["content"].encode() != home.pem
    assert (authority["content"].encode() == other.pem) is (choice == "own")
    await next_page(hass, result, {})
    await past_the_handover(hass)


def test_one_that_has_ended_asks_for_new_files(home: Home) -> None:
    certificate, key = home.issue(until=NOW + timedelta(hours=1))
    stored = check(certificate, key_pem(key), home.pem, None, HERE)
    ended = {**stored, "certificate": home.issue(until=NOW - timedelta(hours=1))[0].decode()}
    for certificate_, first in ((stored, "kept"), (ended, "own"), ({}, "made")):
        [field] = setup_flow.certificate_field(certificate_)
        assert field.default() == first


async def test_from_the_own_one_to_one_home_assistant_makes(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, home: Home, upload: Upload
) -> None:
    entry = await entry_with_own(hass, home, upload)
    result = await only_server(hass, entry, "syslog", "tls")
    await next_page(hass, result, {
        "syslog_port": PORT + 1000, "certificate": "made", "address": HERE,
    })
    await hass.async_block_till_done(wait_background_tasks=True)
    await past_the_handover(hass)
    [authority] = xml_api.records["CertificateAuthority"]
    assert authority["content"].encode() != home.pem
    assert "own" not in entry.options["syslog_tls"]
    await hass.config_entries.async_unload(entry.entry_id)


async def test_the_way_back_and_an_error_of_the_ports(
    hass: HomeAssistant, xml_api: FakeSophosApi, sender: Sender, home: Home, upload: Upload,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An error of the page before needs no second upload; going back does."""
    entry = await own_entry(hass)
    result = await only_server(hass, entry, "syslog", "tls")
    assert choices(result) == ["made", "own"]
    entered = {"syslog_port": PORT + 1000, "certificate": "own", "address": HERE}
    result = await next_page(hass, result, entered)
    certificate, key = home.issue()
    files = await upload(certificate, key, home.pem)
    with monkeypatch.context() as patch:
        patch.setattr(setup_flow, "syslog_servers", AsyncMock(side_effect=SophosAPIError("busy")))
        result = await next_page(hass, result, files, confirm=False)
    assert result["step_id"] == "reception_only"
    assert result["errors"]
    result = await next_page(hass, result, entered, confirm=False)
    assert result["step_id"] == "preview_syslog_own"
    result = await next_page(hass, result, {"next_step_id": "reception_only"})
    result = await next_page(hass, result, {"syslog_transport": "tls"})
    result = await next_page(hass, result, entered, confirm=False)
    assert result["step_id"] == "own_certificate"
    hass.config_entries.flow.async_abort(result["flow_id"])
    await hass.async_block_till_done(wait_background_tasks=True)
    await hass.config_entries.async_unload(entry.entry_id)


# ── The options, and the notice ──────────────────────────────────────────────


async def test_the_options_take_and_replace_it(
    hass: HomeAssistant, home: Home, upload: Upload
) -> None:
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    flow = hass.config_entries.options

    async def go(page: Any, data: dict[str, Any]) -> Any:
        page = await flow.async_configure(page["flow_id"], data)
        check_texts(page, "options")
        return page

    page = await submit(hass, entry, syslog_enabled=True, syslog_transport="tls")
    assert choices(page) == ["made", "own"]
    page = await go(page, {"address": HOST, "certificate": "own"})
    assert page["step_id"] == "own_certificate"
    wrong, other_key = home.issue(HERE)
    page = await go(page, await upload(wrong, other_key, home.pem))
    assert page["errors"] == {"certificate_file": "own_certificate_address"}
    certificate, key = home.issue(HOST)
    page = await go(page, await upload(certificate, key, home.pem))
    assert page["step_id"] == "syslog_ca_own"
    page = await go(page, {})
    await go(page, {"next_step_id": "save"})
    await hass.async_block_till_done(wait_background_tasks=True)
    await send_tls(hass, home.pem.decode(), HOST, "line")

    # The page again keeps it without another upload.
    page = await submit(hass, entry, syslog_enabled=True, syslog_transport="tls")
    assert shown_choice(page) == "kept"
    page = await go(page, {"address": HOST, "certificate": "kept"})
    assert page["step_id"] == "syslog_ca_own"
    flow.async_abort(page["flow_id"])

    # New files from the same authority: nothing to do on the firewall.
    page = await flow.async_init(entry.entry_id)
    page = await go(page, {"next_step_id": "syslog"})
    assert "syslog_replace" in page["menu_options"]
    page = await go(page, {"next_step_id": "syslog_replace"})
    other = Home()
    page = await go(page, await upload(*other.issue(HOST), other.pem))
    assert page["errors"] == {"authority_file": "own_certificate_new_authority"}
    certificate, key = home.issue(HOST)
    page = await go(page, await upload(certificate, key, home.pem))
    await go(page, {"next_step_id": "save"})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options["syslog_tls"]["certificate"].encode() == certificate
    await send_tls(hass, home.pem.decode(), HOST, "line")
    await hass.config_entries.async_unload(entry.entry_id)


async def test_the_menu_offers_a_replacement_only_for_an_own_one(hass: HomeAssistant) -> None:
    entry = make_entry(
        snmp_enabled=False, syslog_enabled=False, syslog_transport="tls",
        syslog_tls=make_certificate(HOST),
    )
    await setup_entry(hass, entry)
    page = await hass.config_entries.options.async_init(entry.entry_id)
    page = await hass.config_entries.options.async_configure(
        page["flow_id"], {"next_step_id": "syslog"}
    )
    assert "syslog_replace" not in page["menu_options"]


def notice(hass: HomeAssistant, entry: Any) -> ir.IssueEntry | None:
    return ir.async_get(hass).async_get_issue(
        DOMAIN, f"syslog_certificate_expiring_{entry.entry_id}"
    )


@pytest.mark.parametrize("ends", ["certificate", "authority"])
async def test_a_notice_30_days_before_the_end(hass: HomeAssistant, ends: str) -> None:
    authority = Home(until=SOON) if ends == "authority" else Home()
    until = SOON if ends == "certificate" else NOW + timedelta(days=365)
    certificate, key = authority.issue(HOST, until=until)
    entry = make_entry(
        snmp_enabled=False, syslog_enabled=True, syslog_transport="tls", syslog_port=PORT,
        syslog_tls=check(certificate, key_pem(key), authority.pem, None, HOST),
    )
    await setup_entry(hass, entry)
    issue = notice(hass, entry)
    assert issue is not None
    assert issue.severity is ir.IssueSeverity.WARNING
    assert issue.translation_placeholders is not None
    assert issue.translation_placeholders["until"] == dt_util.as_local(SOON).date().isoformat()
    # Replaced, or syslog turned off: gone.
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "syslog_enabled": False}
    )
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert notice(hass, entry) is None


async def test_the_notice_comes_while_home_assistant_runs(
    hass: HomeAssistant, home: Home, monkeypatch: pytest.MonkeyPatch
) -> None:
    certificate, key = home.issue(HOST, until=NOW + timedelta(days=31))
    entry = make_entry(
        snmp_enabled=False, syslog_enabled=True, syslog_transport="tls", syslog_port=PORT,
        syslog_tls=check(certificate, key_pem(key), home.pem, None, HOST),
    )
    await setup_entry(hass, entry)
    assert notice(hass, entry) is None
    later = dt_util.utcnow() + timedelta(days=2)
    monkeypatch.setattr(dt_util, "utcnow", lambda: later)
    async_fire_time_changed(hass, later)
    await hass.async_block_till_done()
    assert notice(hass, entry) is not None
    await hass.config_entries.async_unload(entry.entry_id)
