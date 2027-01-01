"""Diagnostics: which syslog/NetFlow library is loaded and installed."""
from __future__ import annotations

import json
from pathlib import Path

import aio_syslog_netflow as asnf
import pytest
from homeassistant.core import HomeAssistant

from custom_components.sophos_firewall.diagnostics import (
    _library,
    async_get_config_entry_diagnostics,
)

from .conftest import make_entry, setup_entry
from .fake_sophos import FakeSophosApi

COMMIT = "3cea743154319c0394e30207dd30d6778c796efb"
REPOSITORY = "https://github.com/johnnyh1975/aio-syslog-netflow"


def _install(path: Path, version: str, direct_url: str | None) -> None:
    """What an installer leaves behind, found before the real package."""
    info = path / f"aio_syslog_netflow-{version}.dist-info"
    info.mkdir()
    (info / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: aio-syslog-netflow\nVersion: {version}\n"
    )
    if direct_url is not None:
        (info / "direct_url.json").write_text(direct_url)


async def test_the_report_names_the_library(hass: HomeAssistant, xml_api: FakeSophosApi) -> None:
    """Also without syslog and NetFlow: the library is loaded either way."""
    entry = make_entry(snmp_enabled=False)
    await setup_entry(hass, entry)
    library = (await async_get_config_entry_diagnostics(hass, entry))["library"]
    assert library["loaded"] == library["installed"] == asnf.__version__


def test_from_the_package_index(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install(tmp_path, asnf.__version__, None)
    monkeypatch.syspath_prepend(tmp_path)
    assert _library() == {
        "loaded": asnf.__version__, "installed": asnf.__version__,
        "origin": "package index", "commit": None,
    }


def test_replaced_after_it_was_loaded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The old code runs until the next restart; both versions are shown."""
    _install(tmp_path, "99.0.0.dev1", None)
    monkeypatch.syspath_prepend(tmp_path)
    library = _library()
    assert library["loaded"] == asnf.__version__
    assert library["installed"] == "99.0.0.dev1"


@pytest.mark.parametrize("source", [
    # As uv wrote it for a test build, 28.12.2026.
    {"url": f"{REPOSITORY}/archive/{COMMIT}.zip", "archive_info": {}},
    # PEP 610, a git requirement.
    {"url": f"{REPOSITORY}.git", "vcs_info": {"vcs": "git", "commit_id": COMMIT}},
])
def test_the_commit_of_a_test_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: dict[str, object]
) -> None:
    _install(tmp_path, "1.6.0", json.dumps(source))
    monkeypatch.syspath_prepend(tmp_path)
    library = _library()
    assert (library["origin"], library["commit"]) == ("direct", COMMIT)


@pytest.mark.parametrize("direct_url", [
    '{"url": "file:///home/invented/library", "dir_info": {}}',
    '{"url": "https://user:secret@example.com/library.zip", "archive_info": {}}',
    '{"url": "https://example.com/x.git", "vcs_info": {"commit_id": "/home/invented"}}',
    '{"url": "https://github.com/x/y/archive/refs/heads/invented.zip", "archive_info": {}}',
    '{"url": 5, "vcs_info": "damaged"}',
    '["damaged"]',
    "not json",
])
def test_nothing_else_of_the_source_is_shown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, direct_url: str
) -> None:
    """A path or a token must not get into a file people post."""
    _install(tmp_path, "1.6.0", direct_url)
    monkeypatch.syspath_prepend(tmp_path)
    assert _library() == {
        "loaded": asnf.__version__, "installed": "1.6.0", "origin": "direct", "commit": None,
    }
