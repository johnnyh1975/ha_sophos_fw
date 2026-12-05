"""The repository checks in scripts/ catch what they are there for.

They guard the repository rather than the integration, so they are loaded
from their files. Each case below is a shape that has reached this or a
sister repository before, or its placeholder counterpart that must pass.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"_repo_check_{name}", SCRIPTS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[f"_repo_check_{name}"] = module  # dataclasses look the module up
    spec.loader.exec_module(module)
    return module


private = _load("check_private_data")
pins = _load("check_ci_pins_match_manifest")
bytecode = _load("check_no_bytecode")


# Real-looking values are built from pieces, so this file passes the check
# it tests.
_PRIVATE_IP = ".".join(("10", "10", "0", "50"))
_HOME_IP = ".".join(("192", "168", "178", "20"))
_PHONE_MAC = ":".join(("3a", "f2", "91", "0c", "7e", "15"))
_VENDOR_MAC = ":".join(("7c", "5a", "1c", "12", "34", "56"))


@pytest.mark.parametrize(
    ("line", "category"),
    [
        (f'"IPAddress": "{_PRIVATE_IP}"', "private IPv4 address"),
        (f"host: {_HOME_IP}", "private IPv4 address"),
        (f'"MACAddress": "{_PHONE_MAC}"', "MAC address"),
        (f'"MACAddress": "{_VENDOR_MAC.upper()}"', "MAC address"),
        ("contact: " + "jane.doe" + "@" + "gmail.com", "e-mail address"),
        ("token = " + "ghp_" + "A" * 36, "GitHub token"),
    ],
)
def test_private_data_is_found(line: str, category: str) -> None:
    assert category in private.categories(line)


@pytest.mark.parametrize(
    "line",
    [
        '"IPAddress": "192.0.2.50"',
        "src_ip=198.51.100.7 dst_ip=8.8.8.8",
        '"MACAddress": "aa:bb:cc:00:11:22"',
        '"MACAddress": "02:00:5E:10:00:01"',
        "unused address, e.g. `02:00:00:00:00:00`",
        "user@example.com",
        "Co-Authored-By: noreply@anthropic.com",
        "127.0.0.1 and 8.8.8.8",
    ],
)
def test_placeholders_pass(line: str) -> None:
    assert private.categories(line) == []


def test_private_data_reports_added_lines_only() -> None:
    diff = (
        "+++ b/tests/test_x.py\n"
        "@@ -1,2 +1,2 @@\n"
        f'-    host = "{_HOME_IP}"\n'
        '+    host = "192.0.2.1"\n'
        "@@ -9 +9,2 @@\n"
        " unchanged\n"
        f'+    mac = "{_PHONE_MAC}"\n'
    )
    findings = private.find(private.added_lines(diff))
    assert [(f.path, f.line, f.category) for f in findings] == [
        ("tests/test_x.py", 10, "MAC address")
    ]


def test_pin_outside_an_exact_manifest_pin_fails() -> None:
    """The drift that happened: Dependabot raised the test pin, not the manifest."""
    problems = pins.violations(
        ["puresnmp==2.0.1"], {"requirements-test.txt": "puresnmp==2.0.2\n"}
    )
    assert problems == [
        "  requirements-test.txt:1  puresnmp==2.0.2  (manifest.json: puresnmp==2.0.1)"
    ]


@pytest.mark.parametrize(("pinned", "ok"), [("7.1.21", True), ("7.1.27", True), ("8.0.0", False), ("7.1.20", False)])
def test_pin_inside_a_manifest_range(pinned: str, ok: bool) -> None:
    problems = pins.violations(
        ["pysnmp>=7.1.21,<8"], {"ci.txt": f"pysnmp=={pinned}  # the agent\n"}
    )
    assert (problems == []) is ok


def test_pins_of_other_packages_and_comments_are_ignored() -> None:
    text = (
        "pytest-homeassistant-custom-component==0.13.375  # pins homeassistant==2026.10.2\n"
        "# puresnmp==9.9.9 was tried once\n"
        '          pip install "mypy==2.3.1"\n'
    )
    assert pins.violations(["puresnmp==2.0.1"], {"x": text}) == []


def test_bytecode_and_compiled_code_are_found() -> None:
    paths = [
        "custom_components/sophos_firewall/__init__.py",
        "custom_components/sophos_firewall/__pycache__/__init__.cpython-314.pyc",
        "custom_components/sophos_firewall/helper.pyc",
        "custom_components/sophos_firewall/_speedups.cpython-314-x86_64-linux-gnu.so",
        "custom_components/sophos_firewall/brand/icon.png",
        "tests/snapshots/entities.json",
    ]
    assert bytecode.compiled(paths) == paths[1:4]
