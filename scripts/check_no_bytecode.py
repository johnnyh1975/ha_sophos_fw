#!/usr/bin/env python3
"""Fail if the repository tracks bytecode or other compiled code.

WHY. What users install is meant to be the source anyone can read.
Python runs a cached `.pyc` instead of its `.py` when the recorded size
and timestamp match, so tracked bytecode can differ from the code a
reviewer reads; a compiled library is code nobody reviews at all. The
HACS default review asked for a zip without bytecode (v1.2.0), and the
release workflow refuses such a zip. This keeps bytecode out of the
repository itself, where the tagged source archives come from.

WHAT. Every tracked file: no `__pycache__/` directory, and no file with
a compiled-code suffix.
"""

from __future__ import annotations

import subprocess
import sys

_COMPILED_SUFFIXES = (".pyc", ".pyo", ".pyd", ".so", ".dylib", ".dll", ".exe", ".whl", ".egg")


def compiled(paths: list[str]) -> list[str]:
    """The paths that are bytecode or compiled code."""
    return [
        path
        for path in paths
        if "/__pycache__/" in f"/{path}" or path.lower().endswith(_COMPILED_SUFFIXES)
    ]


def main() -> int:
    tracked = subprocess.run(
        ["git", "ls-files"], capture_output=True, text=True, check=True
    ).stdout.splitlines()
    found = compiled(tracked)
    if found:
        print("Compiled code is tracked in git:")
        for path in found:
            print(f"::error file={path}::compiled code or bytecode")
        print("\nRemove it with `git rm --cached <file>`; .gitignore keeps it out.")
        return 1
    print(f"OK: no bytecode or compiled code among {len(tracked)} tracked files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
