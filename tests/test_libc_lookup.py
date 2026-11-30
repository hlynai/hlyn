# SPDX-License-Identifier: Apache-2.0
"""hlyn takes the C library it already has, never `find_library("c")`.

On Linux `ctypes.util.find_library` forks `ldconfig -p` (or runs a compiler
through a temporary file). Twice that child broke hlyn: sealed, the lookup
had no temporary folder and `getifaddrs` stopped working (listen.py); as
root, the gate-to-be's `ldconfig` was taken for the command, stopped, and
the gate hung on its own lookup (HL-107). So the C library is
`ctypes.CDLL(None)`, this process's own (HL-110). Other libraries
(libseccomp, macOS frameworks) may still be looked up, as a fallback."""

from __future__ import annotations

import glob
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src", "hlyn")
LOOKUP = re.compile(r"""find_library\(\s*["']c["']\s*\)""")


def lookups(path: str) -> list[str]:
    """Each line of `path` that looks the C library up by name."""
    with open(path, encoding="utf-8") as fh:
        return [f"{os.path.relpath(path, SRC)}:{n}: {line.strip()}"
                for n, line in enumerate(fh, 1) if LOOKUP.search(line)]


def test_no_module_looks_the_c_library_up():
    files = sorted(glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True))
    found = [hit for path in files for hit in lookups(path)]
    print(f"{len(files)} modules scanned; lookups: {found}")
    assert len(files) >= 50  # the scan reads the package, so it can't pass by reading nothing
    assert not found, ("use ctypes.CDLL(None, use_errno=True): find_library forks ldconfig (HL-107):\n  "
                       + "\n  ".join(found))


def test_the_scan_catches_a_lookup(tmp_path):
    """The twin: a planted lookup is found, in either quoting; the allowed
    form and another library's lookup aren't."""
    cases = {'lib = CDLL(find_library("c"))\n': 1, "lib = CDLL(util.find_library( 'c' ))\n": 1,
             "lib = CDLL(None, use_errno=True)\n": 0, 'found = find_library("seccomp")\n': 0}
    for n, (text, want) in enumerate(cases.items()):
        path = tmp_path / f"m{n}.py"
        path.write_text(text)
        got = lookups(str(path))
        print(repr(text), got)
        assert len(got) == want
