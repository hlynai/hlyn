# SPDX-License-Identifier: Apache-2.0
"""The limit flags' help, as a person reads it in `hlyn run --help`: pinned
to tests/snapshots/limits-help-100.txt (rendered 100 columns wide), so a
change to it is made on purpose and seen in review (HL-17.52: mutation found
every help text unchecked). To change it: edit limits.flags, then
`HLYN_SNAPSHOTS=write python3 -m pytest tests/test_limits_help.py` and read
the diff. At 60 columns every row still fits (CLAUDE.md)."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

import pytest

from hlyn import limits

SNAPSHOT = Path(__file__).parent / "snapshots" / "limits-help-100.txt"


def rendered(columns: int, monkeypatch) -> str:
    monkeypatch.setenv("COLUMNS", str(columns))
    parser = argparse.ArgumentParser(prog="hlyn run", add_help=False)
    limits.flags(parser)
    return parser.format_help()


def test_the_limit_flags_help_is_as_pinned(monkeypatch):
    got = rendered(100, monkeypatch)
    print(got)
    if os.environ.get("HLYN_SNAPSHOTS") == "write":
        SNAPSHOT.write_text(got, encoding="utf-8")
    assert got == SNAPSHOT.read_text(encoding="utf-8"), "help changed: see the module docstring"


@pytest.mark.parametrize("columns", [60, 100])
def test_every_row_fits(monkeypatch, columns):
    rows = rendered(columns, monkeypatch).splitlines()
    print("\n".join(rows))
    assert rows and all(len(row) <= columns for row in rows)
