# SPDX-License-Identifier: Apache-2.0
"""Property-based tests for the log seal (`hlyn.seal`).

The hand-written tests in test_seal.py check chosen edits. This one lets
Hypothesis put any JSON value into a hash field of a real log's last seal, the
way someone with write access to the file could, and checks what must hold for
all of them: `verify` and `seal` never raise, everything `verify` returns can
be printed, and an edited seal never passes as sealed.

Lone surrogates are drawn on purpose: Hypothesis leaves them out of text by
default, and one in a seal's `prev` crashed `verify` (REMAINING #71).
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from hypothesis import assume, given, settings
from hypothesis import strategies as st

from hlyn import seal

SURROGATE = st.integers(0xD800, 0xDFFF).map(chr)
TEXT = st.text(st.one_of(st.characters(), SURROGATE), max_size=16)
# Text that holds at least one lone surrogate, and a hex digest with one in place
# of a digit: drawn as often as everything else, so no run can miss them.
UNPAIRED = st.tuples(TEXT, SURROGATE, TEXT).map("".join)
NEAR = st.tuples(st.from_regex(r"[0-9a-f]{64}", fullmatch=True), st.integers(0, 63), SURROGATE).map(
    lambda t: t[0][:t[1]] + t[2] + t[0][t[1] + 1:])
HEX = st.from_regex(r"[0-9a-fA-F]{64}", fullmatch=True)
SCALAR = st.one_of(st.none(), st.booleans(), st.integers(-(2**70), 2**70), st.floats(), TEXT, HEX)
NESTED = st.recursive(SCALAR, lambda inner: st.one_of(st.lists(inner, max_size=3),
                                                      st.dictionaries(TEXT, inner, max_size=3)), max_leaves=6)
VALUE = st.one_of(UNPAIRED, NEAR, SCALAR, NESTED)


def sealed_log(path: str) -> None:
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        for run in range(2):
            row = {"t": 1.0 + run, "kind": "deny", "target": f"/run{run}"}
            os.write(fd, (json.dumps(row) + "\n").encode())
            seal.seal(fd)
    finally:
        os.close(fd)


# Derandomized and with no saved examples: every run, and every planted-bug check, draws the
# same 300, so a pass can't be luck or a replay.
@settings(max_examples=300, deadline=None, derandomize=True, database=None)
@given(field=st.sampled_from(["from", "bytes", "prev", "sha256"]), value=VALUE)
def test_any_value_in_a_seal_field_is_reported_never_raised(field, value):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "log.jsonl"
        sealed_log(str(path))
        lines = path.read_bytes().splitlines(keepends=True)
        row = json.loads(lines[-1])
        assume(type(value) is not type(row[field]) or value != row[field])
        row[field] = value
        line = (json.dumps(row) + "\n").encode()
        whole = len(line) - 1 <= 4096  # `seal._LINE`: a longer line is never read as a seal
        path.write_bytes(b"".join(lines[:-1]) + line)

        out = seal.verify(str(path))
        print(field, ascii(value)[:50], "->", out["state"], out["problems"][:1])
        json.dumps(out, ensure_ascii=False).encode()  # every string in it can be printed
        # A line longer than a seal can be is a record, not a seal: the log then
        # ends unsealed, which is what a cut-off last seal looks like too.
        assert out["state"] == ("edited" if whole else "unsealed"), out

        fd = os.open(path, os.O_RDWR | os.O_APPEND)
        try:
            os.write(fd, b'{"t": 9, "kind": "deny", "target": "/later"}\n')
            assert len(seal.seal(fd)) == 64
        finally:
            os.close(fd)
        after = seal.verify(str(path))
        json.dumps(after, ensure_ascii=False).encode()
        if whole:
            assert after["state"] == "edited", after
