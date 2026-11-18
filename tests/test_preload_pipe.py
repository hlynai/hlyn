# SPDX-License-Identifier: Apache-2.0
"""The preloaded reporter's pipe and who it can hear (`core/preload`).

The pipe is writable by the command, so anything may arrive on it; a real
record must never be lost to what else was written (ares part 1, 2026-11-18,
findings 9, 24, 29). And a program the reporter can't hear is named, so
silence never reads as "nothing was refused" (finding 36). Each test prints
what was heard, and has its allowed twin: a plain record, a plain program.
"""

from __future__ import annotations

import os
import struct

import pytest

from hlyn.core import preload

RECORD = b"hlyn1\tread\topen\t13\t/etc/shadow\t42\tcat\t0\t1\n"


def listener():
    """A Listener reading a fresh pipe; the library itself isn't needed."""
    ear = preload.Listener.__new__(preload.Listener)
    ear.uses, ear.why, ear._rest, ear.junk, ear._w = False, None, b"", 0, -1
    ear._r, w = os.pipe()
    os.set_blocking(ear._r, False)
    return ear, w


def heard(ear):
    found = ear.read()
    print("heard:", [(d.target, d.by) for d in found], "junk:", ear.junk)
    return [d.target for d in found]


def test_a_record_arrives_as_written():
    ear, w = listener()
    os.write(w, RECORD)
    assert heard(ear) == ["/etc/shadow"] and ear.junk == 0


def test_junk_with_no_newline_cannot_swallow_the_next_real_record():
    """Finding 9: `junk` then a record became one line that failed to parse."""
    ear, w = listener()
    os.write(w, b"junk with no newline")
    os.write(w, RECORD)
    assert heard(ear) == ["/etc/shadow"] and ear.junk == 1


def test_a_flood_of_junk_never_hides_a_later_record():
    """Finding 24: after 100,000 lines, every later one was skipped unseen."""
    ear, w = listener()
    for _ in range(26):  # 104,000 lines, in pieces the pipe holds
        os.write(w, b"x\n" * 4000)
        ear.read()
    os.write(w, RECORD)
    assert heard(ear) == ["/etc/shadow"] and ear.junk == 104_000


def test_a_line_longer_than_any_record_is_not_one():
    """Finding 29: a 60 KB line was parsed and accepted; no record the library
    writes is longer than PIPE_BUF."""
    ear, w = listener()
    long = b"hlyn1\tread\topen\t13\t/" + b"a" * 60_000 + b"\t42\tcat\t0\t1\n"
    os.write(w, long)
    os.write(w, RECORD)
    assert heard(ear) == ["/etc/shadow"] and ear.junk == 1


def test_the_report_says_when_the_command_wrote_to_its_pipe():
    ear, w = listener()
    os.write(w, b"forged\n" + RECORD)
    ear.finish()
    print("why:", ear.why)
    assert ear.why == ("something in the command wrote 1 line to hlyn's report pipe, "
                       "so some entries may be its own")
    calm, w2 = listener()
    os.write(w2, RECORD)
    calm.finish()
    assert calm.why is None


def elf(path, bits=64, interp=False, phnum=2, go=False, mode=0o755):
    """A minimal ELF file: header, `phnum` program headers (PT_INTERP first
    if asked), and with `go` a section table naming `.go.buildinfo`."""
    if bits == 32:
        head = bytearray(52)
        head[:7] = b"\x7fELF\x01\x01\x01"
        struct.pack_into("<HHI", head, 16, 2, 3, 1)
        struct.pack_into("<I", head, 28, 52)
        struct.pack_into("<HHH", head, 40, 52, 32, phnum)
        table = b"".join(struct.pack("<I", 3 if interp and i == 0 else 1) + b"\0" * 28 for i in range(phnum))
        data = bytes(head) + table
    else:
        head = bytearray(64)
        head[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HHI", head, 16, 2, 0x3E, 1)
        struct.pack_into("<Q", head, 32, 64)
        table = b"".join(struct.pack("<I", 3 if interp and i == 0 else 1) + b"\0" * 52 for i in range(phnum))
        names = b"\0.text\0.go.buildinfo\0.shstrtab\0" if go else b""
        shoff = 64 + len(table) + len(names)
        sections = b""
        if go:
            names_at = 64 + len(table)
            entry = lambda name, offset=0, size=0: (struct.pack("<II", name, 1) + b"\0" * 16  # noqa: E731
                                                     + struct.pack("<QQ", offset, size) + b"\0" * 24)
            sections = entry(0) + entry(1) + entry(7) + entry(21, names_at, len(names))
        struct.pack_into("<Q", head, 40, shoff if go else 0)
        struct.pack_into("<HHHHH", head, 54, 56, phnum, 64, 4 if go else 0, 3 if go else 0)
        data = bytes(head) + table + names + sections
    with open(path, "wb") as fh:
        fh.write(data + b"\0" * 64)
    os.chmod(path, mode)
    return str(path)


@pytest.mark.parametrize(("make", "why"), [
    (dict(interp=True), None),  # the allowed twin: a dynamic program loads the reporter
    (dict(), "statically linked"),
    (dict(bits=32, interp=True), "a 32-bit program"),
    (dict(bits=32), "a 32-bit program"),
    (dict(phnum=200), "statically linked"),
    (dict(interp=True, go=True), "a Go program, which makes its own system calls"),
])
def test_a_program_the_reporter_cant_hear_is_named(tmp_path, make, why):
    """Finding 36: a 32-bit program, one with many headers and a Go program
    were all called "heard", so a run of one that heard nothing looked clean."""
    path = elf(tmp_path / "prog", **make)
    print(make, "->", preload.unheard(path))
    assert preload.unheard(path) == why


def test_a_script_is_the_program_its_first_line_names(tmp_path):
    static = elf(tmp_path / "static-python")
    dynamic = elf(tmp_path / "python", interp=True)
    for target, why in ((static, f"run by {static}, statically linked"), (dynamic, None)):
        script = tmp_path / "agent"
        script.write_text(f"#!{target} -u\nprint('hi')\n")
        print(script.read_text().splitlines()[0], "->", preload.unheard(str(script)))
        assert preload.unheard(str(script)) == why


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any file")
def test_a_program_hlyn_cant_read_is_said_to_be_unchecked(tmp_path):
    path = elf(tmp_path / "prog", interp=True, mode=0o111)
    assert preload.unheard(path) == "a program hlyn could not read to check"
