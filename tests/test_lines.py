# SPDX-License-Identifier: Apache-2.0
"""`lines.py`: whole lines into a file several processes append to, or none."""

from __future__ import annotations

import errno
import itertools
import json
import os

import pytest

from hlyn import lines, seal


@pytest.fixture
def log(tmp_path):
    fd = os.open(tmp_path / "log", os.O_CREAT | os.O_RDWR | os.O_APPEND, 0o600)
    yield fd
    os.close(fd)


def read(fd: int) -> bytes:
    return os.pread(fd, 1 << 24, 0)


@pytest.mark.parametrize(("before", "after"), [
    (b"", b"new\n"),
    (b"old\n", b"old\nnew\n"),
    (b"cut", b"cut\nnew\n"),  # ended first, so the new line is one of its own
    (b"old\ncu", b"old\ncu\nnew\n"),
])
def test_a_line_is_put_on_a_line_of_its_own(log, before, after):
    os.write(log, before)
    lines.put(log, b"new\n")
    print(before, "->", read(log))
    assert read(log) == after


def test_a_short_write_is_an_error_and_the_next_line_is_whole(log, monkeypatch):
    real = os.write
    monkeypatch.setattr(lines.os, "write", lambda fd, data: real(fd, data[:3]))
    with pytest.raises(OSError, match="No space left") as failed:
        lines.put(log, b"first\n")
    assert failed.value.errno == errno.ENOSPC
    monkeypatch.undo()
    lines.put(log, b"second\n")
    print(read(log))
    assert read(log) == b"fir\nsecond\n"


def test_a_line_another_process_cut_between_the_look_and_the_write_is_seen(log, monkeypatch):
    """The other process's cut lands after this one looked: its line is glued
    to the cut one, so it is written again."""
    real, calls = os.write, []

    def between(fd, data):
        calls.append(data)
        if len(calls) == 1:
            real(fd, b'{"cut')
        return real(fd, data)

    monkeypatch.setattr(lines.os, "write", between)
    lines.put(log, b"mine\n")
    print(read(log), len(calls))
    assert len(calls) == 2 and read(log).split(b"\n") == [b'{"cutmine', b"mine", b""]


def test_the_same_line_put_twice_is_there_twice(log):
    """The second look finds the line just written, not the one before it."""
    lines.put(log, b"same\n")
    lines.put(log, b"same\n")
    assert read(log) == b"same\nsame\n"


def test_a_line_glued_to_a_cut_one_is_not_mistaken_for_an_earlier_copy(log, monkeypatch):
    lines.put(log, b"same\n")
    real, calls = os.write, []

    def between(fd, data):
        calls.append(data)
        if len(calls) == 1:
            real(fd, b"cut")
        return real(fd, data)

    monkeypatch.setattr(lines.os, "write", between)
    lines.put(log, b"same\n")
    print(read(log))
    assert read(log).split(b"\n").count(b"same") == 2


def test_four_processes_whose_writes_are_cut_short_lose_nothing_they_say_they_wrote(log, monkeypatch):
    """4 writers, 1,000 lines each, one write in five cut short: every line
    `put` returned for is in the file, whole (12,000 lost 1,122 to 1,452
    without the second look: FINDINGS, record full)."""
    count, real = 1000, os.write
    for writer in range(4):
        if os.fork() == 0:
            calls = itertools.count(writer)

            def cutting(fd, data, calls=calls):
                n = next(calls)
                return real(fd, data[:1 + n % (len(data) - 1)] if n % 5 == 0 and len(data) > 1 else data)

            monkeypatch.setattr(lines.os, "write", cutting)
            try:
                for n in range(count):
                    line = json.dumps({"w": writer, "n": n, "pad": "x" * (50 + n * 7 % 250)})
                    while True:
                        try:
                            lines.put(log, line.encode() + b"\n")
                            break
                        except OSError:
                            pass
                os._exit(0)
            finally:
                os._exit(1)
    codes = [os.waitstatus_to_exitcode(os.wait()[1]) for _ in range(4)]
    got, cut = set(), 0
    for part in read(log).split(b"\n"):
        try:
            row = json.loads(part)
            got.add((row["w"], row["n"]))
        except (ValueError, TypeError, KeyError):
            cut += 1
    print(f"exits {codes}; {len(got)} of {4 * count} lines whole; {cut} cut")
    assert codes == [0] * 4 and len(got) == 4 * count
    assert cut > 500, "hardly any write was cut: nothing was tested"


def failing(monkeypatch, code: int) -> None:
    def fail(fd, data):
        raise OSError(code, os.strerror(code))
    monkeypatch.setattr(lines.os, "write", fail)


@pytest.mark.parametrize("code", lines.PASSING)
def test_lines_wait_out_an_error_that_can_pass(log, monkeypatch, code):
    sink = lines.Lines(log)
    failing(monkeypatch, code)
    for n in range(3):
        sink.write(f"{n}\n")
        sink.flush()
    print("waiting", list(sink.waiting), sink.error, sink.since)
    assert len(sink.waiting) == 3 and sink.lost == 0 and sink.since is not None
    monkeypatch.undo()
    sink.flush()
    assert read(log) == b"0\n1\n2\n" and sink.since is None and sink.finish() == 0


def test_an_error_that_can_not_pass_counts_every_line_from_then_on(log, monkeypatch):
    sink = lines.Lines(log)
    failing(monkeypatch, errno.EBADF)
    sink.write("a\n")
    sink.flush()
    sink.write("b\n")
    monkeypatch.undo()
    print(sink.lost, sink.error)
    assert sink.finish() == 2 and read(log) == b""


def test_lines_that_wait_are_bounded_and_the_rest_counted(log, monkeypatch):
    sink = lines.Lines(log)
    failing(monkeypatch, errno.ENOSPC)
    for n in range(lines.Lines.LIMIT + 5):
        sink.write(f"{n}\n")
    sink.flush()
    assert len(sink.waiting) == lines.Lines.LIMIT and sink.lost == 5
    assert sink.finish() == lines.Lines.LIMIT + 5


def test_text_that_is_not_utf8_is_written_not_lost(log):
    sink = lines.Lines(log)
    sink.write("a\udcff\n")
    sink.flush()
    print(read(log))
    assert read(log) == b"a\\udcff\n" and sink.finish() == 0


def test_a_seal_after_a_cut_line_is_a_line_of_its_own_and_stands(tmp_path, log):
    os.write(log, b'{"kind": "deny"}\n{"kind": "de')
    seal.seal(log)
    found = seal.verify(str(tmp_path / "log"))
    print(read(log), found)
    assert found["state"] == "sealed" and found["seals"] == 1
    assert read(log).startswith(b'{"kind": "deny"}\n{"kind": "de\n{"t"')


def test_a_line_with_room_for_all_but_its_newline_is_written_again(log, monkeypatch):
    """Twice in the log rather than not at all: until the newline is there,
    another process's line could still land on this one."""
    real = os.write
    monkeypatch.setattr(lines.os, "write", lambda fd, data: real(fd, data[:-1]))
    with pytest.raises(OSError, match="No space left"):
        lines.put(log, b"whole\n")
    monkeypatch.undo()
    lines.put(log, b"whole\n")
    print(read(log))
    assert read(log) == b"whole\nwhole\n"
