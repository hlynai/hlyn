# SPDX-License-Identifier: Apache-2.0
"""The gate's reporter (`core/guard.Reporter`): every refusal it hears reaches
the report and the log, or is counted as missing; it never raises.

Each case comes from the review of 2026-11-18 (ares part 1, findings 2, 5, 8,
10, 37, 42), where a refusal could vanish with no count. Each test prints what
the report pipe and the log received, and has its allowed twin: the same
refusal on a healthy path.
"""

from __future__ import annotations

import builtins
import errno
import io
import json
import os

import pytest

from hlyn.core import guard
from hlyn.core.guard import Reporter


def event(target="10.9.9.9:443", pid=None):
    return {"kind": "net", "target": target, "allow": None, "why": "direct", "source": "gate",
            "pid": os.getpid() if pid is None else pid}


def drain(fd) -> list[dict]:
    os.set_blocking(fd, False)
    data = b""
    try:
        while chunk := os.read(fd, 65536):
            data += chunk
    except BlockingIOError:
        pass
    lines = [json.loads(line) for line in data.split(b"\n") if line]
    print("pipe:", lines)
    return lines


def comm(monkeypatch, *names: bytes):
    """/proc/PID/comm answering `names` in turn (the last one after that)."""
    real = builtins.open
    left = list(names)

    def fake(path, *args, **kwargs):
        if str(path).endswith("/comm"):
            raw = io.BytesIO(left.pop(0) if len(left) > 1 else left[0])
            mode = args[0] if args else kwargs.get("mode", "r")
            return raw if "b" in mode else io.TextIOWrapper(raw, encoding="utf-8")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", fake)


@pytest.mark.parametrize("raw", [b"/tmp/\xff\xfe", b"/tmp/plain"])
def test_a_path_that_isnt_utf8_is_reported_and_reads_back_the_same(raw):
    """Finding 5: such a path raised in `_fit`, after the refusal was counted,
    so it was neither reported nor logged, and its repeats later crashed the
    gate's loop through `flush`. The plain path is the allowed twin."""
    target = os.fsdecode(raw)
    r, w = os.pipe()
    log_r, log_w = os.pipe()
    tell = Reporter(log_w, w)
    tell(event(target))
    tell(event(target))
    tell.sent = 0
    tell.flush()
    tell.flush(final=True)
    lines = drain(r)
    logged = drain(log_r)
    assert [line["target"] for line in lines] == [target, target]
    assert [line["count"] for line in lines] == [1, 1]
    assert logged[0]["target"] == target and (tell.dropped, tell.unlogged) == (0, 0)


@pytest.mark.parametrize(("raw", "shown"), [(b"\xff\xfe\n", "\\xff\\xfe"), (b"curl\n", "curl")])
def test_a_program_name_that_isnt_utf8_still_names_the_refusal(monkeypatch, raw, shown):
    """Finding 8: the agent sets its own thread name; one that wasn't UTF-8
    raised before anything was counted, and the gate dropped the refusal
    unseen. Now its bytes are shown as text."""
    comm(monkeypatch, raw)
    r, w = os.pipe()
    tell = Reporter(None, w)
    tell(event(pid=123))
    assert drain(r)[0]["by"] == shown and tell.dropped == 0


def test_a_reused_pid_is_named_after_its_new_program(monkeypatch):
    """Finding 42: names were cached by pid, so a pid reused by another
    program was reported under the old name."""
    comm(monkeypatch, b"curl\n", b"wget\n")
    r, w = os.pipe()
    tell = Reporter(None, w)
    tell(event("10.0.0.1:443", pid=77))
    tell(event("10.0.0.2:443", pid=77))
    assert [line["by"] for line in drain(r)] == ["curl", "wget"]


def failing_log(monkeypatch, fd: int, code: int | None, short: bool = False):
    """os.write failing (or writing half) for the log descriptor only."""
    real = os.write

    def fake(target, data):
        if target == fd:
            if code is not None:
                raise OSError(code, os.strerror(code))
            if short and len(data) > 1:
                return real(target, data[: len(data) // 2])
        return real(target, data)

    monkeypatch.setattr(guard.os, "write", fake)


def test_a_full_disk_keeps_log_lines_waiting_and_counts_what_never_got_written(monkeypatch):
    """Finding 2: one failed write emptied the queue and turned the log off,
    and neither those lines nor any later refusal was counted. A full disk
    may pass, so lines wait; what is still waiting when the gate finishes is
    counted, and the report says so."""
    r, w = os.pipe()
    log_r, log_w = os.pipe()
    failing_log(monkeypatch, log_w, errno.ENOSPC)
    tell = Reporter(log_w, w)
    for n in range(5):
        tell(event(f"10.0.0.{n}:443"))
    print("waiting:", len(tell.queue))
    assert len(tell.queue) == 5 and tell.unlogged == 0
    tell.flush(final=True)
    more = drain(r)[-1]
    assert more == {"kind": "more", "count": 0, "dropped": 0, "unlogged": 5}
    assert drain(log_r) == []


def test_lines_waiting_on_a_full_disk_are_written_once_it_has_room(monkeypatch):
    _, w = os.pipe()
    log_r, log_w = os.pipe()
    failing_log(monkeypatch, log_w, errno.ENOSPC)
    tell = Reporter(log_w, w)
    for n in range(3):
        tell(event(f"10.0.0.{n}:443"))
    monkeypatch.undo()  # the disk has room again
    tell.flush(final=True)
    assert [line["target"] for line in drain(log_r)] == ["10.0.0.0:443", "10.0.0.1:443", "10.0.0.2:443"]
    assert tell.unlogged == 0


def test_a_log_that_is_gone_counts_every_refusal_after_it(monkeypatch):
    """Any other error (here EBADF) ends the log for the run: the queued
    lines and every later refusal are counted, not dropped unseen."""
    r, w = os.pipe()
    _, log_w = os.pipe()
    failing_log(monkeypatch, log_w, errno.EBADF)
    tell = Reporter(log_w, w)
    for n in range(4):
        tell(event(f"10.0.0.{n}:443"))
    tell.flush(final=True)
    assert tell.log is None and drain(r)[-1]["unlogged"] == 4


def test_a_short_write_keeps_the_rest_of_its_line(monkeypatch):
    """`os.write` may write part of a line; the rest went missing, leaving a
    line that isn't JSON."""
    _, w = os.pipe()
    log_r, log_w = os.pipe()
    failing_log(monkeypatch, log_w, None, short=True)
    tell = Reporter(log_w, w)
    tell(event("10.0.0.7:443"))
    tell.flush(final=True)
    logged = drain(log_r)
    assert len(logged) == 1 and logged[0]["target"] == "10.0.0.7:443"


def fill(fd):
    """Fill a pipe to the last byte (macOS grows a pipe on a large write, so
    the pass repeats until nothing more fits)."""
    os.set_blocking(fd, False)
    progress = True
    while progress:
        progress = False
        for size in (65536, 4096, 512, 64, 8, 1):
            try:
                os.write(fd, b"x" * size)
                progress = True
            except BlockingIOError:
                pass


def test_a_dropped_line_counts_every_refusal_it_carried():
    """Finding 10: a repeat line for 499 refusals that found the pipe full
    was counted as one. The final line, sent once there's room, says 499."""
    r, w = os.pipe()
    tell = Reporter(None, w)
    tell(event())  # the first goes at once
    fill(w)
    for _ in range(499):
        tell(event())
    tell.sent = 0
    tell.flush()  # the repeat line finds no room
    print("dropped:", tell.dropped)
    assert tell.dropped == 499
    os.set_blocking(r, False)
    while True:  # the reader catches up
        try:
            if not os.read(r, 65536):
                break
        except BlockingIOError:
            break
    tell.flush(final=True)
    lines = [line for line in drain(r) if line.get("kind") == "more"]
    assert lines == [{"kind": "more", "count": 0, "dropped": 499, "unlogged": 0}]


def test_every_refusal_past_the_cap_is_counted_as_the_report_says():
    """Finding 37: `more` counts every refusal of a kind not kept, which is
    what the report prints ("N more refusals"); the comments said distinct."""
    tell = Reporter(None, None)
    for n in range(Reporter.LIMIT):
        tell(event(f"10.0.{n // 256}.{n % 256}:443"))
    for _ in range(5):
        tell(event("192.168.0.1:443"))
    tell(event("192.168.0.2:443"))
    assert tell.more == 6


def test_nothing_the_reporter_does_reaches_the_gate_as_an_error(monkeypatch):
    """Whatever goes wrong inside, the refusal is counted as not shown and not
    logged, and the gate's loop goes on: `Guard._event` would swallow an
    error and lose the refusal unseen."""
    _, w = os.pipe()
    _, log_w = os.pipe()
    tell = Reporter(log_w, w)

    def broken(_event):
        raise RuntimeError("planted")

    monkeypatch.setattr(guard, "_fit", broken)
    tell(event())
    tell.flush(final=True)
    print("dropped, unlogged:", tell.dropped, tell.unlogged)
    assert (tell.dropped, tell.unlogged) == (1, 1)


def test_a_finished_gate_log_says_each_repeats_final_count():
    """Finding 43: a refusal seen 7 times was last logged as 4; the gate's
    final flush now writes the total. One seen once or twice needs none."""
    _, w = os.pipe()
    log_r, log_w = os.pipe()
    tell = Reporter(log_w, w)
    for _ in range(7):
        tell(event("10.1.1.1:443"))
    for _ in range(2):
        tell(event("10.2.2.2:443"))
    tell.flush(final=True)
    rows = [(row["target"], row.get("seen"), row.get("final")) for row in drain(log_r)]
    assert rows == [("10.1.1.1:443", None, None), ("10.1.1.1:443", 2, None), ("10.1.1.1:443", 4, None),
                    ("10.2.2.2:443", None, None), ("10.2.2.2:443", 2, None), ("10.1.1.1:443", 7, True)]
