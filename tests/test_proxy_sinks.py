# SPDX-License-Identifier: Apache-2.0
"""Where the proxy's refusals go (`proxy.Sinks`): each one reaches the run's
log and the report, or is counted where the person will see it; a run's log
is finished, with every record and each repeat's total, before it is sealed.

From the review of 2026-11-18 (ares part 1, findings 12, 13, 14, 15, 20, 25,
43). Each test prints what the log and the report pipe received.
"""

from __future__ import annotations

import errno
import json
import os
import time

from hlyn import cli, proxy
from hlyn.policy import Policy
from hlyn.report import Report


def event(target="evil.example:443", port=8080, **more):
    return {"kind": "net", "target": target, "allow": f"--net {target.split(':')[0]}", "why": "not-listed",
            "port": port, **more}


def lines(fd) -> list[dict]:
    os.set_blocking(fd, False)
    data = b""
    try:
        while chunk := os.read(fd, 65536):
            data += chunk
    except BlockingIOError:
        pass
    out = [json.loads(line) for line in data.split(b"\n") if line]
    print("received:", out)
    return out


def test_a_finished_log_has_every_record_and_each_repeats_final_count():
    """Finding 43: a refusal seen 7 times was last written as 4, and nothing
    ever said 7. Finding 12: records still queued when the proxy finished were
    lost with its daemon thread."""
    r, w = os.pipe()
    sinks = proxy.Sinks(log=w)
    sinks.start()
    for _ in range(7):
        sinks(event())
    sinks(event("other.example:443"))
    sinks.finish()
    got = lines(r)
    seen = [(row["target"], row.get("seen"), row.get("final")) for row in got]
    evil = "evil.example:443"
    assert seen == [(evil, None, None), (evil, 2, None), (evil, 4, None),
                    ("other.example:443", None, None), (evil, 7, True)]


def test_a_runs_log_is_finished_closed_and_forgotten_before_its_close_is_answered():
    """Finding 12: `remove` returns what is set once the run's log has every
    record; the descriptor is closed after that, and finding 14: the run's
    repeat tally is freed."""
    r, w = os.pipe()
    sinks = proxy.Sinks()
    sinks.start()
    sinks.add(9000, w)
    for _ in range(3):
        sinks(event(port=9000))
    done = sinks.remove(9000)
    assert done is not None and done.wait(5)
    got = lines(r)
    assert [row.get("seen") for row in got] == [None, 2, 3] and got[-1]["final"] is True
    assert w not in sinks.seen
    os.set_blocking(r, False)
    assert os.read(r, 10) == b""  # the run's write end was closed: end of file
    sinks.finish()  # the writer ends, as at the proxy's exit: no thread outlives the test


def test_finishing_a_run_never_waits_on_a_stalled_log():
    """Finding 20: `remove` made a blocking put on the event loop's thread,
    so a run whose log stalled (a pipe nobody reads) could hang the proxy for
    every run. Records past the queue are counted for that log."""
    r, w = os.pipe()
    os.set_blocking(w, False)
    sinks = proxy.Sinks()
    sinks.STALL = 0.2
    sinks.start()
    sinks.add(9000, w)
    for n in range(sinks.QUEUE + 200):
        sinks(event(f"h{n}.example:443", port=9000))
    began = time.monotonic()
    done = sinks.remove(9000)
    took = time.monotonic() - began
    print(f"remove took {took * 1000:.1f} ms; queued past the limit: {sinks.dropped}")
    # timed: the bug was a blocking put on a full queue: remove waited for ever
    assert took < 2 and done is not None
    os.close(r)  # the stalled log's reader goes: the writer gives up its records and ends
    sinks.finish()


def failing(monkeypatch, fd, after: int):
    """os.write on `fd` writes `after` bytes of the first call, then fails."""
    real = os.write
    calls = {"n": 0}

    def fake(target, data):
        if target == fd:
            calls["n"] += 1
            if calls["n"] == 1:
                return real(target, bytes(data[:after]))
            if calls["n"] == 2:
                raise OSError(errno.ENOSPC, "No space left on device")
        return real(target, data)

    monkeypatch.setattr(proxy.os, "write", fake)


def test_a_line_cut_short_is_ended_counted_and_the_next_one_still_parses(monkeypatch):
    """Finding 25: a write error mid-line left half a record, and the next
    record was appended to it; nothing counted the loss."""
    r, w = os.pipe()
    failing(monkeypatch, w, after=20)
    sinks = proxy.Sinks(log=w)
    sinks.start()
    sinks(event("one.example:443"))
    sinks(event("two.example:443"))
    sinks.finish()
    os.set_blocking(r, False)
    raw = os.read(r, 65536).split(b"\n")
    print(raw)
    assert len(raw[0]) == 20  # the cut line, ended by its own newline
    rows = [json.loads(line) for line in raw[1:] if line]
    assert rows[0] == {"kind": "dropped", "count": 1, "by": "hlyn-proxy"}
    assert rows[1]["target"] == "two.example:443"


def test_a_long_event_keeps_its_flag():
    """Finding 13: past 512 bytes the event lost its `allow` flag."""
    long = "a" * 60 + "." + "b" * 60 + "." + "c" * 60 + ".example"
    line = proxy._fit_event(event(f"{long}:443", detail="x" * 600))
    out = json.loads(line)
    print(len(line), out)
    assert len(line) < 512 and out["allow"] == f"--net {long}" and "detail" not in out


def test_refusals_the_report_pipe_had_no_room_for_are_counted_in_the_report(tmp_path):
    """Finding 15: a full events pipe dropped refusals with no count. Now
    each is counted, and the next line that fits says so; `hlyn run` adds
    them to the report's refusals not listed."""
    r, w = os.pipe()
    sinks = proxy.Sinks(events=w)
    os.set_blocking(w, False)
    while True:  # fill the pipe to the last byte
        try:
            os.write(w, b"x" * 4096)
        except BlockingIOError:
            try:
                os.write(w, b"x")
            except BlockingIOError:
                break
    for n in range(5):
        sinks(event(f"h{n}.example:443"))
    assert sinks.lost == 5
    os.set_blocking(r, False)
    while True:
        try:
            if not os.read(r, 65536):
                break
        except BlockingIOError:
            break
    sinks(event("after.example:443"))
    book = Report(Policy(net=["example.com"]), env={}, which=lambda name: None, cwd=str(tmp_path))
    cli._proxied(r, b"", book)
    print("more:", book.more, [e.target for e in book.items()])
    assert book.more == 5 and [e.target for e in book.items()] == ["after.example:443"]


class Way:
    def __init__(self, ends_after: float) -> None:
        self.end = time.monotonic() + ends_after

    def alive(self) -> bool:
        return time.monotonic() < self.end


def test_hlyn_run_waits_for_the_proxy_to_finish_before_sealing():
    """Finding 12: `hlyn run` sealed the log while the proxy could still be
    writing to it. It now waits for the proxy to exit, up to a limit."""
    began = time.monotonic()
    cli._settled(Way(0.3), limit=6.0)
    waited = time.monotonic() - began
    cli._settled(Way(60), limit=0.2)
    bounded = time.monotonic() - began - waited
    print(f"waited {waited:.2f} s for a proxy ending after 0.3 s; {bounded:.2f} s for one that doesn't")
    # timed: not waiting is under 0.3 s; waiting out the 6 s limit, or the 60 s proxy, is past 3 s
    assert 0.3 <= waited < 3 and 0.2 <= bounded < 3
