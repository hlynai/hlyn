# SPDX-License-Identifier: Apache-2.0
"""macOS --processes' count and backstop, as units (HL-17.29, HL-17.55):
the rules the mutation sweep found untested (2026-11-28). The end-to-end
runs are in test_processes_mac.py."""

from __future__ import annotations

import resource

from hlyn import processes


def test_the_backstop_is_never_above_the_hard_limit(monkeypatch):
    """The user's processes plus N, capped by the hard limit (setrlimit
    refuses more than it); below it, the sum itself. A twin each side."""
    monkeypatch.setattr(processes, "mine", lambda: 300)
    monkeypatch.setattr(processes.resource, "getrlimit", lambda which: (1000, 320))
    capped = processes.plan(50)
    monkeypatch.setattr(processes.resource, "getrlimit", lambda which: (1000, 2000))
    under = processes.plan(50)
    monkeypatch.setattr(processes.resource, "getrlimit", lambda which: (1000, resource.RLIM_INFINITY))
    endless = processes.plan(50)
    print({"hard 320": capped, "hard 2000": under, "no hard limit": endless})
    assert capped == (320, "") and under == (350, "") and endless == (350, "")


class _Clock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


def test_the_run_is_counted_once_a_second_and_stopped_past_n_not_at_it():
    """Count.check: a scan only once EVERY has passed; the run is past its
    limit only above N; the peak is the most seen."""
    clock, scans = _Clock(), []
    count = processes.Count(3, clock)

    def scan(n: int):
        def listed():
            scans.append(n)
            return [(pid, None) for pid in range(n)]
        return listed

    first = count.check(scan(3))        # due at once: 3, at the limit, not past it
    clock.now += 0.5
    early = count.check(scan(9))        # not due yet: not scanned
    clock.now += 0.6
    past = count.check(scan(4))         # due: 4, past 3
    print({"first": first, "early": early, "past": past, "scans": scans, "peak": count.peak})
    assert (first, early, past) == (None, None, 4)
    assert scans == [3, 4] and count.peak == 4


def test_a_run_never_counted_has_no_peak():
    """Every scan refused: nothing seen, so the peak stays 0 and the reason
    is kept (the record says "at times not counted")."""
    count = processes.Count(3, _Clock())
    got = count.check(lambda: "can't tell the run's processes: a test")
    print({"got": got, "peak": count.peak, "why": count.why})
    assert got is None and count.peak == 0 and count.why == "can't tell the run's processes: a test"
