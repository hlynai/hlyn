# SPDX-License-Identifier: Apache-2.0
"""Linux: --memory in the run's own cgroup (HL-17.31, DESIGN-resource-limits.md
P4).

Three of `run/`'s files, written before the command joins it:
- `memory.swap.max` 0 first: without it a run fits under `memory.max` by
  swapping (FINDINGS "Trap: swap": 32M cap, 100 MB allocated, exit 0);
- `memory.oom.group` 1: when the kernel kills for the cap, it kills every
  process of the run together, not the largest alone, so nothing is left
  half-working;
- `memory.max`: the cap.

hlyn is outside `run/` (`hlyn/`, T4), so it lives to say what happened:
after the run, `memory.events` says whether the kernel killed for the cap,
and `memory.peak` how much the run held at most (the whole tree).
"""

from __future__ import annotations

import os
from typing import Any


def swapping() -> bool:
    """Whether the machine has swap in use (a device or file listed in
    /proc/swaps); unreadable is taken as yes."""
    try:
        with open("/proc/swaps", encoding="ascii") as fh:
            return len(fh.read().splitlines()) > 1
    except OSError:
        return True


def set_cap(group: Any, size: int) -> str | None:
    """Write the cap on `run/`: swap off, the whole run killed together, then
    the cap. Why it can't hold, or None. Swap that can't be turned off is
    refused only where there is swap to fit into."""
    try:
        group.limit("memory.swap.max", "0")
    except OSError as exc:
        if swapping():
            return (f"swap couldn't be turned off for the run ({exc.strerror or exc}), and it could stay "
                    f"under the cap by swapping")
    try:
        group.limit("memory.oom.group", "1")
        group.limit("memory.max", str(size))
    except OSError as exc:
        return f"the cap couldn't be written in {group.run}: {exc.strerror or exc}"
    return None


def ended(group: Any) -> tuple[bool, int | None]:
    """After the run: whether the kernel killed it for the cap
    (`memory.events` oom_kill or oom_group_kill), and the most it held at
    once (`memory.peak`, None if unreadable)."""
    events = {}
    for line in group.read("memory.events").splitlines():
        words = line.split()
        if len(words) == 2 and words[1].isdigit():
            events[words[0]] = int(words[1])
    killed = events.get("oom_kill", 0) > 0 or events.get("oom_group_kill", 0) > 0
    peak = group.read("memory.peak").strip()
    return killed, int(peak) if peak.isdigit() else None


class Use:
    """Linux without a cgroup: the run's memory, watched (HL-17.33, T9).

    The sum of the run's resident sizes (`/proc/PID/statm`, cheap) is an
    upper bound: pages shared after a fork count once per process (9
    processes sharing 200 MB: 1,891 MB by RSS, 214 MB by PSS, measured). So
    only once the sum passes the cap is it confirmed with each process's
    proportional share (`smaps_rollup` Pss, about 3x the cost), and that is
    the figure. `scan` lists the run's processes (pid, start time); the last
    list is kept, for the stop to freeze them the moment the cap is passed."""

    def __init__(self, scan: Any, cap: int) -> None:
        self.scan = scan
        self.cap = cap
        self.last: list[tuple[int, int]] = []
        self.how = "rss"  # what the last figure was: "rss" (under the cap) or "pss" (confirmed)

    def said(self) -> str:
        """How the last figure was had, for the record: RSS or PSS."""
        return self.how.upper()

    def __call__(self) -> int | None:
        found = self.scan()
        if isinstance(found, str):
            raise OSError(found)
        self.last = list(found)
        page = os.sysconf("SC_PAGE_SIZE")
        resident = sum(_field(f"/proc/{pid}/statm", 1) * page for pid, _ in self.last)
        if resident <= self.cap:
            self.how = "rss"
            return resident
        self.how = "pss"
        return sum(_pss(pid) for pid, _ in self.last)


def _field(path: str, index: int) -> int:
    """A number from a /proc file of numbers; 0 for a process gone meanwhile."""
    try:
        with open(path, encoding="ascii") as fh:
            return int(fh.read().split()[index])
    except (OSError, IndexError, ValueError):
        return 0


def _pss(pid: int) -> int:
    """A process's proportional share of its memory, in bytes (0 if gone)."""
    try:
        with open(f"/proc/{pid}/smaps_rollup", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("Pss:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError):
        return 0
    return 0
