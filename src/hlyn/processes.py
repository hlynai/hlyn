# SPDX-License-Identifier: Apache-2.0
"""macOS: --processes watched, with an approximate kernel backstop (HL-17.29,
DESIGN-resource-limits.md, T22).

macOS has no cgroup and no count of its own per run: `RLIMIT_NPROC` counts
every process of the user (FINDINGS "Dead end (macOS): RLIMIT_NPROC per
run"). So two parts:

- **watched** (`Count`): every EVERY seconds hlyn counts the run's processes
  (the canary's scan, as --idle does) and stops the run when they are more
  than N. This is the limit.
- **the backstop** (`backstop`): in the command, just before exec, the cap is
  set to the user's processes then, the command among them, plus N - 1. It
  keeps a fork bomb from filling the user's room between two counts. It is
  approximate: the kernel's own count runs below what is listed (4-5 fewer
  measured 2026-11-27 with 220 of the user's processes, about 18 with 387),
  so the run gets a few more before the kernel refuses, and the watcher
  stops it; and it is shared: the user's other processes started meanwhile
  use its room (the run gets fewer: fails closed), those that end give it
  more. It binds only the command and what it starts, never the user's
  other programs.
"""

from __future__ import annotations

import ctypes
import os
import resource
import time
from collections.abc import Callable, Iterable
from typing import Any

EVERY = 1.0  # seconds between counts, as --idle's (a scan of every process costs hlyn some CPU)
_PROC_RUID_ONLY = 5  # proc_listpids: by real uid, which the kernel counts by (measured closer than uid)


def mine() -> int | None:
    """How many processes the user has now, by real uid (libproc), or None
    when they can't be listed."""
    try:
        lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    except OSError:
        return None
    size = lib.proc_listpids(_PROC_RUID_ONLY, os.getuid(), None, 0)
    if size <= 0:
        return None
    room = (ctypes.c_int * (size // ctypes.sizeof(ctypes.c_int) + 256))()  # room for some started meanwhile
    got = lib.proc_listpids(_PROC_RUID_ONLY, os.getuid(), room, ctypes.sizeof(room))
    if got <= 0:
        return None
    return sum(1 for pid in room[:got // ctypes.sizeof(ctypes.c_int)] if pid)


def plan(processes: int) -> tuple[int | None, str]:
    """The kernel's cap for N of the run's, worked out by the launcher before
    the command starts: the user's processes now plus N (the command about
    to start among them), no higher than the hard limit. (cap, "") or (None,
    why there is none): then only the watcher holds the limit, and the
    limits row says so (HL-17.55: it had claimed a backstop it couldn't
    know was set)."""
    have = mine()
    if have is None:
        return None, "the user's processes couldn't be listed"
    hard = resource.getrlimit(resource.RLIMIT_NPROC)[1]
    cap = have + processes
    if hard != resource.RLIM_INFINITY:
        cap = min(cap, hard)
    return cap, ""


def backstop(cap: int) -> None:
    """Set the cap `plan` worked out, from inside the command, as the hard
    limit too: with the soft one alone the command raised it back (282 to
    1333, measured 2026-11-28, HL-17.49)."""
    resource.setrlimit(resource.RLIMIT_NPROC, (cap, cap))


class Count:
    """The run's processes, counted every EVERY seconds: the most seen at
    once, and whether they passed the limit."""

    def __init__(self, limit: int, clock: Callable[[], float] = time.monotonic) -> None:
        self.limit = limit
        self.clock = clock
        self.next = clock()
        self.peak = 0
        self.why = ""  # why the run's processes couldn't be counted, the last time they couldn't

    def check(self, scan: Callable[[], Iterable[Any] | str]) -> int | None:
        """Count the run (`scan`: its processes, or why they can't be told)
        if a count is due; how many there are when that is more than the
        limit, else None."""
        now = self.clock()
        if now < self.next:
            return None
        self.next = now + EVERY
        found = scan()
        if isinstance(found, str):  # can't tell: the backstop still holds, and the record says why
            self.why = found
            return None
        count = len(list(found))
        self.peak = max(self.peak, count)
        return count if count > self.limit else None
