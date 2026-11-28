# SPDX-License-Identifier: Apache-2.0
"""`--idle`: a run in which nothing has happened for a while is stopped
(HL-17.23, T14).

Idle means nothing in the run changed: no process of it started or ended, and
none used the CPU, for the whole time given. Each check compares a picture of
the run, its processes and the CPU time each has used, with the last one; any
difference at all is activity, with no threshold.

A program waiting for the network or for a key does nothing until a byte or
a keystroke comes, and then runs to read it: that shows as CPU time, so both
count as activity without a count of their own (network bytes are not counted
yet: HL-17.42). That needs CPU time to the nanosecond, not in clock ticks: a
read of 50 microseconds once a second is 0 ticks for minutes, and would be
taken for idle. Linux: each thread's `schedstat` (nanoseconds on the CPU);
macOS: `proc_pid_rusage`. A program that keeps a timer running is never idle;
`--time` bounds it.

A run hlyn can't look at (a failed scan) is taken as active: a stop of a busy
run would be worse than a late one.
"""

from __future__ import annotations

import contextlib
import ctypes
import os
import sys
import time
from collections.abc import Callable, Hashable, Iterable
from typing import Any

EVERY = 1.0  # seconds between checks: a scan costs hlyn some CPU, idle limits are minutes


def cpu(pid: int) -> tuple[int, ...] | None:
    """What `pid` has used of the CPU, to compare with an earlier reading
    (no unit to rely on), or None once it is gone."""
    return _linux(pid) if sys.platform == "linux" else _mac(pid)


def _linux(pid: int) -> tuple[int, ...] | None:
    """Every thread's nanoseconds on the CPU (`schedstat`), and the clock ticks
    of its children that have exited and were waited for (`stat`'s cutime and
    cstime: a child that ran and ended between two checks). Without
    `schedstat` (a kernel without CONFIG_SCHED_INFO), the process's own ticks."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            rest = fh.read().rsplit(b")", 1)[1].split()
    except (OSError, IndexError):
        return None
    reaped = int(rest[13]) + int(rest[14])  # fields 16 and 17, counted from the state (3)
    ran, threads = 0, 0
    with contextlib.suppress(OSError):
        for tid in os.listdir(f"/proc/{pid}/task"):
            with contextlib.suppress(OSError, ValueError, IndexError), \
                    open(f"/proc/{pid}/task/{tid}/schedstat", "rb") as fh:
                ran += int(fh.read().split()[0])
                threads += 1
    if not threads:
        return (int(rest[11]) + int(rest[12]), reaped)  # utime and stime, fields 14 and 15
    return (ran, threads, reaped)


class _RusageInfoV0(ctypes.Structure):
    """<sys/resource.h> `struct rusage_info_v0`: the fields read, then the rest,
    then ROOM: a later flavor asked for by mistake (each starts with the one
    before) writes into it, not past the buffer (mutation, 2026-11-28: 0 to 1
    changed no figure, and the kernel would have written beyond)."""

    _fields_ = [("uuid", ctypes.c_uint8 * 16), ("user", ctypes.c_uint64), ("system", ctypes.c_uint64),
                ("idle_wakeups", ctypes.c_uint64), ("interrupt_wakeups", ctypes.c_uint64),
                ("rest", ctypes.c_uint64 * 6), ("room", ctypes.c_uint8 * 1024)]


_lib: list[Any] = []


def _mac(pid: int) -> tuple[int, ...] | None:
    """User and system time (`proc_pid_rusage`, mach time units) and wakeups."""
    if not _lib:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        lib.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
        _lib.append(lib)
    info = _RusageInfoV0()
    if _lib[0].proc_pid_rusage(pid, 0, ctypes.byref(info)) != 0:  # RUSAGE_INFO_V0
        return None
    return (info.user + info.system, info.idle_wakeups + info.interrupt_wakeups)


class Idle:
    """How long nothing in the run has changed, checked every EVERY seconds."""

    def __init__(self, limit: int, clock: Callable[[], float] = time.monotonic,
                 read: Callable[[int], Hashable] = cpu) -> None:
        self.limit = limit
        self.clock = clock
        self.read = read
        self.since = clock()  # when the run last changed
        self.next = self.since
        self.last: frozenset[Any] | None = None

    def check(self, scan: Callable[[], Iterable[tuple[int, Hashable]] | str]) -> float | None:
        """Look at the run (`scan`: its processes, each with who it is) if a
        check is due; the seconds it has been idle once that reaches the
        limit, else None."""
        now = self.clock()
        if now < self.next:
            return None
        self.next = now + EVERY
        found = scan()
        if isinstance(found, str):  # can't tell: taken as active
            self.since = now
            return None
        picture = frozenset((key, self.read(key[0])) for key in found)
        if picture != self.last:
            self.last, self.since = picture, now
            return None
        return now - self.since if now - self.since >= self.limit else None
