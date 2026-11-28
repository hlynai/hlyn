# SPDX-License-Identifier: Apache-2.0
"""--cpu TIME: the CPU the whole run has used, every process of it together
(HL-17.37, DESIGN-resource-limits.md P5).

Read where the run has a cgroup of its own from `run/cpu.stat`
(`usage_usec`, the kernel's own count of every task that was ever in it).
Without one, added up by hlyn: each live process of the run, its own time
and that of the children it reaped, plus what hlyn itself reaped once the
command had started (on Linux the launcher takes in what the command
leaves); hlyn's own helpers before it (the macOS canary's self-test) are
left out, their count taken just before the command's fork. Linux:
`/proc/PID/stat` utime, stime, cutime, cstime. macOS: `proc_pid_rusage`
v2 user, system and the children's, in mach time units (125/3 ns on Apple
silicon). A process that exits unreaped by the run or
hlyn (macOS: an orphan launchd reaps) takes its time with it: the count
is then low, and the limit late, never early.
"""

from __future__ import annotations

import ctypes
import os
import resource
import sys
from typing import Any


class _RusageV2(ctypes.Structure):
    """<sys/resource.h> `struct rusage_info_v2`, then room for any later flavor
    asked for by mistake (as `idle._RusageInfoV0`): written into, never past."""

    _fields_ = [("uuid", ctypes.c_uint8 * 16), *((name, ctypes.c_uint64) for name in (
        "user", "system", "pkg_idle_wkups", "interrupt_wkups", "pageins", "wired_size", "resident_size",
        "phys_footprint", "proc_start_abstime", "proc_exit_abstime", "child_user", "child_system",
        "child_pkg_idle_wkups", "child_interrupt_wkups", "child_pageins", "child_elapsed_abstime",
        "diskio_bytesread", "diskio_byteswritten")), ("room", ctypes.c_uint8 * 1024)]


class _Timebase(ctypes.Structure):
    _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]


_mac: list[Any] = []  # libSystem and seconds per mach time unit, once


def _mach() -> tuple[Any, float]:
    if not _mac:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        lib.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
        base = _Timebase()
        lib.mach_timebase_info(ctypes.byref(base))
        _mac.extend([lib, base.numer / base.denom / 1e9])
    return _mac[0], _mac[1]


def _process(pid: int) -> float:
    """A live process's CPU seconds and its reaped children's (0 if gone)."""
    if sys.platform == "darwin":
        lib, unit = _mach()
        info = _RusageV2()
        if lib.proc_pid_rusage(pid, 2, ctypes.byref(info)) != 0:  # RUSAGE_INFO_V2
            return 0.0
        return (info.user + info.system + info.child_user + info.child_system) * unit
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii") as fh:
            fields = fh.read().rsplit(")", 1)[1].split()
    except OSError:
        return 0.0
    return sum(int(fields[i]) for i in (11, 12, 13, 14)) / os.sysconf("SC_CLK_TCK")  # fields 14-17


class Use:
    """The run's CPU seconds so far. `scan` lists its live processes (pid,
    who); `group`, when given, is the run's cgroup, whose count is used."""

    def __init__(self, scan: Any, group: Any = None, before: float = 0.0) -> None:
        self.scan = scan
        self.group = group
        self.before = before  # what hlyn had reaped before the command's fork (`children`)
        self.how = ""  # how the last count was had, for the record: set by each read
        self.why = ""  # why a count couldn't be made, the last time it couldn't (said in the record)

    def __call__(self) -> float | None:
        if self.group is not None:
            for line in self.group.read("cpu.stat").splitlines():
                name, _, value = line.partition(" ")
                if name == "usage_usec" and value.strip().isdigit():
                    self.how = "cgroup cpu.stat (the whole run)"
                    return int(value) / 1e6
            return None
        self.how = "added up by hlyn: the run's processes and what they and hlyn reaped"
        found = self.scan()
        if isinstance(found, str):  # can't tell the run's processes now: said, not passed over
            self.why = found
            return None
        return sum(_process(pid) for pid, _ in found) + self.reaped()

    def reaped(self) -> float:
        """The CPU of every process hlyn has reaped since the command's fork,
        and of what they reaped: once the command is reaped, its whole tree's
        that ended (`cli._wait`)."""
        return children() - self.before


def children() -> float:
    """The CPU of every process this one has reaped, and of what they reaped
    (RUSAGE_CHILDREN, user and system): it only grows."""
    got = resource.getrusage(resource.RUSAGE_CHILDREN)
    return got.ru_utime + got.ru_stime
