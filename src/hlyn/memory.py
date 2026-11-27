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

import ctypes
import os
import sys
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
    """Without a cgroup: the run's memory, watched (Linux HL-17.33, T9;
    macOS HL-17.34, T10).

    macOS: each process's `phys_footprint` (`proc_pid_rusage`), added up,
    as the bound. It counts pages shared after a fork once only while the
    children leave them alone (9 processes sharing 200 MB: 238 MB); once
    they read them it counts them in each (1838 MB, measured 2026-11-27: T10
    held only for the first case). So past the cap it is confirmed, as
    Linux's RSS is with PSS, by each process's proportional share from its
    regions (`proc_pidinfo` PROC_PIDREGIONINFO: private pages, plus shared
    ones divided by the object's sharers; same user, no task port): 249 MB
    for the same run, about 5 ms a process. Pages compressed or swapped out
    are counted too, divided the same way: a Mac short of memory pages a
    1 GB runaway out within a second (resident 14 MB, paged out 1031 MB,
    measured 2026-11-28 on 8 GB), and counting resident pages alone let it
    run on under a 512 MB cap (HL-101).

    Linux:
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
        """How the last figure was had, for the record: RSS, PSS or footprint."""
        return self.how.upper() if self.how in ("rss", "pss") else self.how

    def __call__(self) -> int | None:
        found = self.scan()
        if isinstance(found, str):
            raise OSError(found)
        self.last = list(found)
        if sys.platform == "darwin":
            bound = sum(_footprint(pid) for pid, _ in self.last)
            if bound <= self.cap:
                self.how = "footprint"
                return bound
            self.how = "proportional"
            return sum(_proportional(pid) for pid, _ in self.last)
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


def _footprint(pid: int) -> int:
    """macOS: a process's phys_footprint, in bytes (0 if gone)."""
    from .idle import _RusageInfoV0

    if not _rusage:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        lib.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
        _rusage.append(lib)
    info = _RusageInfoV0()
    if _rusage[0].proc_pid_rusage(pid, 0, ctypes.byref(info)) != 0:  # RUSAGE_INFO_V0
        return 0
    return int(info.rest[3])  # pageins, wired, resident, then phys_footprint


_rusage: list[Any] = []


class _RegionInfo(ctypes.Structure):
    """<sys/proc_info.h> `struct proc_regioninfo`."""

    _fields_ = [(name, ctypes.c_uint32) for name in (
        "protection", "max_protection", "inheritance", "flags")] + [
        ("offset", ctypes.c_uint64)] + [(name, ctypes.c_uint32) for name in (
            "behavior", "user_wired_count", "user_tag", "pages_resident", "pages_shared_now_private",
            "pages_swapped_out", "pages_dirtied", "ref_count", "shadow_depth", "share_mode",
            "private_pages_resident", "shared_pages_resident", "obj_id", "depth")] + [
        ("address", ctypes.c_uint64), ("size", ctypes.c_uint64)]


_PROC_PIDREGIONINFO = 7
_libproc: list[Any] = []


def _proportional(pid: int) -> int:
    """macOS: a process's proportional share of its memory, in bytes: each
    region's private resident pages, plus its shared resident pages and its
    pages compressed or swapped out, both divided by how many map the object
    (0 if gone)."""
    if not _libproc:
        _libproc.append(ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True))
    info, address, pages = _RegionInfo(), 0, 0.0
    while _libproc[0].proc_pidinfo(pid, _PROC_PIDREGIONINFO, ctypes.c_uint64(address), ctypes.byref(info),
                                   ctypes.sizeof(info)) == ctypes.sizeof(info):
        sharers = max(info.ref_count, 1)
        pages += info.private_pages_resident + (info.shared_pages_resident + info.pages_swapped_out) / sharers
        address = info.address + info.size
    return int(pages * os.sysconf("SC_PAGE_SIZE"))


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


def lock() -> str:
    """Lock hlyn's pages in memory before a watched memory limit runs, so
    the watcher isn't paged out when memory is short (T20, systemd-oomd and
    earlyoom do the same). `mlockall(MCL_CURRENT)` only: MCL_FUTURE would make
    later allocations fail past the limit. "" when locked, else why not
    (said in the limits row). Measured 2026-11-27: macOS has no mlockall
    (ENOSYS); Linux in Docker locks (memlock unlimited, ~17.5 MB); a
    desktop's 8 MB RLIMIT_MEMLOCK is below what hlyn holds."""
    if sys.platform != "linux":
        return "macOS has no mlockall"
    import ctypes.util
    import resource

    libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
    if libc.mlockall(1) == 0:  # MCL_CURRENT
        return ""
    err = ctypes.get_errno()
    soft = resource.getrlimit(resource.RLIMIT_MEMLOCK)[0]
    room = "unlimited" if soft == resource.RLIM_INFINITY else f"{soft >> 20} MB"
    return f"{os.strerror(err)} (RLIMIT_MEMLOCK is {room}; hlyn holds about {_resident_mb()} MB)"


def _resident_mb() -> int:
    try:
        with open("/proc/self/statm", encoding="ascii") as fh:
            return int(fh.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") >> 20
    except (OSError, ValueError, IndexError):
        return 0
