# SPDX-License-Identifier: Apache-2.0
"""Linux: the processes of a run, found from the launcher down.

A program the command starts can leave it: `setsid` and a double fork, and its
parent is pid 1, outside anything hlyn could look at (measured: it outlives
`hlyn run`). Marked a child subreaper (`subreaper`), hlyn's launcher takes such
orphans in instead, so every process of the run stays one of its descendants
(tier S, DESIGN-resource-limits.md §4b, §5).

The run's processes are the launcher's descendants, less hlyn's own helpers
(T37): the gate, the successor it leaves for programs that outlive the command
(it says so: `Helpers.hear`), and, with the command's own /proc (`procns`),
the process outside the namespace and pid 1 inside it. A helper is known by
its pid **and** its start time, since a pid is reused. The proxy is pid 1's
child before the launcher becomes a subreaper (`route.start` waits for it to
detach), so it is never among them.

The orphans the launcher takes in are its children: `reap` waits for those
that have exited, each by its pid, never the gate, whose status is the
command's.
"""

from __future__ import annotations

import contextlib
import ctypes
import ctypes.util
import os
from collections.abc import Iterable, Iterator

_PR_SET_CHILD_SUBREAPER = 36
_PR_GET_CHILD_SUBREAPER = 37

# Whether /proc/PID/task/TID/children exists here (CONFIG_PROC_CHILDREN), found
# the first time it is needed; without it, every process's parent is read.
_listed: bool | None = None


def subreaper(on: bool = True) -> str | None:
    """Make this process a child subreaper, or (`on` False) no longer one:
    orphans of its descendants come to it. None when that holds (checked by
    asking the kernel back), else why not."""
    try:
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        if libc.prctl(_PR_SET_CHILD_SUBREAPER, int(on), 0, 0, 0) != 0:
            return f"the kernel refused to make hlyn a subreaper: {os.strerror(ctypes.get_errno())}"
        state = ctypes.c_int(-1)
        if libc.prctl(_PR_GET_CHILD_SUBREAPER, ctypes.byref(state), 0, 0, 0) != 0 or state.value != int(on):
            return "the kernel didn't keep hlyn a subreaper"
    except (OSError, AttributeError) as exc:
        return f"hlyn couldn't become a subreaper: {exc}"
    return None


def stat(pid: int) -> tuple[int, str, int] | None:
    """A process's parent, state letter and start time (clock ticks after
    boot), or None once it is gone. The name, which the process sets, can hold
    any bytes, so fields are counted from the last ')'."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            text = fh.read()
    except OSError:
        return None
    rest = text[text.rindex(b")") + 2:].split()
    return int(rest[1]), rest[0].decode("ascii", "replace"), int(rest[19])


def children(pid: int) -> list[int]:
    """`pid`'s children, from every one of its threads (an orphan comes to
    whichever thread the kernel picks)."""
    global _listed
    if _listed is None:
        _listed = os.path.exists(f"/proc/{os.getpid()}/task/{os.getpid()}/children")
    if not _listed:
        return [kid for kid, parent in _parents() if parent == pid]
    found: list[int] = []
    with contextlib.suppress(OSError):
        for tid in os.listdir(f"/proc/{pid}/task"):
            with contextlib.suppress(OSError), open(f"/proc/{pid}/task/{tid}/children", "rb") as fh:
                found.extend(int(word) for word in fh.read().split())
    return found


def _parents() -> Iterator[tuple[int, int]]:
    for name in os.listdir("/proc"):
        if name.isdigit():
            got = stat(int(name))
            if got is not None:
                yield int(name), got[0]


def _inner(pid: int) -> list[str]:
    """The process's pid in each pid namespace it is in, outermost first (NSpid)."""
    with contextlib.suppress(OSError), open(f"/proc/{pid}/status", "rb") as fh:
        for line in fh:
            if line.startswith(b"NSpid:"):
                return line.decode("ascii", "replace").split()[1:]
    return []


class Helpers:
    """hlyn's own processes among the launcher's descendants, each by pid and
    start time."""

    def __init__(self) -> None:
        self.known: set[tuple[int, int]] = set()
        self.outer: set[tuple[int, int]] = set()  # outside a namespace whose pid 1 is ours too

    def add(self, pid: int, outer: bool = False) -> None:
        """A helper this process started, while it lives (`outer`: its child
        that is pid 1 of a pid namespace is one too)."""
        got = stat(pid)
        if got is not None:
            (self.outer if outer else self.known).add((pid, got[2]))

    def hear(self, event: dict[str, object]) -> None:
        """The gate's word that it left a successor: `{"kind": "successor",
        "pid", "start"}`. Only hlyn's processes hold the pipe it comes on."""
        pid, start = event.get("pid"), event.get("start")
        if isinstance(pid, int) and isinstance(start, int):
            self.known.add((pid, start))

    def mine(self, pid: int, start: int, parent: tuple[int, int] | None) -> bool:
        if (pid, start) in self.known or (pid, start) in self.outer:
            return True
        inner = _inner(pid)
        return parent in self.outer and len(inner) > 1 and inner[-1] == "1"


def members(root: int, helpers: Helpers) -> list[tuple[int, int]]:
    """The run's live processes under `root` (pid, start time): its
    descendants, through hlyn's helpers but not counting them, and none that
    has already exited. Not a frozen picture: one that forks meanwhile may
    be missed, which the stop procedure's repeated scans are for (§5)."""
    found: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()
    todo: list[tuple[int, tuple[int, int] | None]] = [(kid, None) for kid in children(root)]
    while todo:
        pid, parent = todo.pop()
        got = stat(pid)
        if got is None or (pid, got[2]) in seen:
            continue
        seen.add((pid, got[2]))
        if got[1] not in ("Z", "X") and not helpers.mine(pid, got[2], parent):
            found.append((pid, got[2]))
        todo.extend((kid, (pid, got[2])) for kid in children(pid))
    return found


def names(found: Iterable[tuple[int, int]], most: int = 5) -> list[str]:
    """The programs' names, for the record: the first `most`. A process
    names itself, so any bytes are kept as text."""
    said = []
    for pid, _ in list(found)[:most]:
        with contextlib.suppress(OSError), open(f"/proc/{pid}/comm", "rb") as fh:
            said.append(fh.read(64).strip().decode("utf-8", "backslashreplace")[:32])
    return said


def reap(skip: int) -> int:
    """Wait for this process's children that have exited, but `skip` (the
    gate or the command, whose status the launcher takes itself). How many.
    Each is waited for by its pid: nothing else's status is taken, and the
    launcher starts no child of its own after the fork (checked 2026-11-26)."""
    count = 0
    for kid in children(os.getpid()):
        got = stat(kid)
        if kid != skip and got is not None and got[1] == "Z":
            with contextlib.suppress(ChildProcessError):
                if os.waitpid(kid, os.WNOHANG)[0]:
                    count += 1
    return count
