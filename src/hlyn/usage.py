# SPDX-License-Identifier: Apache-2.0
"""What a run was limited to, and what it used: rows of its record.

Written by `hlyn run --log FILE` (and `claude`, `opencode`), by the launcher,
which the command can't reach. Each carries `v`, the version of its shape: a
reader that doesn't know a row, or a field, passes over it.

    limits    first: each limit, its value and how it is enforced
    near      a limit passed 80%
    stopped   hlyn stopped the command: which limit, its value, what was seen
    usage     last, before the final seal: how the run ended and what it used

Every figure says how it was got; one that wasn't measured is left out, never
guessed.
"""

from __future__ import annotations

import os
import resource
import sys
import time
from typing import Any

from . import log

VERSION = 1


def limits(rows: list[dict[str, Any]]) -> None:
    """The run's limits: each `{"limit", "value", "by"}`, or with `"off"`, why
    one could not be enforced here."""
    log.emit("limits", v=VERSION, limits=rows)


def near(limit: str, value: Any, seen: Any) -> None:
    """A limit passed 80% of its value."""
    log.emit("near", v=VERSION, limit=limit, value=value, seen=seen)


def stopped(limit: str, value: Any, seen: Any, by: str) -> None:
    """hlyn stopped the command. Never waited for: the reason is on stderr
    before this is tried (`full.py`)."""
    log.emit("stopped", v=VERSION, limit=limit, value=value, seen=seen, by=by)


class Run:
    """One run's `usage` row, gathered as it ends."""

    def __init__(self) -> None:
        self.began = time.monotonic()
        self.status: int | None = None  # the command's wait status, once it has one
        self.spent: resource.struct_rusage | None = None
        self.stopped = False
        self.failed = False  # the command never started
        self.left: dict[str, Any] | None = None  # what the command left running (`cli._left`)
        self.processes: dict[str, Any] | None = None  # --processes: peak and refusals (`cli._capped`)
        self.memory: dict[str, Any] | None = None  # --memory: the whole run's peak (`cli._capped`)
        self.run_cpu: dict[str, Any] | None = None  # --cpu: the whole run's CPU, as it was counted
        self.unlisted: str | None = None  # why `refusals` may be short of what was refused

    def ended(self, status: int, spent: resource.struct_rusage) -> None:
        self.status, self.spent = status, spent

    def row(self, refusals: int, unwritten: int) -> dict[str, Any]:
        row: dict[str, Any] = {"v": VERSION, "status": "hlyn-error", "exit": None, "signal": None,
                               "wall": round(time.monotonic() - self.began, 3)}
        if self.status is not None:
            code = os.waitstatus_to_exitcode(self.status)
            row["status"] = "stopped" if self.stopped else "hlyn-error" if self.failed else "exited"
            row["exit" if code >= 0 else "signal"] = abs(code)
        if self.spent is not None:
            # hlyn's part, measured: 0.02 s and up to 23 MB, with its gate on macOS 0.15 s and 21 MB.
            method = "the command and the programs it waited for, hlyn's start and gate included"
            peak = self.spent.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
            row["cpu"] = {"value": round(self.spent.ru_utime + self.spent.ru_stime, 3), "method": method}
            row["memory_peak"] = {"value": peak, "method": "the largest single process of them"}
        if self.memory is not None:  # the run's cgroup knows the whole tree's
            row["memory_peak"] = self.memory
        if self.run_cpu is not None:
            row["cpu"] = self.run_cpu
        if self.left is not None:
            row["left_running"] = self.left
        if self.processes is not None:
            method = "the run's cgroup: pids.peak, and pids.events for those refused"
            row["processes_peak"] = {"method": method, **self.processes}  # its own method where it has one
        row["refusals"], row["unwritten"] = refusals, unwritten
        if self.unlisted:
            row["refusals_incomplete"] = self.unlisted
        return row

    def write(self, refusals: int, unlogged: int) -> None:
        """The row, with what isn't in the log so far: this process's, and the
        `unlogged` its helpers counted."""
        log.emit("usage", **self.row(refusals, log.unwritten() + unlogged))
