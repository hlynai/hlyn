# SPDX-License-Identifier: Apache-2.0
"""A run whose record can't be written is stopped.

The record is the evidence of what the command did. A disk that is full for a
moment is waited out (`lines.py`); past `LIMIT` seconds the command would go on
unrecorded, so it is ended: asked first (SIGTERM), then, after `GRACE`, made to
(SIGKILL). Nothing here waits on the record: the reason goes to stderr.

The kill ends every process of the run, those the command detached included
(`tree.stop`, DESIGN-resource-limits §5); where they can't be told apart, the
command and its process group only, and the message says so.
"""

from __future__ import annotations

import contextlib
import os
import signal
import sys
import time
from collections.abc import Callable
from typing import Any

from . import usage
from .idle import Idle
from .processes import Count

LIMIT = 5.0  # seconds a record may wait to be written
GRACE = 10.0  # seconds the command has to end itself
STOPPED = 124  # hlyn's exit code for a run it stopped, as `timeout` has it


class Full:
    """Stops the run when a limit hlyn watches is passed: its record can't be
    written (`path`, here and in the helpers; `keep`, --log-full continue,
    only watches), it ran past `deadline` seconds (--time), or nothing in it
    changed for `idle` seconds (--idle, `idle.Idle`), or it had more than
    `processes` at once (--processes on macOS, `processes.Count`). Each way the
    command and every process of the run are asked to go (SIGTERM), and after
    GRACE seconds ended by the stop procedure (T8)."""

    def __init__(self, path: str | None, keep: bool = False, clock: Callable[[], float] = time.monotonic,
                 deadline: int | None = None, idle: int | None = None, processes: int | None = None) -> None:
        self.path = path
        self.keep = keep
        self.clock = clock
        self.deadline = deadline
        self.idle = None if idle is None else Idle(idle, clock)
        self.processes = None if processes is None else Count(processes, clock)  # macOS (HL-17.29)
        self.began = clock()
        self.told: dict[str, float] = {}  # helper -> when the oldest of its records began to wait
        self.stopped: float | None = None
        self.killed = False
        self.reason = ""  # why it stopped the run, for the report
        self.memory: Any = None  # --memory watched (`watcher.Watcher`), Linux without a cgroup (HL-17.33)
        self.memory_how: Callable[[], str] = lambda: ""  # how its last figure was had
        self.disk: Any = None  # --disk-floor (`watcher.Watcher` over a `disk.Floor`), HL-17.38
        self.floor: Any = None
        self.hung_said = 0  # how many hung filesystems were said
        self.cpu: Any = None  # --cpu (`cpu.Use`), with its limit and the last count
        self.cpu_limit = 0
        self.cpu_used: float | None = None
        self.cpu_at = 0.0

    def watch_memory(self, read: Callable[[], int | None], cap: int, wake: int,
                     how: Callable[[], str]) -> None:
        """Watch the run's memory against `cap` in a thread (`watcher`):
        passing it wakes the launcher's loop (`wake`, its pipe), whose next
        `tick` ends the run at once. `how` says how the figure was had."""
        from .watcher import MEMORY_RATE, Watcher

        def over(_used: int) -> None:
            with contextlib.suppress(OSError):
                os.write(wake, b"m")

        self.memory_how = how
        self.memory = Watcher(read, cap, MEMORY_RATE, over, name="hlyn-memory").start()

    def watch_disk(self, floor: Any, least: int, wake: int) -> None:
        """Watch the run's filesystems (`disk.Floor`) against `least` free
        bytes in a thread: falling below wakes the loop, which ends the run
        at once (an emergency, T8)."""
        from .watcher import DISK_RATE, Watcher

        def over(_used: int) -> None:
            with contextlib.suppress(OSError):
                os.write(wake, b"d")

        self.floor = floor
        self.disk = Watcher(floor, -least, DISK_RATE, over, name="hlyn-disk").start()

    def close(self) -> None:
        """Stop watching (the run is over)."""
        if self.disk is not None:
            self.disk.stop()
            self.floor.close()
        if self.memory is not None:
            self.memory.stop()

    def left(self) -> float:
        """Seconds left of the grace every process of the run was given when
        the stop began (none before it began)."""
        return 0.0 if self.stopped is None else max(0.0, GRACE - (self.clock() - self.stopped))

    def finish(self, end: Callable[[], Any]) -> None:
        """The command has ended after hlyn stopped the run: end what it left
        running too, unless the kill already did. `end` gives them what is
        left of the grace first: they were asked when the command was."""
        if self.stopped is None or self.killed:
            return
        self.killed = True
        ended = end()
        if ended.survivors:
            print(f"hlyn: these could not be ended: {', '.join(ended.survivors)}.", file=sys.stderr)
        if ended.why:
            print(f"hlyn: programs the command left in the background may still run, confined: "
                  f"{ended.why}.", file=sys.stderr)

    def _begin(self, now: float, pid: int, ask: Callable[[], Any] | None, reason: str, said: str,
               row: tuple[str, str, float, str]) -> None:
        """Start stopping the run: say why, ask the command and every process
        of the run to go (SIGTERM), and record the `stopped` row."""
        self.stopped, self.reason = now, reason
        print(said, file=sys.stderr)
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGTERM)
        if ask is not None:
            with contextlib.suppress(Exception):  # the command was asked; the grace still ends the rest
                ask()
        usage.stopped(*row)

    def _end_now(self, now: float, pid: int, command: int | None, end: Callable[[], Any] | None,
                 reason: str, said: str, row: tuple[str, str, float, str]) -> None:
        """Stop the run at once, with no grace (an emergency: memory, disk):
        say why, record the `stopped` row, end every process of it."""
        print(said, file=sys.stderr)
        usage.stopped(*row)
        self.stopped, self.reason, self.killed = now, reason, True
        ended = end() if end is not None else None
        if ended is None or ended.why:
            with contextlib.suppress(OSError):
                if command is not None and command != pid:
                    os.killpg(command, signal.SIGKILL)
                else:
                    os.kill(pid, signal.SIGKILL)
        if ended is not None and ended.survivors:
            print(f"hlyn: these could not be ended: {', '.join(ended.survivors)}.", file=sys.stderr)

    def hear(self, helper: str, seconds: float) -> None:
        """A helper says its oldest record has waited `seconds` (0: none waits)."""
        if seconds <= 0:
            self.told.pop(helper, None)
        else:
            self.told[helper] = self.clock() - seconds

    def tick(self, since: float | None, why: str, pid: int, command: int | None,
             end: Callable[[], Any] | None = None, ask: Callable[[], Any] | None = None,
             scan: Callable[[], Any] | None = None) -> None:
        """Called each time the launcher's wait loop wakes. `since` is when
        this process's own oldest record began to wait; `pid` its child;
        `command` the command's process where a gate stands between; `end`
        stops every process of the run (`tree.stop`), when it can; `ask`
        sends each of them SIGTERM; `scan` lists them, for --idle and
        --processes."""
        now = self.clock()
        if self.floor is not None and len(self.floor.hung) > self.hung_said:  # T15: said once each
            for path in self.floor.hung[self.hung_said:]:
                print(f"hlyn: the filesystem of {path} didn't answer for free space in 0.5 s: "
                      "it is no longer watched for --disk-floor.", file=sys.stderr)
                usage.near("disk-floor", "unwatched", path)
            self.hung_said = len(self.floor.hung)
        low = self.disk.passed if self.disk is not None else None
        if self.stopped is None and low is not None:
            from .limits import said as sized

            floor = sized(-self.disk.limit)
            self._end_now(now, pid, command, end, f"free space fell below --disk-floor {floor}",
                          f"hlyn: ✗ stopped: {-low / (1 << 20):.0f} MB free on the filesystem of "
                          f"{self.floor.where}, below --disk-floor {floor}.\n"
                          "      Make room there, or lower it with --disk-floor",
                          ("disk-floor", floor, -low, "watched by hlyn (statvfs)"))
            return
        passed = self.memory.passed if self.memory is not None else None
        if self.stopped is None and passed is not None:
            # Memory doesn't wait out a grace: ended now, by the stop procedure.
            from .limits import said as sized

            cap = sized(self.memory.limit)
            self._end_now(now, pid, command, end, f"it used more than --memory {cap}",
                          f"hlyn: ✗ stopped: the run used {passed / (1 << 20):.0f} MB of memory, past "
                          f"--memory {cap}.\n      Allow more with --memory {sized(self.memory.limit * 2)}",
                          ("memory", cap, passed, f"watched by hlyn ({self.memory_how()})"))
            return
        if self.stopped is None and self.cpu is not None and now - self.cpu_at >= 1.0:
            self.cpu_at = now
            counted = self.cpu()
            if counted is not None:
                # The run's CPU only grows: a count below one before saw less of
                # it. A process between its exit and its parent's wait is in no
                # scan and in nothing reaped yet (GitHub's macOS runner, 4.046 s
                # then 0.01 s, 2026-11-28), so the most counted stands.
                self.cpu_used = counted if self.cpu_used is None else max(self.cpu_used, counted)
            used = self.cpu_used
            if used is not None and used >= self.cpu_limit:
                from .limits import said_time

                limit = said_time(self.cpu_limit)
                seen = round(used, 3)  # one figure for the words and the row: 3.94996 said 3.9, recorded 3.95
                self._begin(now, pid, ask, f"it used {limit} of CPU (--cpu {limit})",
                            f"hlyn: ✗ stopping the command: it used {seen:.1f} s of CPU, past --cpu "
                            f"{limit}.\n      Allow more with --cpu {said_time(self.cpu_limit * 2)}",
                            ("cpu", limit, seen, f"watched by hlyn ({self.cpu.how})"))
                return
        if self.stopped is None:
            if self.deadline is not None and now - self.began >= self.deadline:
                from .limits import said_time

                limit = said_time(self.deadline)
                self._begin(now, pid, ask, f"it ran past --time {limit}",
                            f"hlyn: ✗ stopping the command: it ran for --time {limit}.\n"
                            f"      Give it longer with --time, e.g. --time {said_time(self.deadline * 2)}",
                            ("time", limit, round(now - self.began, 3), "watched by hlyn"))
                return
            quiet = self.idle.check(scan) if self.idle is not None and scan is not None else None
            if quiet is not None and self.idle is not None:
                from .limits import said_time

                limit = said_time(self.idle.limit)
                self._begin(now, pid, ask, f"nothing in it ran for --idle {limit}",
                            f"hlyn: ✗ stopping the command: nothing in it ran for --idle {limit}.\n"
                            f"      Give it longer with --idle, e.g. --idle {said_time(self.idle.limit * 2)}",
                            ("idle", limit, round(quiet, 3), "watched by hlyn"))
                return
            crowd = self.processes.check(scan) if self.processes is not None and scan is not None else None
            if crowd is not None and self.processes is not None:
                most = self.processes.limit
                self._begin(now, pid, ask, f"it had {crowd} processes at once, past --processes {most}",
                            f"hlyn: ✗ stopping the command: it had {crowd} processes at once, past "
                            f"--processes {most}.\n      Allow more with --processes {most * 2}",
                            ("processes", str(most), crowd, "watched by hlyn"))
                return
            oldest = min([*self.told.values(), *([since] if since is not None else [])], default=None)
            if self.path is None or self.keep or oldest is None or now - oldest < LIMIT:
                return
            room = "      Make room there, or run it unrecorded while the disk is full: --log-full continue"
            said = (f"hlyn: ✗ stopping the command: for {LIMIT:.0f} s its record could not be written to\n"
                    f"      {self.path}{f': {why}' if why else ''}.\n{room}")
            self._begin(now, pid, ask, "its record could not be written", said,
                        ("log-full", f"{LIMIT:.0f}s", round(now - oldest, 3), "watched by hlyn"))
        elif not self.killed and now - self.stopped >= GRACE:
            self.killed = True
            ended = end() if end is not None else None
            if ended is not None and ended.survivors:
                print(f"hlyn: these could not be ended: {', '.join(ended.survivors)}.", file=sys.stderr)
            if ended is None or ended.why:
                # The command, never its gate: a dead gate can't say how it ended.
                with contextlib.suppress(OSError):
                    if command is not None and command != pid:
                        os.killpg(command, signal.SIGKILL)  # the gate gave it a group of its own
                    else:
                        os.kill(pid, signal.SIGKILL)
                if ended is not None:
                    print(f"hlyn: programs the command left in the background may still run, confined: "
                          f"{ended.why}.", file=sys.stderr)
