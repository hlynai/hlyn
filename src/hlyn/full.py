# SPDX-License-Identifier: Apache-2.0
"""A run whose record can't be written is stopped.

The record is the evidence of what the command did. A disk that is full for a
moment is waited out (`lines.py`); past `LIMIT` seconds the command would go on
unrecorded, so it is ended: asked first (SIGTERM), then, after `GRACE`, made to
(SIGKILL). Nothing here waits on the record: the reason goes to stderr.

Programs the command detached from its process group may survive this
(DESIGN-resource-limits T34: the stop procedure, HL-17.12, will end them too);
they stay confined.
"""

from __future__ import annotations

import contextlib
import os
import signal
import sys
import time
from collections.abc import Callable

from . import usage

LIMIT = 5.0  # seconds a record may wait to be written
GRACE = 10.0  # seconds the command has to end itself
STOPPED = 124  # hlyn's exit code for a run it stopped, as `timeout` has it


class Full:
    """Watches how long records have waited, here and in the helpers, and
    stops the run. `keep` (--log-full continue) only watches."""

    def __init__(self, path: str, keep: bool = False, clock: Callable[[], float] = time.monotonic) -> None:
        self.path = path
        self.keep = keep
        self.clock = clock
        self.told: dict[str, float] = {}  # helper -> when the oldest of its records began to wait
        self.stopped: float | None = None
        self.killed = False

    def row(self) -> dict[str, object]:
        """This watch in the record's `limits` row."""
        return {"limit": "log-full", "value": "continue" if self.keep else f"stop after {LIMIT:.0f}s",
                "by": "watched by hlyn"}

    def hear(self, helper: str, seconds: float) -> None:
        """A helper says its oldest record has waited `seconds` (0: none waits)."""
        if seconds <= 0:
            self.told.pop(helper, None)
        else:
            self.told[helper] = self.clock() - seconds

    def tick(self, since: float | None, why: str, pid: int, command: int | None) -> None:
        """Called each time the launcher's wait loop wakes. `since` is when
        this process's own oldest record began to wait; `pid` its child;
        `command` the command's process where a gate stands between."""
        now = self.clock()
        if self.stopped is None:
            oldest = min([*self.told.values(), *([since] if since is not None else [])], default=None)
            if self.keep or oldest is None or now - oldest < LIMIT:
                return
            self.stopped = now
            print(f"hlyn: ✗ stopping the command: for {LIMIT:.0f} s its record could not be written to\n"
                  f"      {self.path}{f': {why}' if why else ''}.\n"
                  f"      Make room there, or run it unrecorded while the disk is full: --log-full continue\n"
                  f"      Programs it left in the background may still run, confined.", file=sys.stderr)
            with contextlib.suppress(OSError):
                os.kill(pid, signal.SIGTERM)
            usage.stopped("log-full", f"{LIMIT:.0f}s", round(now - oldest, 3), "watched by hlyn")
        elif not self.killed and now - self.stopped >= GRACE:
            self.killed = True
            # The command, never its gate: a dead gate can't say how it ended.
            with contextlib.suppress(OSError):
                if command is not None and command != pid:
                    os.killpg(command, signal.SIGKILL)  # the gate gave it a group of its own
                else:
                    os.kill(pid, signal.SIGKILL)
