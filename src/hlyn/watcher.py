# SPDX-License-Identifier: Apache-2.0
"""A watched limit's poller: a thread of its own that reads a figure (the
run's memory, a disk's free space) and calls back once it passes the limit
(HL-17.32, DESIGN-resource-limits.md §6, T19).

**Paced by headroom.** The wait between reads is the time the fastest
plausible use needs to eat half of what is left, between 1 ms and 250 ms:
memory at 16 GB/s, disk at 2 GB/s (earlyoom's `sleep_time_ms` shape, its
constants re-measured). Far from the limit it reads four times a second;
near it, every millisecond. Measured on the design's runs: a 512 MB cap
stopped at 513-519 MB paced, 629-764 MB at a fixed 250 ms.

**A thread, not the launcher's loop (T19).** The launcher's loop waits on
the gate, the log and the command; a read there would wait behind them. In
a thread it still shares the GIL with that loop (not with the proxy: in
`hlyn run` the proxy is a process of its own), which Python hands over
every 5 ms by default. Measured 2026-11-27 under pytest, a hog growing at
about 8 GB/s against 128 MB with a thread spinning beside the watcher, 15
runs each: frozen at up to 309 MB (macOS) and 391 MB (Linux) at 5 ms, and
at most 151 and 175 MB at 0.5 ms. So while a watcher runs, the launcher's
switch interval is SWITCH, and the old one is put back when the last
watcher stops. Only the launcher's: the library (`hlyn.on()`, inside the
user's own process) refuses watched limits (T24). The rest of the
overshoot is scheduling (a spinning process instead of a thread: up to 150
MB), which neither this nor a native watcher removes.
"""

from __future__ import annotations

import sys
import threading
from collections.abc import Callable

FASTEST = 0.001  # seconds: the shortest wait between reads
SLOWEST = 0.25  # seconds: the longest
MEMORY_RATE = 16e9  # bytes a second: the fastest plausible memory growth
DISK_RATE = 8e9  # bytes a second: the fastest plausible disk filling (tmpfs measured 3.8 GB/s)
SWITCH = 0.0005  # seconds: the GIL switch interval while a watcher runs (T19, measured)

_running = 0  # watchers running in this process
_was: list[float] = []  # the switch interval before the first of them
_lock = threading.Lock()


def interval(headroom: float, rate: float) -> float:
    """Seconds until the next read: half the headroom at `rate`, within
    FASTEST and SLOWEST."""
    return min(SLOWEST, max(FASTEST, headroom / (2 * rate)))


class Watcher:
    """Reads `read()` (bytes used, or None when it can't be told) and calls
    `over(used)` once, from its own thread, the first time it is more than
    `limit`. Keeps the most it read (`peak`)."""

    def __init__(self, read: Callable[[], int | None], limit: int, rate: float,
                 over: Callable[[int], object], name: str = "hlyn-watcher") -> None:
        self.read = read
        self.limit = limit
        self.rate = rate
        self.over = over
        self.peak = 0
        self.reads = 0
        self.passed: int | None = None  # what it read when the limit was passed
        self.why = ""  # why the figure couldn't be read, the last time it couldn't
        self._done = threading.Event()
        self._started = False
        self._thread = threading.Thread(target=self._run, name=name, daemon=True)

    def start(self) -> Watcher:
        global _running
        with _lock:
            if _running == 0 and sys.getswitchinterval() > SWITCH:  # never raised, only lowered
                _was.append(sys.getswitchinterval())
                sys.setswitchinterval(SWITCH)
            _running += 1
        self._started = True
        self._thread.start()
        return self

    def stop(self) -> None:
        """Stop reading; returns once the thread has ended. The last watcher
        to stop puts the switch interval back."""
        global _running
        self._done.set()
        if self._thread.is_alive() and self._thread is not threading.current_thread():
            self._thread.join()
        with _lock:
            if not self._started:
                return
            self._started = False
            _running -= 1
            if _running == 0 and _was:
                sys.setswitchinterval(_was.pop())

    def _run(self) -> None:
        while not self._done.is_set():
            try:
                used = self.read()
            except OSError as exc:  # a reader that can't read: said, and tried again later
                used, self.why = None, str(exc)
            self.reads += 1
            if used is None:
                self._done.wait(SLOWEST)
                continue
            self.peak = max(self.peak, used)
            if used > self.limit:
                self.passed = used
                self.over(used)
                return
            self._done.wait(interval(self.limit - used, self.rate))

