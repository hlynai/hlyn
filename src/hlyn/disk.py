# SPDX-License-Identifier: Apache-2.0
"""--disk-floor SIZE: stop the run before free space falls below SIZE on a
filesystem it writes to (HL-17.38, DESIGN-resource-limits.md P7, T15).

The filesystems watched are those of the run's write grants and of its
record, not device files or /dev (the default grants include /dev/null,
whose 64 MB devtmpfs tripped a 100 MB floor at once: measured). Each is
asked (`statvfs`) on a thread of its own, and an answer not back within
TIMEOUT marks the filesystem hung: said once, and left out,
so a dead NFS or FUSE mount can't block the watcher (T15). The watcher
(`watcher.Watcher`, 2 GB/s) reads the least free space of them, paced by
how far it is above the floor.

APFS (T16): `statvfs` counts space a snapshot or purgeable file still holds
as taken; that makes the figure low, so the stop early, never late.
"""

from __future__ import annotations

import os
import queue
import stat
import threading
from collections.abc import Iterable

TIMEOUT = 0.5  # seconds a filesystem has to answer before it is taken as hung


class _Asker:
    """One filesystem's statvfs, asked on a thread of its own."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.asks: queue.Queue[bool] = queue.Queue()  # True: answer; False: end
        self.answers: queue.Queue[int | OSError] = queue.Queue()
        self.thread = threading.Thread(target=self._run, name=f"hlyn-statvfs {path}", daemon=True)
        self.thread.start()

    def _run(self) -> None:
        while self.asks.get():
            try:
                got = os.statvfs(self.path)
                self.answers.put(got.f_bavail * got.f_frsize)
            except OSError as exc:
                self.answers.put(exc)

    def free(self) -> int | OSError | None:
        """Free bytes for an ordinary user, the error, or None when no answer
        came within TIMEOUT."""
        self.asks.put(True)
        try:
            return self.answers.get(timeout=TIMEOUT)
        except queue.Empty:
            return None


class Floor:
    """The least free space among the run's filesystems, as the watcher's
    figure: it reads `-free`, so passing `-floor` means falling below it."""

    def __init__(self, paths: Iterable[str]) -> None:
        self.askers: dict[int, _Asker] = {}  # by device: one asker a filesystem
        self.named: dict[int, str] = {}
        self.hung: list[str] = []  # filesystems that didn't answer, said once each
        self.gone: list[_Asker] = []  # their askers, still to be ended
        self.where = ""  # the filesystem with the least free space at the last read
        for path in paths:
            if path == "/dev" or path.startswith("/dev/"):  # devices and the RAM behind /dev: not storage
                continue
            try:
                found = os.stat(path)
            except OSError:
                continue
            if stat.S_ISCHR(found.st_mode) or stat.S_ISBLK(found.st_mode):
                continue
            device = found.st_dev
            if device not in self.askers:
                self.askers[device], self.named[device] = _Asker(path), path

    def close(self) -> list[threading.Thread]:
        """End the askers' threads (a hung one ends once its statvfs returns,
        if ever: it is a daemon). The threads, for a caller that waits."""
        threads = [asker.thread for asker in [*self.askers.values(), *self.gone]]
        for asker in [*self.askers.values(), *self.gone]:
            asker.asks.put(False)
        return threads

    def __call__(self) -> int | None:
        least: tuple[int, str] | None = None
        for device, asker in list(self.askers.items()):
            got = asker.free()
            if got is None:  # hung: left out from now on
                self.gone.append(self.askers.pop(device))
                self.hung.append(self.named[device])
                continue
            if isinstance(got, OSError):
                continue
            if least is None or got < least[0]:
                least = (got, self.named[device])
        if least is None:
            return None
        self.where = least[1]
        return -least[0]
