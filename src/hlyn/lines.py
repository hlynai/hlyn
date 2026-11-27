# SPDX-License-Identifier: Apache-2.0
"""Whole lines into a file several processes append to, or none.

hlyn's record is written by up to four processes through one descriptor: the
launcher, the gate, the proxy and, for its first line, the confined process.
Appends don't interleave, but a disk that fills cuts one short, and the next
record, whoever writes it, would land on the end of the cut line and be lost
with it.

`put` ends a cut line first, and looks again once it has written: another
process can have cut a line between the look and the write. A lock would not
help: `flock` belongs to the open file, which these processes share, so each
of them gets it (measured, macOS and Linux). Without the second look 1 record
in 10 was lost unseen in a test that cut one write in five; with it none was.
"""

from __future__ import annotations

import collections
import errno
import os
import stat
import time

# A disk that is full, or failing, may recover: what waits is tried again.
PASSING = (errno.ENOSPC, errno.EDQUOT, errno.EIO)


def plain(fd: int) -> bool:
    """Whether `fd` is an ordinary file: where a line can be looked at again."""
    return stat.S_ISREG(os.fstat(fd).st_mode)


SETTLE = 0.001  # seconds a last byte that isn't a newline is given to become one
SETTLE_TRIES = 20  # looks before a line still unended is taken as cut


def _cut(fd: int) -> bool:
    """Whether the file ends in a line a write was cut short in. An append
    still under way looks the same for a moment: Linux grows the file page by
    page as it copies, so the size can show bytes before the row's newline
    has landed (measured 2026-11-27, HL-98: taken as cut, the newline added
    after it made a blank line, 8 runs in 200 of four writers and a sealer).
    So only a last byte that stays a non-newline while the size holds still
    is a cut; a write cut by a full disk stays as it is."""
    for _ in range(SETTLE_TRIES):
        size = os.fstat(fd).st_size
        if not size or os.pread(fd, 1, size - 1) == b"\n":
            return False
        time.sleep(SETTLE)
        if os.fstat(fd).st_size == size and os.pread(fd, 1, size - 1) != b"\n":
            return True
    return True  # still growing after every look: writers kept coming; a newline, at worst a blank line


def end(fd: int) -> None:
    """End a line another write was cut short in, if the file ends in one."""
    if _cut(fd):
        os.write(fd, b"\n")


def put(fd: int, line: bytes) -> None:
    """Append `line` (with its newline) as a line of its own. Raises `OSError`
    when it did not all go; what did stays, cut, and the next `put` ends it."""
    for _ in range(100):
        cut = _cut(fd)
        size = os.fstat(fd).st_size
        row = b"\n" + line if cut else line
        if os.write(fd, row) < len(row):
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        if _stands(fd, line, size):
            return
    raise OSError(errno.EIO, "another process kept cutting the line before this one short")


def _stands(fd: int, line: bytes, size: int) -> bool:
    """Whether `line`, written when the file had at least `size` bytes, starts a line there."""
    first = max(0, size - 1)
    block = os.pread(fd, os.fstat(fd).st_size - first, first)
    if first == 0 and block.startswith(line):
        return True
    return b"\n" + line in block


class Lines:
    """The launcher's own records: written at once, or kept and tried again
    while the disk is full. Never raises; what is given up on is counted."""

    LIMIT = 1000  # lines kept waiting

    def __init__(self, fd: int) -> None:
        self.fd = fd
        self.plain = plain(fd)
        self.waiting: collections.deque[bytes] = collections.deque()
        self.lost = 0
        self.error: OSError | None = None  # why a line last could not be written
        self.since: float | None = None  # when the oldest line began to wait
        self.gone = False  # an error that won't pass

    def write(self, text: str) -> None:
        if self.gone or len(self.waiting) >= self.LIMIT:
            self.lost += 1
            return
        self.waiting.append(text.encode("utf-8", "backslashreplace"))

    def flush(self) -> None:
        while self.waiting:
            try:
                if self.plain:
                    put(self.fd, self.waiting[0])
                else:
                    os.write(self.fd, self.waiting[0])
            except OSError as exc:
                self.error = exc
                if self.since is None:
                    self.since = time.monotonic()
                if exc.errno not in PASSING:
                    self.gone = True
                    self.lost += len(self.waiting)
                    self.waiting.clear()
                return
            self.waiting.popleft()
        self.since = None

    def fileno(self) -> int:
        return self.fd

    def take(self) -> list[bytes]:
        """What waits, for another process to write: this one keeps none of it."""
        left = list(self.waiting)
        self.waiting.clear()
        return left

    def finish(self) -> int:
        """A last try; how many lines were never written."""
        self.flush()
        self.lost += len(self.waiting)
        self.waiting.clear()
        return self.lost
