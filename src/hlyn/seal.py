# SPDX-License-Identifier: Apache-2.0
"""A log that shows when it has been edited.

`hlyn run --log FILE` appends one JSON record per line, from several processes
(this one, the gate, the proxy). When a run ends, `seal` appends one more
record that commits to everything written so far:

    {"kind": "log-seal", "from": 0, "bytes": 4096, "records": 31,
     "prev": "", "sha256": "..."}

`sha256` covers `prev` (the previous seal's `sha256`, empty for the first) and
the `bytes` bytes of the file from offset `from`. Each seal starts where the
last one's covered bytes ended, so the previous seal line is itself covered by
the next, and every byte before the last seal is covered by exactly one. Then
`verify` finds:

- an edited, inserted or removed record or byte: that seal's hash differs;
- a seal removed from the middle: the next one no longer starts where the
  last ended;
- records after the last seal: reported as unsealed (a run that was killed
  looks like this), not as an edit.

What this does not do, said plainly: someone who can rewrite the whole file and
knows this format can rebuild every seal. The seal's hash is for keeping
elsewhere: `hlyn log verify FILE --anchor HASH` fails when the last seal is not
that one, which also catches the last seal being cut off. The agent can't touch
the file (it must sit outside every `--write` grant, see `log.record`).

A run seals while it goes too (`Sealer`, `hlyn run --seal-every`), so a run
killed hard leaves only what it wrote since the last seal unsealed. A
`Sealer` remembers where its last seal line is and starts its next lookup
there instead of re-reading the whole file; when that place no longer starts
a line, or no seal is found from it, it reads the whole file again, so the
answer is always the one a whole read gives.

Standard library only: `hashlib` and `fcntl`.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import re
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from . import lines

__all__ = ["EVERY", "KIND", "Every", "Sealer", "every", "seal", "verify"]

KIND = "log-seal"
_CHUNK = 1 << 20
_LINE = 4096  # a seal line is far shorter; anything longer is not one
_HASH = re.compile(r"[0-9a-f]{64}")  # what `hexdigest()` writes, and nothing else
ANCHOR = 16  # hex digits an anchor needs at least: what `hlyn log verify` prints to keep


def _lines(fd: int, size: int, begin: int = 0) -> list[tuple[int, int, bytes]]:
    """(start, end, text) of every line in the file from `begin` (a line's
    start) that could be a seal, reading in chunks, so a very long record is
    never held in memory.

    `end` is the offset just after the newline; a final line with no newline is
    not a record yet and is left out.
    """
    out: list[tuple[int, int, bytes]] = []
    offset = begin
    start = begin
    held = bytearray()
    over = False  # the current line is longer than `_LINE`: keep only where it ends
    while offset < size:
        block = os.pread(fd, min(_CHUNK, size - offset), offset)
        if not block:
            break
        base = 0
        while True:
            cut = block.find(b"\n", base)
            if cut < 0:
                if not over:
                    held += block[base:]
                    if len(held) > _LINE:
                        over, held = True, bytearray()
                break
            if not over:
                held += block[base:cut]
                if len(held) <= _LINE and held.startswith(b"{") and KIND.encode() in held:
                    out.append((start, offset + cut + 1, bytes(held)))
            start = offset + cut + 1
            held, over, base = bytearray(), False, cut + 1
        offset += len(block)
    return out


def _digest(fd: int, begin: int, length: int, prev: str) -> str:
    h = hashlib.sha256()
    h.update(prev.encode() + b"\n")
    end = begin + length
    while begin < end:
        block = os.pread(fd, min(_CHUNK, end - begin), begin)
        if not block:
            raise OSError("the log is shorter than a seal says")
        h.update(block)
        begin += len(block)
    return h.hexdigest()


def _seals(fd: int, size: int, begin: int = 0) -> list[dict[str, Any]]:
    """The seal records in the file from `begin`, in order, each with where
    its line is."""
    found: list[dict[str, Any]] = []
    for start, end, text in _lines(fd, size, begin):
        try:
            row = json.loads(text)
        except ValueError:
            continue
        except RecursionError:
            # Nested deeper than this Python's parser goes (3.10 and 3.11 stop
            # near 1,000 levels; a 4 KB line holds 2,000). hlyn never writes
            # such a line, so one that names a seal counts as a malformed seal.
            row = {"kind": KIND}
        if isinstance(row, dict) and row.get("kind") == KIND:
            row["_at"], row["_end"] = start, end
            found.append(row)
    return found


def _fields(row: dict[str, Any]) -> bool:
    """Whether a seal has the shape `seal` writes: whole, non-negative offsets,
    `sha256` a hex digest and `prev` one or empty. Anything else is malformed,
    and its text is never hashed or handed back: a lone surrogate there once
    crashed `verify`, every later `seal` and the printed report."""
    sha256, prev = row.get("sha256"), row.get("prev")
    return (isinstance(row.get("from"), int) and isinstance(row.get("bytes"), int)
            and not isinstance(row.get("from"), bool) and not isinstance(row.get("bytes"), bool)
            and row["from"] >= 0 and row["bytes"] >= 0
            and isinstance(sha256, str) and _HASH.fullmatch(sha256) is not None
            and isinstance(prev, str) and (prev == "" or _HASH.fullmatch(prev) is not None))


@dataclass(frozen=True)
class Mark:
    """Where a seal line was found or written: its offset, its exact bytes
    (newline included), and where the bytes it covers end."""

    at: int
    line: bytes
    covered: int

    @property
    def end(self) -> int:
        return self.at + len(self.line)

    def loose(self, size: int) -> int:
        """Bytes no seal covers in a file of `size`, as `verify` counts them:
        all but this seal's own line."""
        return max(0, size - self.covered - len(self.line))


def _mark(fd: int, row: dict[str, Any]) -> Mark:
    covered = row["from"] + row["bytes"] if _fields(row) else 0
    return Mark(row["_at"], os.pread(fd, row["_end"] - row["_at"], row["_at"]), covered)


def _starts(fd: int, mark: Mark, size: int) -> bool:
    """Whether `mark` still falls at the start of a line in the file. Then
    every line from it on is the line a whole read finds, so the last seal
    from it on, if there is one, is the file's last seal: whatever happened
    to the file before or since. A cut below it, or a record glued to the
    line before it (which makes it no seal to a whole read), sends the lookup
    back to byte 0."""
    return mark.at <= size and (mark.at == 0 or os.pread(fd, 1, mark.at - 1) == b"\n")


def _found(fd: int, line: bytes, start: int) -> int:
    """Where `line`, just appended, landed at or after `start` (records other
    processes append meanwhile may come before it)."""
    offset, tail = start, b""
    while True:
        block = os.pread(fd, _CHUNK, offset)
        if not block:
            raise OSError("the seal just written is not in the log")
        held = tail + block
        cut = held.find(line)
        if cut >= 0:
            return offset - len(tail) + cut
        tail = held[-len(line):]
        offset += len(block)


def _seal(fd: int, mark: Mark | None, idle: bool) -> tuple[str | None, Mark | None]:
    """Seal the log, starting the lookup at `mark` when its line is still
    there. With `idle` False, nothing is written when no record came since
    the last seal (only seal lines did, another run's included): returns
    (None, the last seal's mark)."""
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        lines.end(fd)  # a line the disk had no room to finish: the seal covers it, as a line of its own
        size = os.fstat(fd).st_size
        marks = _seals(fd, size, mark.at) if mark is not None and _starts(fd, mark, size) else []
        if not marks:
            marks = _seals(fd, size)
        last = marks[-1] if marks and _fields(marks[-1]) else None
        begin = last["from"] + last["bytes"] if last else 0
        prev = last["sha256"] if last else ""
        tail = marks[-1] if marks else None
        # Nothing new: the only bytes no seal covers are the last seal's own line.
        quiet = (tail["_at"], tail["_end"]) == (begin, size) if tail else size == 0
        if quiet and not idle:
            return None, _mark(fd, tail) if tail is not None else None
        length = size - begin
        records = 0
        offset = begin
        while offset < size:
            block = os.pread(fd, min(_CHUNK, size - offset), offset)
            records += block.count(b"\n")
            offset += len(block)
        digest = _digest(fd, begin, length, prev)
        row = {"t": round(time.time(), 3), "kind": KIND, "pid": os.getpid(), "from": begin,
               "bytes": length, "records": records, "prev": prev, "sha256": digest}
        line = (json.dumps(row) + "\n").encode()
        if os.write(fd, line) < len(line):
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        return digest, Mark(_found(fd, line, size), line, size)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)


def seal(fd: int) -> str:
    """Append a seal to the log open on `fd` (read and append) and return its
    hash. Takes the file's lock, so two runs sealing one file take turns; a
    record another process writes meanwhile lands after the seal and is
    covered by the next one."""
    digest, _ = _seal(fd, None, idle=True)
    return digest or ""  # idle=True always writes one


class Sealer:
    """Seals one run's log while it goes: it says, from the file's size
    alone, how much came since this sealer's last seal (`loose`); `seal`
    writes one. `find` first locates the last seal (a whole read), so the
    seals during the run read only what is new."""

    def __init__(self, fd: int) -> None:
        self.fd = fd
        self.mark: Mark | None = None

    def find(self) -> None:
        """Locate the log's last seal line, without writing."""
        fcntl.flock(self.fd, fcntl.LOCK_SH)
        try:
            size = os.fstat(self.fd).st_size
            marks = _seals(self.fd, size)
            if marks:
                self.mark = _mark(self.fd, marks[-1])
        finally:
            fcntl.flock(self.fd, fcntl.LOCK_UN)

    def loose(self) -> int:
        """Bytes no seal covers, from the file's size alone (no lock, no read)."""
        size = os.fstat(self.fd).st_size
        return self.mark.loose(size) if self.mark else size

    def seal(self, idle: bool = True) -> str | None:
        """Append a seal and return its hash; with `idle` False, None and
        nothing written when no record came since the last seal."""
        digest, self.mark = _seal(self.fd, self.mark, idle)
        return digest


class Every:
    """A run's seals while it goes: every `seconds` or `size` new bytes,
    whichever comes first, checked by `tick` (the launcher calls it each time
    its wait loop wakes, at least every half second). A seal that fails is
    said once and the periodic seals stop; the run goes on, and `close` still
    tries the last one."""

    def __init__(self, fd: int, seconds: float | None, size: int | None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.sealer = Sealer(fd)
        self.sealer.find()  # before the run, so no seal during it reads the whole file
        self.seconds, self.size, self.clock = seconds, size, clock
        self.since = clock()
        self.failed: OSError | None = None

    def tick(self) -> None:
        if self.failed is not None or (self.seconds is None and self.size is None):
            return
        try:
            grown = self.sealer.loose()
            if grown <= 0:
                return
            now = self.clock()
            if ((self.seconds is not None and now - self.since >= self.seconds)
                    or (self.size is not None and grown >= self.size)):
                self.sealer.seal(idle=False)
                self.since = now
        except OSError as exc:
            self.failed = exc
            print(f"hlyn: stopped sealing the record while the run goes: {exc}. It is sealed "
                  f"once more when the run ends.", file=sys.stderr)

    def close(self) -> str | None:
        """The run's last seal. Raises `OSError`."""
        return self.sealer.seal()


# `--seal-every` when not given: measured 2026-11-23 on macOS arm64, a seal of
# 8 MB new takes about 36 ms (16 MB 72 ms), checking whether one is due 19 us.
EVERY = ("1m", "8MB")

_UNITS = {"s": 1, "m": 60, "h": 3600, "kb": 1 << 10, "mb": 1 << 20, "gb": 1 << 30}


def every(words: list[str]) -> tuple[float | None, int | None]:
    """`--seal-every` values (`30s`, `5m`, `1h`, `64MB`, or `end`) as seconds
    and bytes, whichever comes first; None for one not given. Raises
    `ValueError` naming the forms that work."""
    seconds: float | None = None
    size: int | None = None
    for word in words:
        if word == "end":
            continue
        found = re.fullmatch(r"([0-9]+)(s|m|h|kb|mb|gb)", word.strip().lower())
        number = int(found.group(1)) if found else 0
        if not found or number <= 0:
            raise ValueError(f"--seal-every: {word!r} isn't a time or a size. Use a whole number with "
                             f"s, m or h (30s, 5m), or KB, MB or GB (64MB), or end to seal only when "
                             f"the run ends")
        value = number * _UNITS[found.group(2)]
        if found.group(2) in ("s", "m", "h"):
            seconds = value if seconds is None else min(seconds, value)
        else:
            size = value if size is None else min(size, value)
    return seconds, size


def verify(path: str, anchor: str | None = None) -> dict[str, Any]:
    """Check the log at `path`. Returns a dict with `ok`, `state` (`sealed`,
    `unsealed` or `edited`), the seals found, what is wrong, and the hash of the
    last seal. `anchor`, a prefix of the hash you kept, must match the last
    seal: at least `ANCHOR` hex digits, or `ValueError`. An empty one once
    matched every hash, so the check passed unasked (ares 2026-11-18)."""
    if anchor is not None and not re.fullmatch(f"[0-9a-fA-F]{{{ANCHOR},64}}", anchor):
        raise ValueError(f"--anchor needs {ANCHOR} to 64 hex digits of the last seal's hash, as "
                         f"`hlyn log verify` prints it; got {anchor!r}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        size = info.st_size
        marks = _seals(fd, size)
        problems: list[str] = []
        covered = 0
        prev = ""
        good = 0
        for number, row in enumerate(marks, 1):
            if not _fields(row):
                problems.append(f"seal {number} at byte {row['_at']} is malformed")
                continue
            if row["from"] != covered:
                problems.append(
                    f"seal {number} starts at byte {row['from']}, not {covered}: a seal or a record "
                    f"before it was removed or added"
                )
            if row["prev"] != prev:
                problems.append(f"seal {number} does not follow the seal before it")
            end = row["from"] + row["bytes"]
            if end > row["_at"] or end > size:
                problems.append(f"seal {number} claims bytes it does not follow")
            else:
                try:
                    same = _digest(fd, row["from"], row["bytes"], row["prev"]) == row["sha256"]
                except OSError:
                    same = False
                if not same:
                    problems.append(f"seal {number}: the bytes {row['from']} to {end} were changed")
                else:
                    good += 1
            covered, prev = end, row["sha256"]
        last = marks[-1] if marks else None
        # The last seal's hash, only from a well-formed seal: a malformed one's text is
        # not printed, and can't match an anchor.
        kept = last["sha256"] if last and _fields(last) else None
        # Bytes no seal covers: after the last seal's own line, and any written between
        # what it covered and its line (a record that landed during sealing).
        if last and kept is not None:
            loose = max(0, size - (last["from"] + last["bytes"]) - (last["_end"] - last["_at"]))
        else:
            loose = size - last["_end"] if last else size
        if anchor is not None and (kept is None or not kept.startswith(anchor.lower())):
            problems.append("the last seal is not the one you kept: the log was rewritten or cut short")
        if problems:
            state = "edited"
        elif not marks or loose > 0:
            state = "unsealed"
        else:
            state = "sealed"
        return {
            "ok": not problems and state == "sealed",
            "state": state,
            "seals": len(marks),
            "intact": good,
            "after_last_seal": loose,
            "last": kept,
            "problems": problems,
        }
    finally:
        os.close(fd)
