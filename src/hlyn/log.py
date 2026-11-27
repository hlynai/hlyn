# SPDX-License-Identifier: Apache-2.0
"""A structured record of what the boundary did.

One JSON object per line, to stderr by default so nothing needs a writable
path, or to a file when the policy names one.

What this can and cannot see is worth being exact about, because an
observability layer that implies more than it observes is its own kind of lie.

It records what *we* did: the boundary applied, the grants in it, and every
refusal that passes back through this library.

The kernel's own refusals are not something a confined process can see: when
Landlock denies a read, the agent gets `EACCES` straight from the syscall and
no userspace code is consulted, which is why the boundary is cheap and cannot
be talked out of. `hlyn run` hears them from outside instead, and writes a
`deny` record for each as it happens -- see `report.py` and the listeners in
`core/`. `hlyn.on()` has nobody outside to listen, so it records only the seal.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import stat
import sys
import time
from collections.abc import Iterable
from typing import Any, TextIO

from .lines import Lines

__all__ = [
    "allow", "deny", "emit", "fileno", "finish", "flush", "line", "missing", "off", "record", "seal",
    "seal_file", "sink", "totals",
]


_where: TextIO | Lines | None = None
_on = True


class Unrecorded(UserWarning):
    """Records of a run never reached its log: a full disk, most likely.

    A warning, not a refusal: the run is over and its result is returned.
    Make it an error (`warnings.simplefilter("error", hlyn.Unrecorded)`) where
    a run without its whole record must not count.
    """


_lost = 0  # records given up on, besides those the sink counts itself (`finish`)
_path: str | None = None  # the log file records go to now, to name it when it lost some
_said = 0  # of this log's losses, how many `missing` has said

# How many times each distinct record has been seen. See `_often` for why the
# same refusal repeated four hundred times is not four hundred lines.
_seen: dict[str, int] = {}

# A cap on how many *distinct* records are tracked. A tight policy denies a
# bounded set of things over and over, which is the case this exists for; an
# agent walking a large tree produces unbounded distinct records, and a log
# module must not be the thing that exhausts memory. Past the cap, nothing new
# is tracked and records are written as they arrive.
LIMIT = 10_000


def sink(target: bool | str | TextIO = True, writable: Iterable[str] | bool = ()) -> None:
    """Choose where records go: stderr, a file path, an open stream, or off.

    A path is opened through `record`, which refuses a link, a file with a
    second name, and a file inside `writable` (the agent's write grants).
    """
    global _where, _on, _lost, _path, _said
    if isinstance(_where, Lines):
        _lost += _where.finish()
        with contextlib.suppress(OSError):
            os.close(_where.fd)
    # What this log lost stays its own: said now, by its name, if `missing`
    # hasn't, and never counted as the next one's.
    if _path is not None and _lost > _said:
        _tell(_path, _lost - _said, None, hint=False)
    _where, _lost, _path, _said = None, 0, None, 0
    if target is False:
        _on = False
        return
    _on = True
    if target is True:
        _where = None  # resolved to stderr at write time
    elif isinstance(target, str):
        # Held open for the life of the process on purpose: this is a sink,
        # not a one-shot write, and reopening per record would lose ordering
        # between agents sharing a file. A copy of `record`'s descriptor, so
        # every writer in this process writes through the one file checked.
        _where = Lines(os.dup(record(target, writable)))
        _path = target
    else:
        _where = target


# The record's descriptor, per path, opened once by `record`, with the file's
# identity: a process that closes descriptors before sealing (`fds.shut`) may
# reuse the number for something else.
_held: dict[str, int] = {}
_ids: dict[str, tuple[int, int]] = {}
_where_of: dict[str, str] = {}


def record(path: str, writable: Iterable[str] | bool = ()) -> int:
    """The descriptor the record at `path` is written through, opened once.

    Every channel (this module's sink, the proxy's and the gate's denials)
    writes through this one descriptor, so they all write the file that was
    checked, and only it:

    - The folder is opened first and the file opened relative to it with
      `O_NOFOLLOW`: a link as the last component is refused (`ELOOP`), and a
      link swapped in for a folder after the check can't redirect the open,
      since what is checked is the folder actually opened.
    - The opened file must be a regular file with one name (`st_nlink == 1`):
      a hard link elsewhere would be a second way in.
    - The opened folder, by its real path, must be outside every `writable`
      grant: the agent could otherwise unlink the file and leave a forgery.

    Raises `ValueError` (`policy.Invalid`) with what to change.
    """
    from .error import Invalid

    key = os.path.abspath(os.path.expanduser(path))
    if key in _held:
        try:
            info = os.fstat(_held[key])
            if (info.st_dev, info.st_ino) == _ids[key]:
                _outside(path, _where_of[key], writable)  # the grants may be new since
                return _held[key]
        except OSError:
            pass
        # Closed since (or the number reused): open and check it again.
        del _held[key]
    folder, name = os.path.split(key)
    directory = os.open(folder or os.sep, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_CLOEXEC)
    fd, made = -1, False
    try:
        flags = os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC  # read too: `seal` hashes the file
        try:
            try:
                fd, made = os.open(name, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory), True
            except FileExistsError:
                fd = os.open(name, flags, dir_fd=directory)
        except OSError as error:
            if error.errno == errno.ELOOP:  # O_NOFOLLOW met a link
                raise Invalid(f"log: {path} is a link. hlyn writes the record only to a plain file; "
                              f"name a file, not a link.") from None
            raise
        where = _folder(directory, folder)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Invalid(f"log: {path} is not a regular file. Name a file.")
        if info.st_nlink != 1:
            raise Invalid(f"log: {path} has another name (a hard link), and the agent could write it "
                          f"through that one. Use a new file.")
        _outside(path, where, writable)
    except BaseException:
        if fd >= 0:
            os.close(fd)
            if made:  # don't leave an empty record behind where it was refused
                with contextlib.suppress(OSError):
                    os.unlink(name, dir_fd=directory)
        raise
    finally:
        os.close(directory)
    _held[key], _ids[key], _where_of[key] = fd, (info.st_dev, info.st_ino), where
    return fd


def release(path: str) -> None:
    """Close the record's descriptor `record` holds for `path`, once the run
    that wrote it is over and sealed: a process running many runs, each with
    a log of its own, kept one open per log (measured: one more per run, and
    macOS gives a process 256). A later write opens and checks it again."""
    key = os.path.abspath(os.path.expanduser(path))
    fd = _held.pop(key, None)
    _ids.pop(key, None)
    _where_of.pop(key, None)
    if fd is not None:
        with contextlib.suppress(OSError):
            os.close(fd)


def _outside(path: str, where: str, writable: Iterable[str] | bool) -> None:
    """Refuse a record whose folder (`where`, the one actually opened) the
    agent can write: it could delete the file and leave a forged one."""
    from .error import Invalid
    from .policy import under

    if writable is True:
        raise Invalid(f"log: the agent can write every folder (write=True), so it could replace "
                      f"{path}. Use a narrower write grant, or no log file.")
    root = next((item for item in writable or () if under(where, os.path.realpath(item))), None)
    if root:
        raise Invalid(f"log: {path} is inside {root}, which the agent can write: it could delete the "
                      f"record and leave a forged one in its place. "
                      f"Put the log outside every --write folder.")


def _folder(directory: int, fallback: str) -> str:
    """The real path of an open folder: the one actually opened, whatever a
    name for it leads to now."""
    if sys.platform == "linux":
        with contextlib.suppress(OSError):
            return os.readlink(f"/proc/self/fd/{directory}")
    if sys.platform == "darwin":
        import fcntl

        with contextlib.suppress(OSError, AttributeError):
            found = fcntl.fcntl(directory, fcntl.F_GETPATH, bytes(1024))
            return os.fsdecode(found.split(b"\0", 1)[0])
    return os.path.realpath(fallback)


def seal_file(path: str, writable: Iterable[str] | bool = ()) -> str:
    """Append a seal to the record at `path`, through the descriptor `record`
    checked, and return its hash (see `seal.py`). Raises `OSError`."""
    from . import seal as sealing

    return sealing.seal(record(path, writable))


def seal_at_exit(path: str, writable: Iterable[str] | bool = ()) -> None:
    """Seal the record at `path` when this process exits normally, through
    the descriptor `record` holds (for `hlyn.on()`: the process is confined
    by then, and couldn't open the file again). Not in a process forked from
    this one: its parent seals."""
    import atexit

    from . import seal as sealing  # now: once confined, the module may not be readable

    owner = os.getpid()

    def close() -> None:
        if os.getpid() != owner:
            return
        missing(path)
        try:
            sealing.seal(record(path, writable))
        except (OSError, ValueError) as exc:
            print(f"hlyn: the log {path} could not be sealed: {exc}", file=sys.stderr)

    atexit.register(close)


def missing(path: str, others: int = 0, hint: bool = True) -> int:
    """Say on stderr how many records never reached the log at `path`, if any,
    and return that: this process's, and `others` its helpers counted. `hint`
    off when what to do has been said."""
    global _said
    count, why = 0, None
    if path == _path:  # a log left behind said its own when it was left (`sink`)
        count, why = finish()
        count, _said = count - _said, count
    count += others
    if count:
        _tell(path, count, why, hint)
    return count


def _tell(path: str, count: int, why: OSError | None, hint: bool) -> None:
    print(f"hlyn: {count} record{'s were' if count > 1 else ' was'} not written to the log {path}"
          f"{f': {why.strerror}' if why is not None and why.strerror else ''}."
          + ("\n      Make room there, or log to another disk with --log PATH." if hint else ""),
          file=sys.stderr)


def off() -> None:
    """Stop recording."""
    global _on
    _on = False


def _often(kind: str, fields: dict[str, Any], seen: dict[str, int] | None = None) -> int | None:
    """How many times this exact record has been seen, or None to not track it.

    One startup under a tight policy refuses the same handful of things over
    and over -- the same missing config file, on every retry, in every worker.
    Written out in full that is hundreds of identical lines burying the three
    that differ, which is how a log stops being read.

    So a record is written on the 1st, 2nd, 4th, 8th, 16th ... occurrence, and
    counted silently in between. The shape of the problem is still visible, the
    running total is on every line that does get written, and nothing needs to
    survive to the end of the process for the log to be useful -- which matters
    here, because a process refused by seccomp is killed rather than exiting.
    """
    book = _seen if seen is None else seen
    key = json.dumps([kind, fields], sort_keys=True, default=str)
    if key not in book and len(book) >= LIMIT:
        return None
    count = book[key] = book.get(key, 0) + 1
    return count


def line(kind: str, fields: dict[str, Any], seen: dict[str, int], pid: int | None = None) -> str | None:
    """One record as a JSON line, or None when `_often` says to count it only.

    `seen` is the caller's own tally, so a process writing to several logs
    (hlyn's proxy, one per run) collapses repeats per log. `emit` is this
    with the module's own tally and sink.
    """
    count = _often(kind, fields, seen)
    if count is not None and count > 1 and count & (count - 1):
        return None  # not a power of two, so counted and not written
    row: dict[str, Any] = {"t": round(time.time(), 3), "kind": kind, "pid": pid or os.getpid()}
    row.update(fields)
    if count is not None and count > 1:
        row["seen"] = count
    return json.dumps(row, default=str)


def rollup(seen: dict[str, int], pid: int | None = None) -> list[str]:
    """One record per repeat whose last count was never written: `line`
    writes the 1st, 2nd, 4th, 8th ... occurrence, so a refusal seen 7 times
    last said 4. Written when a log is finished (a run's end), with the
    final count in `seen` and `final: true` (ares 2026-11-18, finding 43)."""
    out = []
    for key, count in seen.items():
        if count > 1 and count & (count - 1):
            try:
                kind, fields = json.loads(key)
            except (ValueError, TypeError):
                continue
            row: dict[str, Any] = {"t": round(time.time(), 3), "kind": kind, "pid": pid or os.getpid()}
            row.update(fields if isinstance(fields, dict) else {})
            row["seen"], row["final"] = count, True
            out.append(json.dumps(row, default=str))
    return out


def totals() -> dict[str, int]:
    """Every distinct record seen so far, and how often. For a final rollup."""
    return {key: count for key, count in _seen.items() if count > 1}


def emit(kind: str, **fields: Any) -> None:
    """Write one record. Never raises: logging must not break the agent.

    Repeats are collapsed rather than written out one by one; see `_often`.
    """
    if not _on:
        return

    # Never raises: a record that cannot be written must not take the agent
    # down with it. The boundary is what matters; the log is evidence about it.
    # What doesn't reach the log is counted (`finish`), never dropped unseen.
    global _lost
    try:
        text = line(kind, fields, _seen)
        if text is None:
            return
        stream = _where if _where is not None else sys.stderr
        stream.write(text + "\n")
        stream.flush()
    except Exception:  # noqa: BLE001 - whatever it was, this record is counted as lost and the agent goes on
        _lost += 1


def unwritten() -> int:
    """This process's records not in its log now: lost, or still waiting."""
    return _lost + (_where.lost + len(_where.waiting) if isinstance(_where, Lines) else 0)


def fresh() -> None:
    """In a process just forked: what waits is the parent's to write, not this one's."""
    global _where, _lost, _path, _said
    _where, _lost, _path, _said = None, 0, None, 0


def flush() -> None:
    """Try again what a full disk kept waiting. Never raises."""
    if isinstance(_where, Lines):
        _where.flush()


def stuck() -> tuple[float | None, str]:
    """When the oldest record a full disk keeps began to wait, and why it does."""
    if isinstance(_where, Lines) and _where.since is not None:
        return _where.since, (_where.error.strerror or "") if _where.error is not None else ""
    return None, ""


_heir: int | None = None  # where a process about to exec leaves what it couldn't write (`bequeath`)


def bequeath(fd: int) -> None:
    """Name the pipe whose reader writes what this process leaves (`leave`)."""
    global _heir
    _heir = fd


def present() -> None:
    """Tell the reader of `bequeath`'s pipe which process this is, for it to end
    (`full.py`): first on the pipe, before anything that may fail."""
    if _heir is not None:
        with contextlib.suppress(OSError):
            os.write(_heir, b"%d\n" % os.getpid())


def leave(path: str) -> None:
    """Before an exec, which would take them with it: hand the records a full
    disk kept waiting to the process that waits for this one, or, with none,
    say how many are lost."""
    global _heir
    flush()
    if _heir is None or not isinstance(_where, Lines):
        missing(path)
        return
    fd, _heir = _heir, None
    rows = _where.take()
    left = b"".join(rows)
    with contextlib.suppress(OSError):
        while left:
            left = left[os.write(fd, left):]
    if left:  # the reader is gone, or a pipe that won't wait is full: counted here
        _where.lost += left.count(b"\n")
        missing(path)
    with contextlib.suppress(OSError):
        os.close(fd)


def settle(path: str, rows: bytes, others: int = 0, writable: Iterable[str] | bool = ()) -> int:
    """Write `rows`, left by a process of this one's (`leave`), to the log at
    `path`, and return how many of the run's records never reached it: of
    these, and the `others` its helpers counted."""
    sink = Lines(os.dup(record(path, writable)))
    try:
        *whole, part = rows.split(b"\n")
        for row in whole:
            sink.write(row.decode("utf-8", "replace") + "\n")
        return sink.finish() + others + bool(part)
    finally:
        os.close(sink.fd)


def inherit(fd: int, rest: bytes) -> tuple[bytes, bool, int | None]:
    """Take the records another process left on the non-blocking `fd`
    (`leave`), whole lines, for this one to write; `rest` is the part of a line
    read before. Returns what is left of one, whether more may have come (not
    its end only: a process that outlives the one that left them may hold the
    pipe open), and the process `present` named, if it has."""
    try:
        data = os.read(fd, 65536)
    except BlockingIOError:
        return rest, False, None
    if not data:
        return rest, False, None
    *rows, rest = (rest + data).split(b"\n")
    named = int(rows.pop(0)) if rows and rows[0].isdigit() else None
    if isinstance(_where, Lines):
        for row in rows:
            _where.write(row.decode("utf-8", "replace") + "\n")
        _where.flush()
    return rest, True, named


def finish() -> tuple[int, OSError | None]:
    """A last try at what waits; how many of this process's records were never
    written, and why the last of them wasn't."""
    if isinstance(_where, Lines):
        return _lost + _where.finish(), _where.error
    return _lost, None


def fileno() -> int | None:
    """The descriptor records go to, for handing to a helper process.

    `None` when recording is off. Raises `ValueError` when the sink is a
    stream with no descriptor (an `io.StringIO`), which another process
    cannot write to.
    """
    if not _on:
        return None
    stream = _where if _where is not None else sys.stderr
    try:
        return int(stream.fileno())
    except (AttributeError, OSError, ValueError):
        raise ValueError("the log is an in-memory stream") from None


def _shape(value: Any) -> Any:
    """Render a policy field compactly, without leaking a huge path list."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, tuple):
        items = [item if isinstance(item, (str, int)) else str(item) for item in value]
        return items if len(items) <= 12 else [*items[:12], f"+{len(items) - 12} more"]
    return value


def seal(policy: Any, backend: str, level: Any, tmp: str | None = None, **more: Any) -> None:
    """Record the boundary that was applied. The one record that always matters.

    `more` carries what host mode adds (design 4.6): the proxy's address, the
    helpers' pids, and whether its denials can reach this log.
    """
    emit(
        "seal",
        backend=backend.rsplit(".", 1)[-1],
        level=level,
        read=_shape(policy.read),
        write=_shape(policy.write),
        exec=_shape(policy.exec),
        net=_shape(policy.net),
        env=_shape(policy.env),
        tmp=tmp,
        effective=_effective(policy),
        **more,
    )


def _effective(policy: Any) -> dict[str, Any]:
    """Every path the kernel was told to allow, in full: what was typed plus
    what hlyn adds on its own (the runtime, the network's files, `tmp`). The
    typed fields above say what was asked for; this says what was granted, so
    a reader of the record never has to trust that the two are the same."""
    out: dict[str, Any] = {}
    for name in ("reads", "writes"):
        try:
            found = getattr(policy, name)()
        except Exception as error:  # noqa: BLE001 - the record must still be written
            found = f"unknown: {error}"
        out[name.removesuffix("s")] = found if found is True or isinstance(found, str) else list(found)
    return out


def deny(what: str, why: str, **fields: Any) -> None:
    """Record something this library refused."""
    emit("deny", what=what, why=why, **fields)


def allow(what: str, **fields: Any) -> None:
    """Record something this library permitted."""
    emit("allow", what=what, **fields)
