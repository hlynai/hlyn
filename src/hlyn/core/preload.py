# SPDX-License-Identifier: Apache-2.0
"""Hearing refusals on Linux: a preloaded library and a named pipe.

Landlock's own records go to kernel audit, which needs root and is usually
missing in containers; a seccomp supervisor would sit on every `open`. So
`hlyn run` preloads `libhlyn_report.so` (built from `native/report`) into the
command and everything it starts. It wraps the C library calls the boundary
can refuse and, when one fails with `EACCES` or `EPERM`, writes one line to a
named pipe this side owns. A call that succeeds costs one comparison.

What it cannot hear, so the report never implies otherwise: statically linked
programs (most Go binaries) do not load it; a program that clears its own
environment stops passing it on; `system()` and `popen()` start their shell
through glibc internals it cannot see.

What it hears comes from inside the confined program, which can write anything
to its end of the pipe. Every line is parsed strictly, bounded in size and
number, and then checked against the policy by `Report` before it is believed.
"""

from __future__ import annotations

import contextlib
import os
import re
import select
import shutil
import tempfile
from collections.abc import Mapping
from typing import Any

from ..policy import Policy
from ..report import Denial

__all__ = ["Listener", "beside", "find", "parse", "unheard"]

NAME = "libhlyn_report.so"
VAR = "HLYN_REPORT"  # must match native/report/src/send.rs
ALL = "HLYN_REPORT_ALL"  # likewise: tell allowed calls too (hlyn watch)

# A record is at most PIPE_BUF bytes, written at once (native/report line.rs
# CAP), so a longer line is not one. The pipe is writable by the command, so
# anything may arrive; what isn't a record is counted (`junk`), never allowed
# to cost a real one (ares 2026-11-18, findings 9, 24, 29).
LINE = 4096
START = b"hlyn1\t"  # how a record starts; its fields can't hold a tab

KINDS = frozenset({"read", "write", "exec", "net", "bind"})
OP = re.compile(rb"^[a-z_0-9]{1,24}$")
ESCAPE = re.compile(rb"%([0-9A-F]{2})")
WELL = re.compile(rb"(?:[^%]|%[0-9A-F]{2})*", re.DOTALL)


def find() -> str | None:
    """Where the reporting library is, if it was built or installed."""
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(os.path.dirname(os.path.dirname(here)))
    places = [os.path.join(here, NAME)]  # installed alongside the package
    shim = os.environ.get("HLYN_SHIM")
    if shim:
        places.append(os.path.join(os.path.dirname(shim), NAME))
    places.append(os.path.join(root, "native", "report", "target", "release", NAME))  # built here
    for place in places:
        if os.path.isfile(place):
            return os.path.realpath(place)
    return None


def unheard(path: str, depth: int = 0) -> str | None:
    """Why the reporter can't hear the program at `path`, or None if it can.

    The reporter is a 64-bit library preloaded by the dynamic loader, and it
    hears C library calls. So it never loads into a program with no loader
    (statically linked) or a 32-bit one, and hears little of a Go program,
    which makes most system calls itself. A script is the program its `#!`
    line names, followed as the kernel does (4 levels). Said in the report so
    silence never reads as "nothing was refused" (ares 2026-11-18, finding
    36). Headers only are read; a small reader of our own, as hlyn has no
    dependencies (`pyelftools` would be one, for a few dozen lines).
    """
    import struct

    try:
        with open(path, "rb") as fh:
            head = fh.read(256)
            if head[:2] == b"#!":
                return _script(path, head, depth)
            if head[:4] != b"\x7fELF" or len(head) < 52:
                return None
            if head[4] == 1:
                return "a 32-bit program"
            if head[4] != 2 or len(head) < 64:
                return "a program hlyn could not read to check"
            order = "<" if head[5] == 1 else ">"
            phoff, shoff = struct.unpack_from(order + "QQ", head, 32)
            phsize, phnum, shsize, shnum, shstr = struct.unpack_from(order + "HHHHH", head, 54)
            if not 0 < phnum <= 4096 or phsize < 4:
                return "a program hlyn could not read to check"
            fh.seek(phoff)
            table = fh.read(phsize * phnum)
            if len(table) < phsize * phnum:
                return "a program hlyn could not read to check"
            kinds = {struct.unpack_from(order + "I", table, i * phsize)[0] for i in range(phnum)}
            if 3 not in kinds:  # PT_INTERP
                return "statically linked"
            if _go(fh, order, shoff, shsize, shnum, shstr):
                return "a Go program, which makes its own system calls"
    except PermissionError:
        return "a program hlyn could not read to check"
    except (OSError, struct.error):
        return None
    return None


def _script(path: str, head: bytes, depth: int) -> str | None:
    """`unheard` for the interpreter a `#!` line names (`env NAME` looked up)."""
    if depth >= 4:
        return None
    words = head[2:].split(b"\n", 1)[0].decode("utf-8", "replace").split()
    if not words:
        return None
    program = words[0]
    if os.path.basename(program) == "env":
        rest = [w for w in words[1:] if not w.startswith("-") and "=" not in w]
        if not rest:
            return None
        program = shutil.which(rest[0]) or ""
    if not program or not os.path.isabs(program):
        return None
    why = unheard(program, depth + 1)
    if why is None:
        return None
    return why if why.startswith("run by ") else f"run by {program}, {why}"


def _go(fh: Any, order: str, shoff: int, shsize: int, shnum: int, shstr: int) -> bool:
    """Whether the ELF file has Go's build-info section (`.go.buildinfo`)."""
    import struct

    if not (0 < shnum <= 4096 and shsize >= 64 and shstr < shnum):
        return False
    fh.seek(shoff)
    table = fh.read(shsize * shnum)
    if len(table) < shsize * shnum:
        return False
    names_at, names_size = struct.unpack_from(order + "QQ", table, shstr * shsize + 24)
    if names_size > 1 << 20:
        return False
    fh.seek(names_at)
    names = fh.read(names_size)
    for i in range(shnum):
        start = struct.unpack_from(order + "I", table, i * shsize)[0]
        if names[start:start + 14] == b".go.buildinfo\0":
            return True
    return False


def beside(lib: str, box: str) -> str:
    """The library, copied into the run's own folder where it can map.

    Run as root, the command has none of root's powers (caps.py), so it can't
    open a library under a folder only its owner can search: `sudo hlyn run`
    with hlyn in a user's environment under an Ubuntu home (mode 750). ld.so
    then says only "cannot be preloaded ... ignored" and every refusal goes
    unheard (HL-108). The run's folder is the command's own, as the pipe in
    it is. On a noexec mount a library can't be mapped, so the original
    stays, and so it does if the copy can't be made."""
    try:
        if os.statvfs(box).f_flag & os.ST_NOEXEC:
            return lib
        copy = os.path.join(box, NAME)
        shutil.copyfile(lib, copy)
        os.chmod(copy, 0o500)
    except OSError:
        return lib
    return copy


def _widen(value: tuple[str, ...] | bool, item: str) -> tuple[str, ...] | bool:
    if value is True:
        return True
    return (*(value or ()), item)


def _unescape(field: bytes) -> bytes | None:
    """Undo the library's `%XX` escaping, or None if the field is malformed."""
    if b"%" not in field:
        return field
    # A `%` that does not start a valid escape did not come from the library.
    if not WELL.fullmatch(field):
        return None
    return ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]), field)


def parse(line: bytes, uses: bool = False) -> Denial | None:
    """One record, or None for anything that is not exactly one.

    `hlyn1 kind op errno target pid comm cut count`, tab-separated. A refusal
    carries errno 1 or 13; with `uses` (`hlyn watch`), only a call that was
    allowed (errno 0) is accepted instead, so neither kind can pass for the
    other.
    """
    fields = line.split(b"\t")
    if len(fields) != 9 or fields[0] != b"hlyn1":
        return None
    _, kind, op, err, target, pid, comm, cut, count = fields
    try:
        name = kind.decode("ascii")
    except UnicodeDecodeError:
        return None
    if name not in KINDS or not OP.match(op):
        return None
    if err not in ((b"0",) if uses else (b"1", b"13")) or cut not in (b"0", b"1"):
        return None
    if not (pid.isdigit() and len(pid) <= 10 and count.isdigit() and len(count) <= 10):
        return None
    who = _unescape(comm)
    what = _unescape(target)
    if who is None or what is None or len(who) > 64 or not what:
        return None
    return Denial(
        kind=name,
        target=os.fsdecode(what),
        op=op.decode("ascii"),
        by=os.fsdecode(who),
        pid=int(pid),
        count=max(1, int(count)),
        source="program",
    )


class Listener:
    """Reads refusal records from a named pipe the command writes to."""

    source = "program"
    tag: str | None = None

    def __init__(self, uses: bool = False) -> None:
        self.uses = uses  # hlyn watch: hear what was allowed, not what was refused
        self.why: str | None = None
        self.lib = find()
        self.box: str | None = None
        self.pipe: str | None = None
        self._r = -1
        self._w = -1
        self._rest = b""
        self.junk = 0  # lines that weren't records, or held junk before one
        if self.lib is None:
            self.why = (
                f"{NAME} was not found; build it with `cargo build --release` in native/report"
            )
            return
        try:
            self.box = tempfile.mkdtemp(prefix="hlyn-report-")  # 0700
            self.pipe = os.path.join(self.box, "pipe")
            os.mkfifo(self.pipe, 0o600)
            self._r = os.open(self.pipe, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
            # Held open for the whole run. Writers come and go, one per
            # record; without a writer of our own, the reading end would see
            # end-of-file between records and select would spin on it.
            self._w = os.open(self.pipe, os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC)
            # Writers never block, so a full pipe loses records. 64 KiB is the
            # default -- a few hundred records -- which a burst from many
            # threads outruns between two reads. 1 MiB is the most an
            # unprivileged process may ask for.
            with contextlib.suppress(OSError, AttributeError):
                import fcntl

                fcntl.fcntl(self._r, fcntl.F_SETPIPE_SZ, 1 << 20)  # type: ignore[attr-defined,unused-ignore]  # Linux only
        except OSError as exc:
            self.why = f"the report pipe could not be created ({exc.strerror})"
            self.close()
            self.lib = None
            return
        self.lib = beside(self.lib, self.box)

    def grant(self, plan: Policy) -> Policy:
        """The library must be readable to load, and the pipe writable.

        Both are single files hlyn created or ships, and both appear in the
        seal record like any other grant.
        """
        if self.lib is None or self.pipe is None:
            return plan
        return plan.with_(read=_widen(plan.read, self.lib), write=_widen(plan.write, self.pipe))

    def env(self, keep: Mapping[str, str]) -> dict[str, str]:
        if self.lib is None or self.pipe is None:
            return {}
        theirs = keep.get("LD_PRELOAD")
        out = {
            "LD_PRELOAD": f"{self.lib}:{theirs}" if theirs else self.lib,
            VAR: self.pipe,
        }
        if self.uses:
            out[ALL] = "1"
        return out

    def start(self) -> None:
        pass

    def fileno(self) -> int | None:
        return self._r if self._r >= 0 else None

    def read(self) -> list[Denial]:
        out: list[Denial] = []
        if self._r < 0:
            return out
        for _ in range(64):  # bounded work per wake-up; the loop comes back
            try:
                chunk = os.read(self._r, 65536)
            except BlockingIOError:
                break
            except OSError:
                break
            if not chunk:
                break
            data = self._rest + chunk
            *lines, self._rest = data.split(b"\n")
            if len(self._rest) > LINE:
                # No record is this long; keep only what could start one.
                self.junk += 1
                at = self._rest.rfind(START)
                self._rest = self._rest[at:] if at >= 0 and len(self._rest) - at <= LINE else b""
            for line in lines:
                found = self._record(line)
                if found is not None:
                    out.append(found)
        return out

    def _record(self, line: bytes) -> Denial | None:
        """The record a line ends with. A record is one write, so anything in
        front of it was written by someone else without a newline: junk the
        command left to swallow the next real record. The record is the text
        after the last `START`, which no field of one can hold."""
        at = line.rfind(START)
        if at < 0:
            self.junk += 1
            return None
        if at > 0:
            self.junk += 1
            line = line[at:]
        found = parse(line, self.uses) if len(line) < LINE else None
        if found is None:
            self.junk += 1
        return found

    def finish(self) -> list[Denial]:
        """What is still in the pipe once the command has exited."""
        out = self.read()
        if self._r >= 0:
            # A child that outlived the command may be mid-write; a moment is
            # enough for what was already on its way.
            with contextlib.suppress(OSError):
                select.select([self._r], [], [], 0.05)
            out.extend(self.read())
        if self.junk and not self.why:
            # Only hlyn's library writes records here; anything else came from
            # the command itself, which could as well have written false ones.
            self.why = (f"something in the command wrote {self.junk} line{'s' if self.junk != 1 else ''} "
                        "to hlyn's report pipe, so some entries may be its own")
        return out

    def close(self) -> None:
        for fd in (self._r, self._w):
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
        self._r = self._w = -1
        if self.box:
            shutil.rmtree(self.box, ignore_errors=True)
            self.box = None
