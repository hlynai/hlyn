# SPDX-License-Identifier: Apache-2.0
"""macOS: telling a run's processes from every other, with a file only they may read.

macOS has no process tree hlyn can hold: a program the command detaches
(`setsid` and a double fork) becomes launchd's, and nothing ties it to the run
but its Seatbelt profile, which it can't shed or stack (measured,
DESIGN-resource-limits.md §5). So each run grants reading one file of its own,
the canary, and not its twin beside it; a process is the run's when
`sandbox_check` says it may read the canary and may not read the twin
(measured: 1 of 402 processes, the run's detached grandchild, in 8 ms).

Both files sit in a folder of the run's own, outside every read and write
grant (T11): a grant covering the twin would let every confined process of
the user's own (39 App-Sandboxed apps, measured) pass for the run's, and a
write grant would let the agent delete or replace either. A folder covered is
passed over for the next place; with none left, the run can't be told apart,
and says so. The files' inodes are kept: before every use both must still be
the ones made (`intact`), or nothing is told by them.

`sandbox_check` is a private Apple interface, like `sandbox_init`: a change in
macOS is caught by `selftest`, which checks a throwaway process given the
run's own profile.
"""

from __future__ import annotations

import contextlib
import ctypes
import functools
import os
import secrets
import shutil
import struct
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterable
from typing import NamedTuple

_CHECK_NONE, _CHECK_PATH, _NO_REPORT = 0, 1, 0x40000000

# proc_pidinfo flavours and their structs' sizes (<sys/proc_info.h>).
_BSDINFO, _BSDINFO_SIZE = 3, 136  # struct proc_bsdinfo
_UNIQUE, _UNIQUE_SIZE = 17, 56  # struct proc_uniqidentifierinfo

PLACES = ("~/Library/Caches/hlyn/runs", "$TMPDIR/hlyn-runs", "/private/tmp/hlyn-runs-$UID")


def _api() -> ctypes.CDLL:
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    lib.sandbox_check.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
    lib.sandbox_check.restype = ctypes.c_int
    lib.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    return lib


class Ident(NamedTuple):
    """Who a process is: its user, when it started (microseconds since the
    epoch), and its unique id, which the kernel never gives another process
    while the machine is up (a pid it reuses within a second)."""

    uid: int
    start: int
    unique: int
    name: str


def pids(api: ctypes.CDLL | None = None) -> list[int]:
    """Every process on the machine now."""
    lib = api or _api()
    room = lib.proc_listallpids(None, 0) + 64
    found = (ctypes.c_int * room)()
    count = lib.proc_listallpids(found, ctypes.sizeof(found))
    return [pid for pid in found[:max(count, 0)] if pid > 0]


def ident(pid: int, api: ctypes.CDLL | None = None) -> Ident | None:
    """Who `pid` is now, or None if it is gone, has exited (proc_pidinfo
    answers nothing for a zombie: measured), or is not this user's to ask."""
    lib = api or _api()
    bsd = ctypes.create_string_buffer(_BSDINFO_SIZE)
    unique = ctypes.create_string_buffer(_UNIQUE_SIZE)
    if (lib.proc_pidinfo(pid, _BSDINFO, 0, bsd, _BSDINFO_SIZE) != _BSDINFO_SIZE
            or lib.proc_pidinfo(pid, _UNIQUE, 0, unique, _UNIQUE_SIZE) != _UNIQUE_SIZE):
        return None
    uid = struct.unpack_from("<I", bsd.raw, 20)[0]
    seconds, micro = struct.unpack_from("<QQ", bsd.raw, 120)
    name = bsd.raw[64:96].split(b"\0", 1)[0].decode("utf-8", "backslashreplace")
    return Ident(uid, seconds * 1_000_000 + micro, struct.unpack_from("<Q", unique.raw, 16)[0], name)


def same(pid: int, was: Ident, api: ctypes.CDLL | None = None) -> bool:
    """Whether `pid` is still the process `was` described: checked before
    every signal, so a pid the kernel has given to another is never sent one."""
    now = ident(pid, api)
    return now is not None and (now.uid, now.start, now.unique) == (was.uid, was.start, was.unique)


def _place(name: str) -> str:
    name = name.replace("$TMPDIR", tempfile.gettempdir().rstrip("/")).replace("$UID", str(os.getuid()))
    return os.path.realpath(os.path.expanduser(name))


def _covered(folder: str, grants: Iterable[str] | bool) -> str | None:
    """The grant that covers `folder` (it, or a folder above it), if any."""
    from .policy import under

    if grants is True:
        return "everything"
    if grants is False:
        return None
    for grant in grants:
        if under(folder, os.path.realpath(grant)):
            return grant
    return None


def send(pid: int, was: Ident, number: int, api: ctypes.CDLL | None = None,
         member: Callable[[int], bool] | None = None) -> bool:
    """Signal `pid` only while it is the process `was` described and, given
    `member`, while the run's canary still tells it as the run's: asked again
    at the signal, so no mistake in choosing the targets can reach a process
    outside the run (2026-11-28: a mutant of `sweep`'s test killed every
    process of the user, GitHub's runner agent among them), and never one
    that isn't confined. Whether it was sent."""
    if not same(pid, was, api):
        return False
    if member is not None and not member(pid):
        return False
    # And never an unconfined process: every process of a run is confined,
    # the user's own programs (a terminal, an editor, a CI runner's agent)
    # aren't. Asked here on its own, not through `member`, so that one fault
    # there can't open both checks.
    if (api or _api()).sandbox_check(pid, None, _CHECK_NONE) != 1:
        return False
    try:
        os.kill(pid, number)
    except ProcessLookupError:
        return False
    return True


OWNER = "owner"  # in each run's folder: the pid, uid, start and unique id of the hlyn that made it
STALE = 24 * 3600  # a folder with no owner file (an older hlyn's) is swept once this old


def _owner(folder: str) -> tuple[int, Ident] | None:
    try:
        with open(os.path.join(folder, OWNER)) as fh:
            pid, uid, start, unique = (int(word) for word in fh.read().split())
    except (OSError, ValueError):
        return None
    return pid, Ident(uid, start, unique, "")


def sweep(api: ctypes.CDLL | None = None) -> list[str]:
    """Before a run: what runs killed outright left (kill -9 mid-stop leaves
    their programs frozen), found by their folders whose hlyn is gone. Each
    program its canary still tells is killed, then the folder is removed.
    What was done, as one row (none when nothing was left); never raises."""
    lib = api or _api()
    done: list[str] = []  # the programs ended
    runs = 0
    for name in PLACES:
        base = _place(name)
        try:
            folders = [os.path.join(base, entry) for entry in os.listdir(base)]
        except OSError:
            continue
        for folder in folders:
            owner = _owner(folder)
            if owner is not None and same(owner[0], owner[1], lib):
                continue  # its run is still going
            left = Canary(folder)
            told = []
            with contextlib.suppress(OSError):
                left.inodes = (os.stat(left.path).st_ino, os.stat(left.twin).st_ino)
                for pid in pids(lib):
                    who = ident(pid, lib)
                    mine = who is not None and who.uid == os.getuid() and pid != os.getpid()
                    if mine and who is not None and left.member(pid, lib):
                        told.append((pid, who))
            if owner is None:
                with contextlib.suppress(OSError):
                    if time.time() - os.stat(folder).st_mtime < STALE:
                        # No owner file yet: a run starting this moment (its folder
                        # is made before the file is written, HL-99) or an older
                        # hlyn's whose run may still be going. Left until stale.
                        continue
            ended = [f"{who.name} (pid {pid})" for pid, who in told
                     if send(pid, who, 9, lib, member=functools.partial(left.member, api=lib))]
            left.remove()
            runs += 1
            done.extend(ended)
    if not runs:
        return []
    said = f"cleaned up after {runs} run{'s' if runs != 1 else ''} killed outright"
    if done:
        programs = f"{len(done)} program{'s' if len(done) != 1 else ''}"
        said += f", ending {programs} left frozen: {', '.join(done[:5])}"
    return [said]


class Canary:
    """One run's canary and twin, in a folder no grant covers."""

    def __init__(self, folder: str) -> None:
        self.folder = folder
        self.path = os.path.join(folder, "canary")
        self.twin = os.path.join(folder, "twin")
        self.inodes: tuple[int, int] = (0, 0)
        self.tested: list[str | None] = []  # the self-test's answer, once asked
        self.told: dict[tuple[int, int], Ident | None] = {}  # (pid, unique id): who, if the run's

    def send(self, pid: int, was: object, number: int) -> bool:
        """`send`, for `tree.stop`: only to a process this canary still tells."""
        return isinstance(was, Ident) and send(pid, was, number, member=self.member)

    @staticmethod
    def named(pid: int) -> str:
        who = ident(pid)
        return f"{who.name if who else '?'} (pid {pid})"

    def members(self, profile: str, api: ctypes.CDLL | None = None,
                found_one: Callable[[int, Ident], object] | None = None) -> list[tuple[int, Ident]] | str:
        """The run's live processes (this user's, confined, told by the
        canary), each with who it is; or why they can't be told. The
        self-test runs before the first scan; the files are checked after
        each (a file made again has another inode, so a change before the
        scan is still seen after it). `found_one` is called on each the moment
        it is told: a link of a fork-and-exit chain lives a few hundred
        microseconds, less than a scan of every process takes."""
        lib = api or _api()
        if not self.tested:
            self.tested.append(self.selftest(profile, lib))
        if self.tested[0] is not None:
            return f"can't tell the run's processes: {self.tested[0]}"
        found = []
        unique = ctypes.create_string_buffer(_UNIQUE_SIZE)
        for pid in pids(lib):
            # Each process is asked about once: by pid and unique id, which no
            # other process has while the machine is up. A scan must be fast to
            # catch a chain whose every link lives under a millisecond.
            if pid == os.getpid() or lib.proc_pidinfo(pid, _UNIQUE, 0, unique, _UNIQUE_SIZE) != _UNIQUE_SIZE:
                continue
            key = (pid, struct.unpack_from("<Q", unique.raw, 16)[0])
            if key not in self.told:
                who = ident(pid, lib)
                ours = who is not None and who.uid == os.getuid()
                if ours and lib.sandbox_check(pid, None, _CHECK_NONE) != 1:
                    # Not confined yet: hlyn's own child, between fork and
                    # sandbox_init, is the run's a moment later (a process keeps
                    # its unique id through exec). Asked again at the next scan;
                    # confinement can't be undone, so every other answer stays.
                    continue
                mine = ours and self.member(pid, lib)
                self.told[key] = who if mine else None
            told = self.told[key]
            if told is not None:
                found.append((pid, told))
                if found_one is not None:
                    found_one(pid, told)
        if not self.intact():
            return "can't tell the run's processes: its canary files were changed or removed"
        return found

    @classmethod
    def make(cls, reads: Iterable[str] | bool, writes: Iterable[str] | bool) -> Canary | str:
        """The run's canary, in the first of `PLACES` that no grant in
        `reads` or `writes` covers. Why not, if none."""
        passed = []
        for name in PLACES:
            base = _place(name)
            grant = _covered(base, reads) or _covered(base, writes)
            if grant is not None:
                passed.append(f"{name} (under {grant})")
                continue
            try:
                os.makedirs(base, mode=0o700, exist_ok=True)
                folder = tempfile.mkdtemp(prefix=f"{secrets.token_hex(4)}-", dir=base)
            except OSError as exc:
                passed.append(f"{name} ({exc.strerror or exc})")
                continue
            made = cls(folder)
            for path in (made.path, made.twin):
                os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            made.inodes = (os.stat(made.path).st_ino, os.stat(made.twin).st_ino)
            me = ident(os.getpid())
            if me is not None:  # who made it, for `sweep` once that one is gone
                with open(os.path.join(folder, OWNER), "x") as fh:
                    fh.write(f"{os.getpid()} {me.uid} {me.start} {me.unique}\n")
            return made
        return "no folder outside the run's grants for its canary: " + "; ".join(passed)

    def intact(self) -> bool:
        """Both files are the ones made: else nothing can be told by them."""
        try:
            return (os.stat(self.path).st_ino, os.stat(self.twin).st_ino) == self.inodes
        except OSError:
            return False

    def member(self, pid: int, api: ctypes.CDLL | None = None) -> bool:
        """Whether `pid` is confined, may read the canary and may not read the twin."""
        lib = api or _api()
        if lib.sandbox_check(pid, None, _CHECK_NONE) != 1:
            return False
        flags = _CHECK_PATH | _NO_REPORT
        return bool(lib.sandbox_check(pid, b"file-read-data", flags, self.path.encode()) == 0
                    and lib.sandbox_check(pid, b"file-read-data", flags, self.twin.encode()) == 1)

    def selftest(self, profile: str, api: ctypes.CDLL | None = None) -> str | None:
        """Give a throwaway process the run's own profile, and check that it
        is a member and an unconfined process is not. None when both hold,
        else what failed."""
        lib = api or _api()
        if not self.intact():
            return "its canary files were changed or removed"
        # The run's profile, and running /bin/sleep (it may grant no program):
        # a later rule wins in a profile, and this one names only that file.
        sleeps = profile + '\n(allow process-exec file-read* (literal "/bin/sleep"))\n'
        try:
            probe = subprocess.Popen(  # noqa: S603 - fixed program; the profile is hlyn's own
                ["/usr/bin/sandbox-exec", "-p", sleeps, "/bin/sleep", "30"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        except OSError as exc:
            return f"sandbox-exec would not start: {exc.strerror or exc}"
        try:
            end = time.monotonic() + 5
            # Asked only once it is /bin/sleep under the profile: before the
            # exec it is sandbox-exec, which may read as confined while it
            # fails on a bad profile (3 of 60 then said "isn't told", measured).
            while not (lib.sandbox_check(probe.pid, None, _CHECK_NONE) == 1
                       and (ident(probe.pid, lib) or Ident(0, 0, 0, "")).name == "sleep"):
                if probe.poll() is not None or time.monotonic() > end:
                    err = probe.stderr.read().decode(errors="replace").strip() if probe.stderr else ""
                    return f"a process given the run's profile didn't start: {err[-200:] or probe.returncode}"
                time.sleep(0.002)
            told = self.member(probe.pid, lib)
            if probe.poll() is not None:
                err = probe.stderr.read().decode(errors="replace").strip() if probe.stderr else ""
                return f"a process given the run's profile exited: {err[-200:] or probe.returncode}"
            if not told:
                return "a process given the run's profile isn't told as the run's (sandbox_check changed?)"
            if self.member(os.getpid(), lib):
                return "an unconfined process is told as the run's (sandbox_check changed?)"
        finally:
            probe.kill()
            probe.wait()
        return None

    def remove(self) -> None:
        with contextlib.suppress(OSError):
            shutil.rmtree(self.folder)
