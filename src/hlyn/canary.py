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
import os
import secrets
import shutil
import subprocess
import tempfile
import time
from collections.abc import Iterable

_CHECK_NONE, _CHECK_PATH, _NO_REPORT = 0, 1, 0x40000000

PLACES = ("~/Library/Caches/hlyn/runs", "$TMPDIR/hlyn-runs", "/private/tmp/hlyn-runs-$UID")


def _api() -> ctypes.CDLL:
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    lib.sandbox_check.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
    lib.sandbox_check.restype = ctypes.c_int
    return lib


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


class Canary:
    """One run's canary and twin, in a folder no grant covers."""

    def __init__(self, folder: str) -> None:
        self.folder = folder
        self.path = os.path.join(folder, "canary")
        self.twin = os.path.join(folder, "twin")
        self.inodes: tuple[int, int] = (0, 0)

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
            while lib.sandbox_check(probe.pid, None, _CHECK_NONE) != 1:  # not confined yet: still starting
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
