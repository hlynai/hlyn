# SPDX-License-Identifier: Apache-2.0
"""`waitid` for one named child, where Python has none (HL-117).

hlyn holds the command, exited, unreaped, so its process group stays its own
while what the command left is ended (`pgroup`): that takes `waitid` with
WNOWAIT, which sees an exit without reaping it. Python has `os.waitid` on
Linux, and on macOS only from 3.13 (gh-113536: it had been hidden there for
problems in macOS 10.8 and older, not today's); hlyn supports 3.10. On macOS
before 3.13 this calls the C library's own `waitid` through ctypes, the call
3.13's `os.waitid` makes. kqueue's NOTE_EXIT sees exits too, but not stops,
which hlyn must also tell (Ctrl-Z), so it can't stand in.

macOS's `siginfo_t` (sys/signal.h): 104 bytes, the fields read at 0, 4, 8,
12, 16 and 20 on arm64 and x86_64 alike (measured with the SDK, 2026-12-02).
macOS answers a wait for exits with a stopped child too (CLD_STOPPED; CPython
gh-158287 and dotnet/runtime work around the same): callers read `si_code`.

Only one child, by pid: a wait that takes any child, or a group's, would
take the held one (tests/test_waits.py)."""

from __future__ import annotations

import ctypes
import errno
import os
import sys
from collections.abc import Callable
from typing import Any, NamedTuple


class Result(NamedTuple):
    """As `os.waitid_result`."""

    si_pid: int
    si_uid: int
    si_signo: int
    si_status: int
    si_code: int


class _Info(ctypes.Structure):
    _fields_ = [("si_signo", ctypes.c_int), ("si_errno", ctypes.c_int), ("si_code", ctypes.c_int),
                ("si_pid", ctypes.c_int), ("si_uid", ctypes.c_uint), ("si_status", ctypes.c_int),
                ("rest", ctypes.c_byte * 80)]


def _libc() -> Callable[..., int] | None:
    """macOS's own `waitid`, or None where it can't be called as above."""
    if sys.platform != "darwin" or ctypes.sizeof(_Info) != 104:
        return None
    try:
        found = ctypes.CDLL(None, use_errno=True).waitid
    except (OSError, AttributeError):
        return None
    found.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.POINTER(_Info), ctypes.c_int]
    found.restype = ctypes.c_int
    call: Callable[..., int] = found
    return call


# An exit's `si_code`s: macOS answers a wait for exits with a stopped child
# too (CLD_STOPPED), which is none.
EXITS = {getattr(os, name) for name in ("CLD_EXITED", "CLD_KILLED", "CLD_DUMPED") if hasattr(os, name)}

_OWN: Callable[..., Any] | None = getattr(os, "waitid", None)
_C = None if _OWN is not None else _libc()
AVAILABLE = _OWN is not None or _C is not None  # an exit can be seen without reaping it


def by_libc(pid: int, options: int, call: Callable[..., int] | None = None) -> Result | None:
    """`waitid(P_PID, pid, &info, options)` from the C library: None where
    WNOHANG found nothing (`si_pid` 0); an error as `OSError` (ECHILD:
    `ChildProcessError`), EINTR tried again."""
    call = call or _C or _libc()
    if call is None:
        raise OSError(errno.ENOSYS, "waitid can't be called here")
    info = _Info()
    while call(os.P_PID, pid, ctypes.byref(info), options) != 0:
        err = ctypes.get_errno()
        if err != errno.EINTR:
            raise OSError(err, os.strerror(err))
    if info.si_pid == 0:
        return None
    return Result(info.si_pid, info.si_uid, info.si_signo, info.si_status, info.si_code)


def child(pid: int, options: int) -> Any:
    """`os.waitid(os.P_PID, pid, options)`, where Python has it or not: a
    result with `si_pid`, `si_code`, `si_status`, or None (WNOHANG, nothing
    to report). One child only: `pid` 0 or below is refused."""
    if pid <= 0:
        raise ValueError(f"waitid takes one child, by its pid, not {pid}")
    if _OWN is not None:
        return _OWN(os.P_PID, pid, options)
    return by_libc(pid, options)
