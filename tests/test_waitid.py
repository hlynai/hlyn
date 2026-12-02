# SPDX-License-Identifier: Apache-2.0
"""hlyn's waitid for one child (`hlyn.waitid`, HL-117): Python's own where
it has one, the C library's through ctypes on macOS before Python 3.13.

Each case is a real child in a known state, asked through every way this
machine has: on macOS 3.13 and later both, so the C library's answer is
checked against Python's field by field (a wrong layout of `siginfo_t`
reads the wrong numbers); on 3.10-3.12 the C library's alone, against the
values the case knows."""

from __future__ import annotations

import errno
import os
import signal
import sys
import time

import pytest
from conftest import peekable

from hlyn import waitid

pytestmark = pytest.mark.skipif(not peekable(), reason="no waitid on this system")


def ways() -> list[tuple[str, object]]:
    """Every waitid this machine has, by name."""
    found: list[tuple[str, object]] = []
    if hasattr(os, "waitid"):
        found.append(("python", lambda pid, options: os.waitid(os.P_PID, pid, options)))
    if sys.platform == "darwin":
        found.append(("libc", waitid.by_libc))
    return found


def child(code: str) -> int:
    """A child in a known state: 'run' runs on, 'exit3' exits 3, 'kill' is
    killed, 'stop' is stopped (SIGSTOP), 'cont' stopped then continued."""
    pid = os.fork()
    if pid == 0:
        if code == "exit3":
            os._exit(3)
        time.sleep(30)
        os._exit(0)
    if code == "kill":
        os.kill(pid, signal.SIGKILL)
    if code in ("stop", "cont"):
        os.kill(pid, signal.SIGSTOP)
    time.sleep(0.2)
    if code == "cont":
        os.waitpid(pid, os.WUNTRACED)  # the stop taken, so the next answer is the resume
        os.kill(pid, signal.SIGCONT)
        time.sleep(0.2)
    return pid


CASES = [
    ("exit3", os.WEXITED | os.WNOHANG | os.WNOWAIT, (os.CLD_EXITED, 3)),
    ("kill", os.WEXITED | os.WNOHANG | os.WNOWAIT, (os.CLD_KILLED, signal.SIGKILL)),
    ("stop", os.WSTOPPED | os.WNOHANG, (os.CLD_STOPPED, signal.SIGSTOP)),
    ("cont", os.WCONTINUED | os.WNOHANG, (os.CLD_CONTINUED, signal.SIGCONT)),
    ("run", os.WEXITED | os.WNOHANG, None),
]


@pytest.mark.parametrize(("state", "options", "want"), CASES, ids=[c[0] for c in CASES])
def test_each_way_answers_as_the_child_is(state, options, want):
    """A child of its own for each way: a stop or a resume is taken by the
    first that sees it (no WNOWAIT), and the next would find nothing."""
    got = {}
    for name, call in ways():
        pid = child(state)
        try:
            seen = call(pid, options)
            got[name] = None if seen is None else (seen.si_pid == pid, seen.si_code, seen.si_status)
        finally:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
    print(f"{state}: {got}")
    assert got and all(v == (None if want is None else (True, *want)) for v in got.values())


def test_an_exit_is_seen_without_reaping_it_and_is_gone_once_reaped():
    """WNOWAIT leaves it: seen twice, then reaped by wait4 with its status;
    after that every way answers ECHILD (ChildProcessError)."""
    pid = child("exit3")
    peek = os.WEXITED | os.WNOHANG | os.WNOWAIT
    looks = {name: [call(pid, peek) for _ in range(2)] for name, call in ways()}
    _, status, _ = os.wait4(pid, 0)
    after = {}
    for name, call in ways():
        try:
            after[name] = call(pid, os.WEXITED | os.WNOHANG)
        except ChildProcessError as exc:
            after[name] = f"ECHILD {exc.errno}"
    print(f"looks {looks}; reaped status {status}; after {after}")
    assert all(seen is not None and seen.si_code == os.CLD_EXITED for both in looks.values() for seen in both)
    assert os.waitstatus_to_exitcode(status) == 3
    assert after and all(v == f"ECHILD {errno.ECHILD}" for v in after.values())


@pytest.mark.parametrize("pid", [0, -1, -4242])
def test_only_one_child_by_its_pid(pid):
    """Any child, or a group's, would take the one hlyn holds (test_waits):
    refused before any call. The twin: a child named by its pid is answered."""
    with pytest.raises(ValueError) as refused:
        waitid.child(pid, os.WEXITED | os.WNOHANG)
    kid = child("run")
    try:
        answered = waitid.child(kid, os.WEXITED | os.WNOHANG)
    finally:
        os.kill(kid, signal.SIGKILL)
        os.waitpid(kid, 0)
    print(refused.value, answered)
    assert str(refused.value) == f"waitid takes one child, by its pid, not {pid}" and answered is None


@pytest.mark.skipif(sys.platform != "darwin", reason="the C library's waitid is macOS's way")
def test_the_c_librarys_call_is_tried_again_after_eintr_and_says_other_errors():
    calls = []

    def call(idtype, pid, info, options):
        calls.append(pid)
        if len(calls) == 1:
            import ctypes

            ctypes.set_errno(errno.EINTR)
            return -1
        if pid == 7:
            import ctypes

            ctypes.set_errno(errno.EINVAL)
            return -1
        return 0  # nothing to report: si_pid stays 0

    nothing = waitid.by_libc(5, os.WEXITED | os.WNOHANG, call)
    with pytest.raises(OSError) as bad:
        waitid.by_libc(7, os.WEXITED, call)
    print(calls, nothing, bad.value)
    assert calls == [5, 5, 7] and nothing is None and bad.value.errno == errno.EINVAL
