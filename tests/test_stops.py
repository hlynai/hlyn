# SPDX-License-Identifier: Apache-2.0
"""Stops: of the command by the user (Ctrl-Z, a shell resuming the job), and,
from HL-17.12, of the whole run by hlyn.

hlyn run stops with its command so the shell sees the job stop. Resumed, it
woke the gate itself, and that SIGCONT woke a command that had stopped again
meanwhile: the shell never saw the second stop (HL-87; macOS lost it 24 times
in 30, Linux 4). It now wakes the gate only when nothing else did.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time

import pytest
from conftest import SRC, enforces
from ptystate import run

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")


def env() -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": SRC, "TERM": "xterm"}


def confined(code: str) -> list[str]:
    return [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report", "--",
            sys.executable, "-c", code]


@pytest.mark.parametrize("stops", [2, 3])
def test_every_stop_in_a_row_reaches_the_shell(stops):
    """The command stops itself `stops` times with nothing between; a shell
    resumes the job after each. Every one is seen, ten runs of ten."""
    code = "import os, signal\n" + "os.kill(os.getpid(), signal.SIGSTOP)\n" * stops
    seen = [run(confined(code), env=env()) for _ in range(10)]
    print([(s.exit, len(s.stops)) for s in seen])
    assert [(s.exit, len(s.stops)) for s in seen] == [(0, stops)] * 10


def test_a_resume_sent_to_hlyn_alone_still_wakes_the_command():
    """The twin: not a shell resuming the whole job, but a SIGCONT to hlyn's
    process only. Nothing else wakes the gate, so hlyn does, and the command
    runs on and ends."""
    code = "import os, signal\nos.kill(os.getpid(), signal.SIGSTOP)\nprint('back', flush=True)\n"
    # A group of its own, so no SIGCONT reaches the rest by group. Waited for
    # here with WUNTRACED, which Popen's own wait doesn't report.
    hlyn = subprocess.Popen(confined(code), env=env(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            process_group=0)
    pid, read = hlyn.pid, hlyn.stdout.fileno()
    try:
        _, status = os.waitpid(pid, os.WUNTRACED)
        stopped = os.WIFSTOPPED(status)
        os.kill(pid, signal.SIGCONT)
        end = time.monotonic() + 30
        while True:
            got, status = os.waitpid(pid, os.WNOHANG | os.WUNTRACED)
            if got and not os.WIFSTOPPED(status):
                break
            if time.monotonic() > end:
                os.killpg(pid, signal.SIGKILL)
                pytest.fail("the command was never woken")
            time.sleep(0.05)
        out = os.read(read, 1024).decode()
    finally:
        hlyn.returncode = 0  # waited for above
        hlyn.stdout.close()
    code = os.waitstatus_to_exitcode(status)
    print(f"hlyn stopped with its command: {stopped}; then exit {code}, said {out!r}")
    assert stopped
    assert code == 0 and out == "back\n"
