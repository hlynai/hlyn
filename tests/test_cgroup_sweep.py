# SPDX-License-Identifier: Apache-2.0
"""Linux cgroup tier: what a run killed outright left is swept before the
next (HL-17.15, T26).

A run's scope holds hlyn in `hlyn/` and the command in `run/`. Killed with
-9 (mid-stop, `run/` frozen), hlyn leaves the programs and the scope behind.
The next run ends them (`cgroup.kill`) and says so. A live run, and programs
--keep-running kept, are left alone. Needs the user's systemd: tools/sdtest.sh.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import sys
import time

import pytest
from conftest import SRC, enforces

from hlyn import cgroup

pytestmark = [pytest.mark.skipif(sys.platform != "linux", reason="Linux's"),
              pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)"),
              pytest.mark.skipif(sys.platform == "linux" and cgroup.manager() is not None,
                                 reason="no user manager here; tools/sdtest.sh has one")]

ENV = {**os.environ, "PYTHONPATH": SRC}
SLEEPERS = "sleep 60 & sleep 60 & wait"


def start(*flags: str) -> subprocess.Popen:
    """`hlyn run --processes 50` with two sleepers, in the cgroup tier."""
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--exec-any", "--processes", "50", *flags,
            "--", "/bin/sh", "-c", SLEEPERS]
    return subprocess.Popen(argv, env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
                            start_new_session=True)


def scope_of(pid: int) -> str:
    """The scope folder hlyn `pid` is in (its `hlyn/` group's parent), once there."""
    end = time.monotonic() + 15
    while time.monotonic() < end:
        try:
            with open(f"/proc/{pid}/cgroup", encoding="ascii") as fh:
                path = fh.read().strip().split("::", 1)[-1]
        except OSError:
            path = ""
        if path.endswith("/hlyn"):
            scope = cgroup.ROOT + path[: -len("/hlyn")]
            if len(procs(os.path.join(scope, "run"))) >= 2:
                return scope
        time.sleep(0.05)
    raise AssertionError(f"hlyn {pid} never had its run's programs in a scope")


def scope_or_end(run: subprocess.Popen) -> str:
    """`scope_of` the run, or the run ended and reaped before the failure is
    raised (nothing left behind for the leak guard)."""
    try:
        return scope_of(run.pid)
    except AssertionError:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(run.pid, signal.SIGKILL)
        run.communicate(timeout=30)
        raise


def procs(folder: str) -> list[int]:
    try:
        with open(os.path.join(folder, "cgroup.procs"), encoding="ascii") as fh:
            return [int(word) for word in fh.read().split()]
    except OSError:
        return []


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def another() -> str:
    """A second run, which sweeps before it starts: what it said."""
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--", "/bin/true"],
                          env=ENV, capture_output=True, text=True, timeout=60, check=False)
    return done.stderr


def test_a_killed_runs_frozen_programs_are_ended_and_its_scope_swept():
    run = start()
    scope = scope_or_end(run)
    left = procs(os.path.join(scope, "run"))
    with open(os.path.join(scope, "run", "cgroup.freeze"), "w", encoding="ascii") as fh:
        fh.write("1")  # as hlyn's stop freezes them
    for pid in [run.pid, *procs(os.path.join(scope, "hlyn"))]:  # every hlyn of the run, outright
        os.kill(pid, signal.SIGKILL)
    run.wait()
    run.stderr.close()
    try:
        before = [alive(pid) for pid in left]
        said = another()
        time.sleep(0.2)
        gone = not os.path.exists(os.path.join(scope, "run"))
        print(f"scope {scope}; programs {left} alive before {before}; the next run said {said!r}; "
              f"alive after {[alive(pid) for pid in left]}; run/ removed {gone}")
        assert all(before) and len(left) >= 2
        assert not any(alive(pid) for pid in left)
        assert gone
        assert said.startswith(f"hlyn: cleaned up after 1 run killed outright, ending {len(left)} programs "
                               "it left behind.\n")
    finally:
        for pid in left:
            if alive(pid):
                os.kill(pid, signal.SIGKILL)


def test_a_running_runs_scope_and_programs_are_left_alone():
    """The twin: its hlyn is alive in `hlyn/`, so the run is going."""
    run = start()
    scope = scope_or_end(run)
    try:
        left = procs(os.path.join(scope, "run"))
        said = another()
        print(f"scope {scope}; programs {left}; the next run said {said!r}; alive after "
              f"{[alive(pid) for pid in left]}")
        assert "cleaned up" not in said and all(alive(pid) for pid in left)
    finally:
        os.killpg(run.pid, signal.SIGTERM)
        run.communicate(timeout=30)


def test_programs_kept_running_are_left_alone():
    """--keep-running: hlyn exits, its programs stay in `run/` by request,
    the scope marked `kept/`. A minder of hlyn's stays in `hlyn/` while they
    run; killed too here, the `kept/` mark alone must keep the next run's
    sweep off them."""
    run = subprocess.Popen([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--exec-any", "--processes",
                            "50", "--keep-running", "--", "/bin/sh", "-c", "sleep 60 & sleep 60 & exit 0"],
                           env=ENV,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    scope = scope_or_end(run)
    run.wait(timeout=30)
    left = procs(os.path.join(scope, "run"))
    minders = procs(os.path.join(scope, "hlyn"))
    for pid in minders:
        os.kill(pid, signal.SIGKILL)
    time.sleep(0.2)
    try:
        said = another()
        marked = os.path.isdir(os.path.join(scope, cgroup.KEPT))
        print(f"scope {scope}; kept {left}; minders killed {minders}; marked {marked}; "
              f"the next run said {said!r}; alive after {[alive(pid) for pid in left]}")
        assert len(left) == 2 and os.path.isdir(os.path.join(scope, cgroup.KEPT))
        assert "cleaned up" not in said and all(alive(pid) for pid in left)
    finally:
        for pid in left:
            if alive(pid):
                os.kill(pid, signal.SIGKILL)
