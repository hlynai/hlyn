# SPDX-License-Identifier: Apache-2.0
"""A watched --memory locks hlyn in memory, or the limits row says why not
(HL-17.36, T20): its watcher must not be paged out when memory is short.

Linux runs the watched tier without the user's session (no cgroup); the
not-locked case as an ordinary user under a desktop's 8 MB RLIMIT_MEMLOCK
(root's CAP_IPC_LOCK ignores the limit).
"""

from __future__ import annotations

import json
import os
import resource
import subprocess
import sys

import pytest
from conftest import SRC, enforces, has_cap

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")


def rows(tmp_path, *flags: str, memlock: int | None = None) -> list[dict]:
    """The limits row of a short run with `flags`, with no session (Linux:
    no cgroup) and, given, a lower RLIMIT_MEMLOCK."""
    log = tmp_path / "run.jsonl"
    env = {k: v for k, v in os.environ.items() if k not in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")}

    def lower() -> None:
        if memlock is not None:
            resource.setrlimit(resource.RLIMIT_MEMLOCK, (memlock, memlock))

    argv = [sys.executable, "-m", "hlyn.cli", "run", "--log", str(log), *flags, "--", "/bin/echo", "ran"]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False,
                          env={**env, "PYTHONPATH": SRC}, preexec_fn=lower)
    records = [json.loads(line) for line in log.read_text().splitlines()]
    said = next(r for r in records if r["kind"] == "limits")
    watcher = [r for r in said["limits"] if r["limit"] == "watcher"]
    print(f"{flags} memlock {memlock}: exit {done.returncode}; watcher row {watcher}")
    assert done.returncode == 0 and done.stdout == "ran\n"
    return watcher


def test_the_row_says_whether_the_watcher_is_locked(tmp_path):
    """macOS has no mlockall: not locked, and why. Linux where memory may be
    locked (memlock unlimited, as in Docker, or root): locked. Elsewhere (a
    desktop, GitHub's runner: 8 MB, measured 2026-11-28) the next test is
    the case that applies, so this one says why it doesn't run."""
    soft = resource.getrlimit(resource.RLIMIT_MEMLOCK)[0]
    # Root locks past the limit only with CAP_IPC_LOCK, which Docker's stock
    # root lacks (it said not locked, 8 MB: rightly, GitHub's stock job, 2026-11-29).
    may = soft == resource.RLIM_INFINITY or (os.geteuid() == 0 and has_cap(14))
    if sys.platform != "darwin" and not may:
        pytest.skip(f"memlock here is {soft >> 20} MB, below what hlyn holds: "
                    "test_under_a_desktops_8_mb_memlock_it_says_why_not is this machine's case")
    watcher = rows(tmp_path, "--memory", "512MB")
    if sys.platform == "darwin":
        assert watcher == [{"limit": "watcher", "value": "not locked",
                            "by": "mlockall: macOS has no mlockall"}]
    else:
        assert watcher == [{"limit": "watcher", "value": "locked in memory", "by": "mlockall"}]


@pytest.mark.skipif(sys.platform != "linux" or (os.geteuid() == 0 and has_cap(14)),
                    reason="as an ordinary user on Linux (root's CAP_IPC_LOCK ignores RLIMIT_MEMLOCK)")
def test_under_a_desktops_8_mb_memlock_it_says_why_not(tmp_path):
    watcher = rows(tmp_path, "--memory", "512MB", memlock=8 << 20)
    assert len(watcher) == 1 and watcher[0]["value"] == "not locked"
    assert watcher[0]["by"].startswith("mlockall: Cannot allocate memory (RLIMIT_MEMLOCK is 8 MB; hlyn holds "
                                       "about ")


def test_without_a_memory_watcher_there_is_no_row(tmp_path):
    """The twin: no watched limit, nothing locked, no row."""
    assert rows(tmp_path, "--time", "1m") == []
