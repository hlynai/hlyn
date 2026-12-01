# SPDX-License-Identifier: Apache-2.0
"""macOS: hlyn's `log stream` ends with hlyn, however hlyn ends (HL-86).

The stream runs in a session of its own, so no terminal signal reaches it,
and nothing it filters for comes once hlyn is gone: killed with -9, hlyn left
it running for good (2 per test run, 10 in an evening). It now runs under a
shell that holds a pipe only hlyn writes to (`oslog.LIFELINE`).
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

pytestmark = [pytest.mark.skipif(sys.platform != "darwin", reason="macOS's system log"),
              pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")]


def streams() -> set[int]:
    """This user's `log stream` processes now."""
    out = subprocess.run(["ps", "-U", str(os.getuid()), "-o", "pid=,args="], capture_output=True, text=True,
                         check=True).stdout
    return {int(row.split()[0]) for row in out.splitlines()
            if row.split(None, 1)[1].startswith("/usr/bin/log stream")}


def gone_within(pids: set[int], seconds: float) -> set[int]:
    end = time.monotonic() + seconds
    while time.monotonic() < end and pids & streams():
        time.sleep(0.05)
    return pids & streams()


def test_a_run_killed_with_9_leaves_no_log_stream(tmp_path):
    """Killed once the command runs: killed while starting, hlyn's start
    markers still arrive and the stream dies writing them to the closed pipe,
    which would hide the leak."""
    before = streams()
    up = tmp_path / "up"
    holds = f"import os, time; open({str(up)!r}, 'w').write(str(os.getpid())); time.sleep(30)"
    run = subprocess.Popen([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--write", str(tmp_path),
                            "--", sys.executable, "-c", holds],
                           env={**os.environ, "PYTHONPATH": SRC}, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, process_group=0)
    try:
        end = time.monotonic() + 10
        while time.monotonic() < end and not up.exists():
            time.sleep(0.05)
        time.sleep(3)  # past any marker still on its way (1 s was not enough: measured)
        mine = streams() - before
        os.kill(run.pid, signal.SIGKILL)
        run.wait(5)
        left = gone_within(mine, 3)
        print(f"command up {up.exists()}; hlyn's stream {mine}; after kill -9 still running: {left}")
        assert len(mine) == 1 and left == set()
    finally:
        # The command, which a hard kill leaves behind, in the group it leads (HL-89).
        command = int(up.read_text() or 0) if up.exists() else 0
        if command > 1:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(command, signal.SIGKILL)
        for pid in streams() - before:
            os.kill(pid, signal.SIGKILL)


def test_without_its_lifeline_a_stream_outlives_the_process_that_started_it():
    """The twin: a `log stream` started the way hlyn used to (a session of its
    own, no lifeline) by a process then killed with -9 is still running."""
    before = streams()
    starter = subprocess.Popen([sys.executable, "-c",
                                "import subprocess, time\n"
                                "subprocess.Popen(['/usr/bin/log', 'stream', '--predicate',\n"
                                "                  'eventMessage CONTAINS \"hlyn-no-such-mark\"'],\n"
                                "                 stdout=subprocess.PIPE, start_new_session=True)\n"
                                "time.sleep(30)\n"])
    try:
        end = time.monotonic() + 10
        while time.monotonic() < end and not streams() - before:
            time.sleep(0.05)
        time.sleep(1)
        theirs = streams() - before
        os.kill(starter.pid, signal.SIGKILL)
        starter.wait(5)
        left = gone_within(theirs, 3)
        print(f"the stream {theirs}; after its starter's kill -9 still running: {left}")
        assert len(theirs) == 1 and left == theirs
    finally:
        for pid in streams() - before:
            os.kill(pid, signal.SIGKILL)
