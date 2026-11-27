# SPDX-License-Identifier: Apache-2.0
"""macOS: what a run killed outright left is swept before the next (HL-17.15, T26).

Killed with -9 in the middle of a stop, a run leaves its programs frozen and
its canary folder behind (measured: 23 frozen for 11 h 45 min, 2026-11-27).
Each folder names the hlyn that made it; once that one is gone, the next run
ends every program the folder's canary still tells and removes the folder.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time

import pytest
from conftest import SRC, enforces

from hlyn import canary, cli

pytestmark = [pytest.mark.skipif(sys.platform != "darwin", reason="the canary is macOS's"),
              pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")]

# Makes a canary as a run does, prints its folder, starts a program told by
# it (the run's profile, frozen), and exits: the folder's hlyn is gone.
ORPHAN = """
import os, signal, subprocess, sys
from hlyn import canary, cli
from hlyn.core import mac
given = cli._policy(cli.build().parse_args(["run", "--", "x"]))
made = canary.Canary.make(given.reads(), given.writes())
if sys.argv[1] == "ownerless":
    os.unlink(os.path.join(made.folder, canary.OWNER))
profile = mac.profile(given.with_(read=(*given.read, made.path)))
profile += '\\n(allow process-exec file-read* (literal "/bin/sleep"))\\n'
kid = subprocess.Popen(["/usr/bin/sandbox-exec", "-p", profile, "/bin/sleep", "60"], start_new_session=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
import time
end = time.monotonic() + 5
while (canary.ident(kid.pid) or canary.Ident(0, 0, 0, "")).name != "sleep" and time.monotonic() < end:
    time.sleep(0.01)
os.kill(kid.pid, signal.SIGSTOP)
print(made.folder, kid.pid, flush=True)
"""


def orphan(kind: str = "owned") -> tuple[str, int]:
    done = subprocess.run([sys.executable, "-c", ORPHAN, kind], capture_output=True, text=True, timeout=30,
                          check=True, env={**os.environ, "PYTHONPATH": SRC})
    folder, pid = done.stdout.split()
    return folder, int(pid)


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def state(pid: int) -> str:
    return subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True,
                          check=False).stdout.strip()


def cleanup(*pids: int) -> None:
    for pid in pids:
        if alive(pid):
            os.kill(pid, signal.SIGKILL)


def test_a_killed_runs_frozen_program_and_folder_are_swept():
    folder, pid = orphan()
    frozen = state(pid)
    try:
        said = canary.sweep()
        time.sleep(0.2)
        print(f"folder {folder}; its program {pid} was {frozen!r}; sweep said {said}; "
              f"alive after {alive(pid)}, folder left {os.path.exists(folder)}")
        assert frozen.startswith("T")
        assert not alive(pid) and not os.path.exists(folder)
        assert len(said) == 1 and said[0].startswith("cleaned up after ")
        assert "left frozen: " in said[0] and f"sleep (pid {pid})" in said[0]
    finally:
        cleanup(pid)


def test_a_running_runs_folder_and_programs_are_left_alone():
    """The twin: this process made the folder and is alive, so its run is
    going: the sweep touches neither its folder nor its program."""
    from hlyn.core import mac

    given = cli._policy(cli.build().parse_args(["run", "--", "x"]))
    made = canary.Canary.make(given.reads(), given.writes())
    profile = mac.profile(given.with_(read=(*given.read, made.path)))
    profile += '\n(allow process-exec file-read* (literal "/bin/sleep"))\n'
    kid = subprocess.Popen(["/usr/bin/sandbox-exec", "-p", profile, "/bin/sleep", "60"])
    try:
        end = time.monotonic() + 5
        while (canary.ident(kid.pid) or canary.Ident(0, 0, 0, "")).name != "sleep" and time.monotonic() < end:
            time.sleep(0.01)
        told = made.member(kid.pid)
        said = canary.sweep()
        print(f"told {told}; sweep said {said}; alive after {alive(kid.pid)}, "
              f"folder {os.path.exists(made.folder)}")
        assert told and alive(kid.pid) and os.path.exists(made.folder)
        assert not any(os.path.basename(made.folder) in row for row in said)
    finally:
        kid.kill()
        kid.wait()
        made.remove()


def test_a_folder_without_an_owner_file_is_left_until_it_is_a_day_old():
    """No owner file: an older hlyn's, or a run starting this moment (its
    folder is made before the file is written). HL-99: one telling no program
    was removed at once, so two runs starting together could remove each
    other's canary. Now any folder without an owner file waits a day, telling
    a program or not; the twin, one a day old telling none, goes."""
    folder, pid = orphan("ownerless")
    fresh, gone = orphan("ownerless")
    old, ended = orphan("ownerless")
    for kid in (gone, ended):
        os.kill(kid, signal.SIGKILL)
    day = time.time() - canary.STALE - 60
    os.utime(old, (day, day))
    time.sleep(0.2)
    try:
        said = canary.sweep()
        print(f"telling {pid}: left {os.path.exists(folder)}, alive {alive(pid)}; fresh telling none: left "
              f"{os.path.exists(fresh)}; a day old telling none: left {os.path.exists(old)}; said {said}")
        assert os.path.exists(folder) and alive(pid)
        assert os.path.exists(fresh)
        assert not os.path.exists(old)
    finally:
        cleanup(pid)
        for left in (folder, fresh, old):
            canary.Canary(left).remove()


def test_a_run_says_what_it_swept(tmp_path):
    """`hlyn run` sweeps before it starts, and says so in one row."""
    folder, pid = orphan()
    try:
        done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--", "/usr/bin/true"],
                              capture_output=True, text=True, timeout=60, check=False,
                              env={**os.environ, "PYTHONPATH": SRC})
        print(done.returncode, repr(done.stderr))
        rows = [row for row in done.stderr.splitlines() if "cleaned up after" in row]
        assert done.returncode == 0 and not alive(pid) and not os.path.exists(folder)
        # One row, naming this test's frozen program: another run killed outright
        # (another test's, or the machine's own) may be counted in it too.
        assert len(rows) == 1 and rows[0].startswith("hlyn: cleaned up after ")
        assert "run killed outright" in rows[0] or "runs killed outright" in rows[0]
        assert f"sleep (pid {pid})" in rows[0]
    finally:
        cleanup(pid)
