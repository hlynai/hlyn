# SPDX-License-Identifier: Apache-2.0
"""`--idle`: a run in which nothing has happened for the time given is stopped
(HL-17.23, T14), gracefully as --time is (HL-17.21): exit 124, the flag named.

Nothing happened means no process of the run used the CPU, started or ended.
A program waiting for a key runs when one comes, so a person typing keeps a
session going; the same program left waiting is stopped.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
import time

import ptystate
import pytest
from conftest import SRC, enforces

from hlyn import cli, idle, limits

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")


def env() -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": SRC}


def run(code: str, *flags: str) -> tuple[subprocess.CompletedProcess, float]:
    began = time.monotonic()
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report", *flags, "--",
                           sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                          check=False, env=env())
    took = time.monotonic() - began
    print(f"exit {done.returncode} after {took:.1f} s; printed {done.stdout!r}; said {done.stderr!r}")
    return done, took


SAID = ("hlyn: ✗ stopping the command: nothing in it ran for --idle 2s.\n"
        "      Give it longer with --idle, e.g. --idle 4s\n")


def test_a_stuck_script_is_stopped_with_124_and_the_flag_named():
    done, took = run("import time\ntime.sleep(30)\n", "--idle", "2s")
    # timed: --idle 2s against a 30 s sleep: stopped late or never is 30 s
    assert done.returncode == 124 and 2 <= took < 6
    assert done.stderr.startswith(SAID)


def test_a_script_that_keeps_working_runs_to_its_end():
    """The allowed twin: the same limit, a script that prints every second
    for longer than it."""
    done, _ = run("import time\nfor n in range(5):\n    print(n, flush=True)\n    time.sleep(1)\n",
                  "--idle", "2s")
    assert done.returncode == 0 and done.stdout == "0\n1\n2\n3\n4\n" and "stopping" not in done.stderr


def test_a_script_blocked_on_a_pipe_nobody_writes_is_stopped():
    """Waiting on input that never comes (here a pipe of its own) is idle."""
    done, _ = run("import os\nr, w = os.pipe()\nos.read(r, 1)\n", "--idle", "2s")
    assert done.returncode == 124 and done.stderr.startswith(SAID)


# A program on a terminal that waits for a line, four times, then ends.
TUI = textwrap.dedent("""
    import sys
    for n in range(4):
        print(f"ready {n}", flush=True)
        sys.stdin.readline()
    print("all read", flush=True)
""")


def tui(typed) -> tuple[ptystate.Seen, float]:
    began = time.monotonic()
    seen = ptystate.run([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report", "--idle", "3s",
                         "--", sys.executable, "-c", TUI], typed=typed, env=env(), timeout=40)
    took = time.monotonic() - began
    print(f"after {took:.1f} s: {seen}\n{seen.output.decode(errors='replace')}")
    return seen, took


def test_a_session_receiving_keystrokes_is_not_stopped():
    """A key every 1.5 s for 6 s under --idle 3s: each one wakes the program,
    which reads it; nothing else of it runs in between."""
    seen, took = tui([(f"ready {n}".encode(), b"x\n", 1.5) for n in range(4)])
    assert seen.exit == 0 and b"all read" in seen.output and took > 6
    assert b"stopping" not in seen.output


def test_the_same_session_left_waiting_is_stopped():
    """The twin: nobody types."""
    seen, _ = tui([])
    assert seen.exit == 124 and b"nothing in it ran for --idle 3s" in seen.output


def test_a_process_seen_before_it_is_confined_is_counted_once_it_is():
    """macOS: the scan meets the command before it is confined (hlyn's own
    child, between fork and sandbox_init) and must not decide then that it is
    not the run's: a process keeps its unique id through exec."""
    if sys.platform != "darwin":
        pytest.skip("the canary is macOS's")
    from hlyn import canary
    from hlyn.core import mac

    given = cli._policy(cli.build().parse_args(["run", "--", "x"]))
    made = canary.Canary.make(given.reads(), given.writes())
    profile = mac.profile(given.with_(read=(*given.read, made.path)))
    profile += '\n(allow process-exec file-read* (literal "/bin/sleep"))\n'
    kid = subprocess.Popen(["/bin/sh", "-c", 'read x; exec /usr/bin/sandbox-exec -p "$1" /bin/sleep 30', "sh",
                            profile], stdin=subprocess.PIPE, text=True)
    try:
        before = made.members(profile)
        kid.stdin.write("go\n")
        kid.stdin.flush()
        end = time.monotonic() + 5
        while (canary.ident(kid.pid) or canary.Ident(0, 0, 0, "")).name != "sleep" and time.monotonic() < end:
            time.sleep(0.01)
        after = made.members(profile)
        print(f"pid {kid.pid}: before {before}; after {after}")
        assert isinstance(before, list) and isinstance(after, list)
        assert kid.pid not in [pid for pid, _ in before]
        assert kid.pid in [pid for pid, _ in after]
    finally:
        kid.kill()
        kid.wait()
        made.remove()


def test_a_scan_that_fails_is_taken_as_activity():
    """A run hlyn can't look at is not stopped as idle: a busy run stopped
    would be worse than a late stop. Its twin, the same unchanging picture
    from a scan that works, is idle at the limit."""
    now = [0.0]
    watched = idle.Idle(3, clock=lambda: now[0], read=lambda pid: (1,))
    broken = idle.Idle(3, clock=lambda: now[0], read=lambda pid: (1,))
    said = []
    for step in range(8):
        now[0] = float(step)
        said.append((watched.check(lambda: [(7, 1)]), broken.check(lambda: "can't tell the run's processes")))
    print(said)
    assert said[3] == (3.0, None) and all(b is None for _, b in said)


@pytest.mark.parametrize(("given", "row"), [
    ([], None), (["--idle", "5m"], {"limit": "idle", "value": "5m", "by": "watched by hlyn"})])
def test_the_record_says_the_idle_limit(given, row):
    rows = [r for r in limits.read(cli.build().parse_args(["run", *given, "--", "true"])).rows()
            if r["limit"] == "idle"]
    print(given, rows)
    assert rows == ([row] if row else [])


def test_an_idle_with_no_unit_is_refused_naming_the_flag():
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--idle", "30", "--", "/usr/bin/true"],
                          capture_output=True, text=True, timeout=30, check=False, env=env())
    print(done.returncode, repr(done.stderr))
    assert done.returncode == 2
    assert done.stderr == "hlyn: --idle 30 needs a unit.\n      Use s, m or h: --idle 30s\n"
