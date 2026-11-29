# SPDX-License-Identifier: Apache-2.0
"""`--time`: the run is stopped once it has lasted this long (HL-17.22), and
gracefully (HL-17.21, T8): every process of the run is asked to go
(SIGTERM) and has 10 s to save its work before the stop procedure ends it.
Exit 124, the flag named."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
import time

import pytest
from conftest import SRC, enforces

from hlyn import cli, limits
from hlyn.full import GRACE

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")


def run(tmp_path, code: str, *flags: str) -> tuple[subprocess.CompletedProcess, float]:
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    began = time.monotonic()
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report", *flags,
                           "--write", str(out), "--", sys.executable, "-c", code, str(out)],
                          capture_output=True, text=True, timeout=60, check=False,
                          env={**os.environ, "PYTHONPATH": SRC})
    took = time.monotonic() - began
    print(f"exit {done.returncode} after {took:.1f} s; said {done.stderr!r}; wrote {sorted(os.listdir(out))}")
    return done, took


SLEEPS = "import time\ntime.sleep(30)\n"
SAVES = textwrap.dedent("""
    import signal, sys, time
    def save(*_):
        time.sleep(1.5)  # work that takes a moment
        open(sys.argv[1] + "/saved", "w").write("saved")
        sys.exit(0)
    signal.signal(signal.SIGTERM, save)
    time.sleep(30)
""")
DEAF = "import signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\ntime.sleep(60)\n"
# The command ignores SIGTERM and runs on through the grace; a child of its
# own, in a session of its own, saves when asked: only hlyn asks it, at once.
CHILD = textwrap.dedent("""
    import os, signal, sys, time
    if os.fork() == 0:
        os.setsid()
        def save(*_):
            time.sleep(1.5)  # work that takes a moment
            open(sys.argv[1] + "/child-saved", "w").write("saved")
            os._exit(0)
        signal.signal(signal.SIGTERM, save)
        time.sleep(30)
        os._exit(0)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    time.sleep(60)
""")


def test_a_run_past_its_time_is_stopped_with_124_and_the_flag_named(tmp_path):
    done, took = run(tmp_path, SLEEPS, "--time", "2s")
    # timed: --time 2s against a sleep that outlasts it by far: late or never is far past 6 s
    assert done.returncode == 124 and 2 <= took < 6
    assert done.stderr.startswith("hlyn: ✗ stopping the command: it ran for --time 2s.\n"
                                  "      Give it longer with --time, e.g. --time 4s\n")


def test_a_run_under_its_time_runs_to_its_end(tmp_path):
    """The allowed twin: the same limit, a command that ends first."""
    done, _ = run(tmp_path, "import time\ntime.sleep(0.5)\n", "--time", "10s")
    assert done.returncode == 0 and "stopping" not in done.stderr


def test_a_program_trapping_sigterm_saves_its_work(tmp_path):
    done, took = run(tmp_path, SAVES, "--time", "2s")
    assert done.returncode == 124 and (tmp_path / "out" / "saved").read_text() == "saved"
    # Asked at 2 s, saved 1.5 s later (6.4 s in all on GitHub's slower runner);
    # ended after the grace would be 2 s + GRACE.
    # timed: ended after the grace is 2 s + GRACE or more: the bound is that line
    assert took < 2 + GRACE, "it was ended after the grace, not when asked"


def test_one_that_ignores_being_asked_is_ended_after_the_grace(tmp_path):
    done, took = run(tmp_path, DEAF, "--time", "2s")
    # timed: asked at 2 s, ended after the 10 s grace; not ended is for ever
    assert done.returncode == 124 and 12 <= took < 20


def test_every_process_of_the_run_is_asked_not_only_the_command(tmp_path):
    """The command's own child, which the command never tells, is asked too
    and saves its work (T8: SIGTERM to the tree)."""
    done, _ = run(tmp_path, CHILD, "--time", "2s")
    assert done.returncode == 124 and (tmp_path / "out" / "child-saved").exists()


@pytest.mark.parametrize(("given", "row"), [
    ([], None), (["--time", "90m"], {"limit": "time", "value": "90m", "by": "watched by hlyn"})])
def test_the_record_says_the_time(given, row):
    rows = [r for r in limits.read(cli.build().parse_args(["run", *given, "--", "true"])).rows()
            if r["limit"] == "time"]
    print(given, rows)
    assert rows == ([row] if row else [])


def test_a_time_with_no_unit_is_refused_naming_the_flag():
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--time", "30", "--", "/usr/bin/true"],
                          capture_output=True, text=True, timeout=30, check=False,
                          env={**os.environ, "PYTHONPATH": SRC})
    print(done.returncode, repr(done.stderr))
    assert done.returncode == 2
    assert done.stderr == "hlyn: --time 30 needs a unit.\n      Use s, m or h: --time 30s\n"
