# SPDX-License-Identifier: Apache-2.0
"""--cpu TIME: the whole run's CPU, counted, and the run stopped past it
(HL-17.37, DESIGN-resource-limits.md P5).

Four workers each burn a set amount of CPU; the command waits for them and
says what they and it used (its own rusage), which the run's count must
match within 1%. Linux uses the run's cgroup where the user's systemd gives
one (`cpu.stat`), else hlyn's adding up; macOS always adds up.
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import textwrap

import pytest
from conftest import SRC, enforces

from hlyn import cgroup

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
tier = pytest.mark.skipif(sys.platform != "linux" or cgroup.manager() is not None,
                          reason="no cgroup tier here (tools/sdtest.sh has one)")

BURN = textwrap.dedent("""
    import os, resource, sys, time
    each, rest = float(sys.argv[1]), float(sys.argv[2])
    kids = []
    for _ in range(4):
        pid = os.fork()
        if pid == 0:
            began = time.process_time()
            while time.process_time() - began < each:
                pass
            os._exit(0)
        kids.append(pid)
    for kid in kids:
        os.waitpid(kid, 0)
    time.sleep(rest)  # long enough for a count after they were reaped
    them, me = resource.getrusage(resource.RUSAGE_CHILDREN), resource.getrusage(resource.RUSAGE_SELF)
    print(f"{them.ru_utime + them.ru_stime + me.ru_utime + me.ru_stime:.3f}", flush=True)
""")


def env(session: bool) -> dict[str, str]:
    hidden = () if session else ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")
    return {**{k: v for k, v in os.environ.items() if k not in hidden}, "PYTHONPATH": SRC}


def burn(tmp_path, limit: str, each: float, rest: float, *flags: str,
         session: bool = False) -> tuple[subprocess.CompletedProcess, list[dict]]:
    log = tmp_path / "run.jsonl"
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--log", str(log), "--cpu", limit, *flags, "--",
            sys.executable, "-c", BURN, str(each), str(rest)]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=90, check=False, env=env(session))
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    used = next((r for r in rows if r["kind"] == "usage"), {}).get("cpu")
    print(f"--cpu {limit}, 4 x {each} s: exit {done.returncode}; the command said {done.stdout!r}; "
          f"hlyn counted {used}; said {done.stderr[-200:]!r}")
    return done, rows


def test_the_count_matches_what_the_run_used(tmp_path):
    """Watched (no cgroup): within 1% of the workers' and the command's own
    CPU, as the command's rusage says."""
    done, rows = burn(tmp_path, "60s", 1.0, 1.5)
    used = next(r for r in rows if r["kind"] == "usage")["cpu"]
    said = float(done.stdout)
    assert done.returncode == 0 and said >= 4.0
    assert used["method"] == ("added up by hlyn: the run's processes and what they and hlyn reaped, "
                              "the last count while it ran")
    assert abs(used["value"] - said) <= 0.01 * said, f"{used['value']} against {said}"


def test_past_the_limit_it_is_stopped(tmp_path):
    """Workers that would burn 30 s each under --cpu 2s: asked to stop once
    the count passes 2 s (checked each second: four workers can add up to
    about 4 s more between two counts), exit 124, the reason recorded."""
    done, rows = burn(tmp_path, "2s", 30, 0)
    stopped = [r for r in rows if r["kind"] == "stopped"]
    print(stopped)
    assert done.returncode == 124 and done.stdout == ""
    assert len(stopped) == 1 and (stopped[0]["limit"], stopped[0]["value"]) == ("cpu", "2s")
    assert 2 <= stopped[0]["seen"] <= 2 + 4 * 1.5
    assert done.stderr.startswith(f"hlyn: ✗ stopping the command: it used {stopped[0]['seen']:.1f} s of CPU, "
                                  "past --cpu 2s.\n      Allow more with --cpu 4s\n")


@tier
def test_with_a_cgroup_the_kernels_count_is_used(tmp_path):
    """The run's cgroup (made here for --processes) counts every task that
    was ever in it: within 1% of what the run used, by its cpu.stat."""
    done, rows = burn(tmp_path, "60s", 1.0, 0, "--processes", "100", session=True)
    used = next(r for r in rows if r["kind"] == "usage")["cpu"]
    said = float(done.stdout)
    assert done.returncode == 0 and used["method"] == "cgroup cpu.stat (the whole run)"
    assert abs(used["value"] - said) <= 0.01 * said, f"{used['value']} against {said}"


# Forks a child that burns 0.5 s of CPU, reaps it, says so, and waits: its
# reaped child's time is then only in its own children's counts.
REAPS = textwrap.dedent("""
    import os, sys, time
    pid = os.fork()
    if pid == 0:
        began = time.process_time()
        while time.process_time() - began < 0.5:
            pass
        os._exit(0)
    os.waitpid(pid, 0)
    print("reaped", flush=True)
    sys.stdin.readline()
""")


def test_a_process_s_reaped_children_s_time_is_read():
    """What --cpu adds up without a cgroup leans on: a live process's count
    includes the children it reaped (Linux: cutime and cstime; macOS:
    proc_pid_rusage's child times). Seen 0.011 s against 4.05 s on GitHub's
    macOS 15 runner (2026-11-28) while this Mac read it whole: this pins
    which call gives it on each machine."""
    from hlyn import cpu

    proc = subprocess.Popen([sys.executable, "-c", REAPS], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            text=True)
    try:
        assert proc.stdout is not None and proc.stdout.readline() == "reaped\n"
        got = cpu._process(proc.pid)
        print(f"{platform.platform()}: the process's count with its reaped child: {got:.3f} s")
        assert got >= 0.45
    finally:
        assert proc.stdin is not None
        proc.stdin.close()
        proc.wait(timeout=10)
        proc.stdout.close()


# `hlyn run --cpu 60s` in a process of its own with one piece of hlyn made to
# fail (PATCH); prints the record's cpu count.
UNCOUNTED = textwrap.dedent("""
    import json, sys
    from hlyn import canary, cli
    PATCH
    log = sys.argv[1]
    cli.main(["run", "--log", log, "--no-report", "--cpu", "60s", "--", "/bin/sleep", "1.5"])
    rows = [json.loads(line) for line in open(log)]
    print(json.dumps(next(r for r in rows if r["kind"] == "usage").get("cpu")))
""")


@pytest.mark.skipif(sys.platform != "darwin", reason="the canary's scan is macOS's")
@pytest.mark.parametrize(("patch", "end"), [
    ('canary.Canary.members = lambda self, *a, **k: "can\'t tell the run\'s processes: a test"',
     "not counted while it ran: can't tell the run's processes: a test"),
    ("pass", "the last count while it ran")], ids=["untold", "told"])
def test_a_count_that_couldnt_be_made_is_said_in_the_record(tmp_path, patch, end):
    """A scan that couldn't tell the run's processes left the last count
    standing and said nothing (once on GitHub's macOS runner: 0.011 s for a
    run that used 4.05 s, 2026-11-28). "told" is the twin."""
    script = UNCOUNTED.replace("PATCH", patch)
    done = subprocess.run([sys.executable, "-c", script, str(tmp_path / "r.jsonl")],
                          capture_output=True, text=True, timeout=60, check=False, env=env(False))
    print(f"{patch!r}: printed {done.stdout!r}; said {done.stderr[-300:]!r}")
    used = json.loads(done.stdout.splitlines()[-1])
    assert used["method"].endswith(end)
    assert (used["value"] is None) == (patch != "pass")  # never counted: no figure passed off as the count
