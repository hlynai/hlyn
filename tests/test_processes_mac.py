# SPDX-License-Identifier: Apache-2.0
"""--processes on macOS: watched by hlyn every second, with an approximate
kernel backstop shared with the user's other processes (HL-17.29, T22).

Caps stay small on the host: well under `kern.maxprocperuid` (1333) minus
the ~220 the user already has (DESIGN-resource-limits.md "Heavy tests never
on the Mac host unbounded"); every child sleeps a few seconds and exits, and
every run has a deadline.
"""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap
import threading

import pytest
from conftest import SRC, enforces

pytestmark = [pytest.mark.skipif(sys.platform != "darwin", reason="macOS's"),
              pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")]

# Starts up to `tries` children at once (each sleeps `hold` s), says how many
# started and how many the kernel refused, then waits for them.
FORKS = textwrap.dedent("""
    import os, sys, time
    tries, hold = int(sys.argv[1]), float(sys.argv[2])
    kids, refused = [], 0
    for _ in range(tries):
        try:
            pid = os.fork()
        except OSError:
            refused += 1
            continue
        if pid == 0:
            time.sleep(hold)
            os._exit(0)
        kids.append(pid)
    print("started", len(kids), "refused", refused, flush=True)
    for kid in kids:
        os.waitpid(kid, 0)
""")


def run(n: int, tries: int, hold: float, *flags: str) -> subprocess.CompletedProcess:
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--processes", str(n), *flags, "--",
            sys.executable, "-c", FORKS, str(tries), str(hold)]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False,
                          env={"PATH": "/usr/bin:/bin", "PYTHONPATH": SRC, "HOME": "/tmp"})
    print(f"--processes {n}, {tries} tries: exit {done.returncode}; printed {done.stdout!r}; "
          f"said {done.stderr[-500:]!r}")
    return done


def started(done: subprocess.CompletedProcess) -> tuple[int, int]:
    words = done.stdout.split()
    assert words[:1] == ["started"] and words[2:3] == ["refused"], done.stdout
    return int(words[1]), int(words[3])


def test_a_small_fork_bomb_is_refused_by_the_backstop_and_stopped(tmp_path):
    """200 at once under --processes 20: the kernel's backstop refuses most
    of them (approximate: a few more than 19 start, as its count runs below
    the list's), and hlyn's count stops the run past 20. The record says
    so, and that the backstop is shared."""
    log = tmp_path / "run.jsonl"
    done = run(20, 200, 30, "--log", str(log))
    kids, refused = started(done)
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    stopped = [row for row in rows if row["kind"] == "stopped"]
    said = next(row for row in rows if row["kind"] == "limits")["limits"]
    print({"stopped": stopped, "limits": said})
    assert 19 <= kids < 60 and refused == 200 - kids  # the backstop held well before 200
    # Counted whenever the check came, maybe while it was still forking:
    # past 20, and no more than the command and what started.
    assert done.returncode == 124 and len(stopped) == 1
    seen = stopped[0]["seen"]
    assert (stopped[0]["limit"], stopped[0]["value"]) == ("processes", "20") and 20 < seen <= kids + 1
    assert f"hlyn: ✗ stopping the command: it had {seen} processes at once, past --processes 20.\n" \
           "      Allow more with --processes 40" in done.stderr
    assert "if a process couldn't start" not in done.stderr  # hlyn's stop says its reason, once
    assert {"limit": "processes", "value": "20",
            "by": "watched by hlyn every 1 s, stopped past it; kernel backstop near it (RLIMIT_NPROC), "
                  "shared with the user's other processes"} in said


def test_under_the_cap_every_process_starts_and_the_run_ends_itself(tmp_path):
    """The allowed twin: 30 under --processes 50 all start and end on their
    own; nothing is stopped, and the record has the most seen at once."""
    log = tmp_path / "run.jsonl"
    done = run(50, 30, 2, "--log", str(log))
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    used = next(row for row in rows if row["kind"] == "usage")["processes_peak"]
    print(used)
    assert done.returncode == 0 and started(done) == (30, 0)
    assert not [row for row in rows if row["kind"] == "stopped"]
    assert used["method"] == "counted by hlyn every 1 s: the most seen at once" and used["refused"] is None
    assert 1 <= used["value"] <= 31  # counted while the children slept: the command and up to 30


def test_two_runs_at_once_each_is_held_to_its_own():
    """T22: the backstop counts the whole user, so runs share its room. A
    bomb under 20 and an ordinary run under 100 at the same time: the
    ordinary run starts all 30 of its own and ends itself; the bomb never
    has more than its own 20 for long: stopped past them, or, where the
    other run's processes came after its count (measured: 14 started), held
    below them by the shared backstop: fewer, never more."""
    out: dict[str, subprocess.CompletedProcess] = {}
    bomb = threading.Thread(target=lambda: out.__setitem__("bomb", run(20, 200, 5, "--no-log")))
    bomb.start()
    out["other"] = run(100, 30, 3, "--no-log")
    bomb.join(timeout=60)
    kids, refused = started(out["bomb"])
    assert out["other"].returncode == 0 and started(out["other"]) == (30, 0)
    assert refused == 200 - kids and kids < 60
    if out["bomb"].returncode == 124:
        assert "past --processes 20" in out["bomb"].stderr
    else:
        assert out["bomb"].returncode == 0 and kids < 20, "past 20 and not stopped"


# Runs `hlyn run --processes 20` in a process of its own with one piece of
# hlyn made to fail (PATCH), and prints the record's limits row and usage.
UNSEEN = textwrap.dedent("""
    import json, sys
    from hlyn import canary, cli, processes
    PATCH
    log = sys.argv[1]
    cli.main(["run", "--log", log, "--no-report", "--processes", "20", "--", "/bin/sleep", "1.5"])
    rows = [json.loads(line) for line in open(log)]
    limits = next(r for r in rows if r["kind"] == "limits")["limits"]
    print(json.dumps({"row": next(r for r in limits if r["limit"] == "processes")["by"],
                      "usage": next(r for r in rows if r["kind"] == "usage").get("processes_peak")}))
""")


def unseen(patch: str, tmp_path) -> dict:
    script = UNSEEN.replace("PATCH", patch)
    done = subprocess.run([sys.executable, "-c", script, str(tmp_path / "run.jsonl")], capture_output=True,
                          text=True, timeout=60, check=False,
                          env={"PATH": "/usr/bin:/bin", "PYTHONPATH": SRC, "HOME": "/tmp"})
    print(f"{patch!r}: printed {done.stdout!r}; said {done.stderr[-400:]!r}")
    return json.loads(done.stdout.splitlines()[-1])


@pytest.mark.parametrize(("patch", "row"), [
    ("processes.mine = lambda: None",
     "watched by hlyn every 1 s, stopped past it; no kernel backstop: the user's processes couldn't be "
     "listed"),
    ("pass",
     "watched by hlyn every 1 s, stopped past it; kernel backstop near it (RLIMIT_NPROC), shared with the "
     "user's other processes")], ids=["unlisted", "listed"])
def test_the_limits_row_claims_the_backstop_only_when_it_was_set(tmp_path, patch, row):
    """HL-17.55: the row claimed a kernel backstop even where the user's
    processes couldn't be listed and none was set. "listed" is the twin."""
    assert unseen(patch, tmp_path)["row"] == row


@pytest.mark.parametrize(("patch", "said"), [
    ("canary.Canary.members = lambda self, *a, **k: \"can't tell the run's processes: a test\"",
     "counted by hlyn every 1 s: the most seen at once; at times not counted: can't tell the run's "
     "processes: a test"),
    ("pass", "counted by hlyn every 1 s: the most seen at once")], ids=["untold", "told"])
def test_a_count_that_couldnt_be_made_is_said_in_the_record(tmp_path, patch, said):
    """HL-17.55: a scan that couldn't tell the run's processes was kept in
    `Count.why` and never said. "told" is the twin."""
    assert unseen(patch, tmp_path)["usage"]["method"] == said
