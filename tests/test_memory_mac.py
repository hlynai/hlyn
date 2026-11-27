# SPDX-License-Identifier: Apache-2.0
"""--memory on macOS: watched by hlyn, the run's processes' footprints added
up (HL-17.34, T10).

Sizes stay under the Mac host's test ceiling (1 GB at most,
DESIGN-resource-limits.md): a 512 MB cap, not the 1 GB of the design's
measurement; every run has a deadline.
"""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap

import pytest
from conftest import SRC, enforces

pytestmark = [pytest.mark.skipif(sys.platform != "darwin", reason="macOS's (Linux: test_memory*.py)"),
              pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")]

# Allocates MB megabytes in 8 MB blocks (touched), then forks KIDS children
# that read it all (so each maps it: the footprint counts it in each) and
# sleep 3 s, then waits for them.
SHARED = textwrap.dedent("""
    import os, sys, time
    size, kids = int(sys.argv[1]), int(sys.argv[2])
    keep = [b"\\x01" * (8 << 20) for _ in range(size // 8)]
    pids = []
    for _ in range(kids):
        pid = os.fork()
        if pid == 0:
            seen = sum(sum(block[::4096]) for block in keep)
            time.sleep(3)
            os._exit(0)
        pids.append(pid)
    for pid in pids:
        os.waitpid(pid, 0)
    print("done", flush=True)
""")
# MB past the cap at the stop: the watcher's measured bound (96, test_watcher.py)
# plus the proportional read made at the pass (~5 ms a process: ~40 MB more at
# 8 GB/s; measured 608.5 MiB once under a full suite's load).
MARGIN = 144


def run(cap: str, mb: int, kids: int, log) -> tuple[subprocess.CompletedProcess, list[dict]]:
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--log", str(log), "--memory", cap, "--",
            sys.executable, "-c", SHARED, str(mb), str(kids)]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False,
                          env={"PATH": "/usr/bin:/bin", "PYTHONPATH": SRC, "HOME": "/tmp"})
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    print(f"--memory {cap}, {mb} MB shared by {kids + 1}: exit {done.returncode}; printed {done.stdout!r}; "
          f"said {done.stderr[-300:]!r}")
    return done, rows


def test_nine_processes_sharing_200_mb_under_512_are_not_stopped(tmp_path):
    """T10, corrected: 9 processes reading 200 MB shared after a fork. Their
    footprints add up past the cap (each counts it: measured 1838 MB); their
    proportional shares don't (249 MB): not stopped, the peak near 250."""
    done, rows = run("512MB", 200, 8, tmp_path / "run.jsonl")
    used = next(r for r in rows if r["kind"] == "usage")["memory_peak"]
    print(used)
    assert done.returncode == 0 and done.stdout == "done\n"
    assert not [r for r in rows if r["kind"] == "stopped"]
    assert used["method"] == "watched by hlyn: the run's footprints, proportional past the cap"
    assert 200 << 20 <= used["value"] <= 400 << 20


def test_past_the_cap_it_is_stopped_near_it(tmp_path):
    """1 GB at about 8 GB/s under 512 MB: stopped within MARGIN of the cap,
    exit 124, the reason in the report and the record."""
    done, rows = run("512MB", 1024, 0, tmp_path / "run.jsonl")
    stopped = [r for r in rows if r["kind"] == "stopped"]
    said = next(r for r in rows if r["kind"] == "limits")["limits"]
    print({"stopped": stopped})
    assert done.returncode == 124 and "done" not in done.stdout
    assert len(stopped) == 1 and (stopped[0]["limit"], stopped[0]["value"], stopped[0]["by"]) == \
        ("memory", "512MB", "watched by hlyn (proportional)")
    assert 512 << 20 < stopped[0]["seen"] <= (512 + MARGIN) << 20
    assert done.stderr.startswith("hlyn: ✗ stopped: the run used ")
    assert {"limit": "memory", "value": "512MB",
            "by": "watched by hlyn (the run's footprints, confirmed by proportional shares past it), "
                  "then ended"} in said
