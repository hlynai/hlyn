# SPDX-License-Identifier: Apache-2.0
"""--memory on Linux without a cgroup: watched by hlyn (HL-17.33, T9).

The run's RSS sum is an upper bound (pages shared after a fork count once per
process); past the cap it is confirmed with PSS, and only that stops the
run. Runs without the user's session, so the cgroup isn't chosen
(`tools/linuxtest.sh` has none at all; `tools/sdtest.sh` hides it here).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap

import pytest
from conftest import SRC, enforces

pytestmark = [pytest.mark.skipif(sys.platform != "linux", reason="Linux's (macOS: HL-17.34)"),
              pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")]

# Allocates MB megabytes (touched), then forks KIDS children that share it
# and sleep 3 s; says their pids (the test reads their RSS from outside:
# /proc is closed inside), then waits.
SHARED = textwrap.dedent("""
    import os, sys, time
    size, kids = int(sys.argv[1]) << 20, int(sys.argv[2])
    block = b"\\x01" * size
    pids = []
    for _ in range(kids):
        pid = os.fork()
        if pid == 0:
            time.sleep(3)
            os._exit(0)
        pids.append(pid)
    print("pids", os.getpid(), *pids, flush=True)
    for pid in pids:
        os.waitpid(pid, 0)
    print("done", flush=True)
""")


def env() -> dict[str, str]:
    """No user session: no cgroup tier, so --memory is watched."""
    out = {k: v for k, v in os.environ.items() if k not in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")}
    return {**out, "PYTHONPATH": SRC}


def run(cap: str, mb: int, kids: int, log) -> tuple[subprocess.CompletedProcess, list[dict], int]:
    """The run, its record, and the RSS of its processes added up (MB), read
    from outside while the children sleep (0 if it never said its pids)."""
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--log", str(log), "--memory", cap, "--",
            sys.executable, "-c", SHARED, str(mb), str(kids)]
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env()) as proc:
        first = proc.stdout.readline() if proc.stdout is not None else ""
        rss = 0
        if first.startswith("pids "):
            page = os.sysconf("SC_PAGE_SIZE")
            for pid in first.split()[1:]:
                try:
                    with open(f"/proc/{pid}/statm", encoding="ascii") as fh:
                        rss += int(fh.read().split()[1]) * page
                except OSError:
                    pass
        out, err = proc.communicate(timeout=60)
    done = subprocess.CompletedProcess(argv, proc.returncode, first + out, err)
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    print(f"--memory {cap}, {mb} MB shared by {kids + 1}: exit {done.returncode}; RSS added up "
          f"{rss >> 20} MB; printed {done.stdout!r}; said {done.stderr[-300:]!r}")
    return done, rows, rss >> 20


def test_nine_processes_sharing_200_mb_under_512_are_not_stopped(tmp_path):
    """T9: their RSS adds up past the cap (each counts the shared 200 MB), but
    their PSS doesn't: not stopped, and the record's peak is under the cap."""
    done, rows, rss = run("512MB", 200, 8, tmp_path / "run.jsonl")
    used = next(r for r in rows if r["kind"] == "usage")["memory_peak"]
    print(used)
    assert done.returncode == 0 and done.stdout.endswith("done\n")
    assert rss > 512  # the upper bound passed the cap: PSS was what kept it running
    assert not [r for r in rows if r["kind"] == "stopped"]
    assert used["method"] == ("watched by hlyn: the most read; under the cap the run's RSS added up "
                              "(an upper bound), past it its PSS")
    assert 200 << 20 <= used["value"] <= 512 << 20


def test_a_real_600_mb_is_stopped(tmp_path):
    """The other side: 600 MB of the run's own under 512 MB is stopped, at
    once (no grace), exit 124, with the reason in the report and the record."""
    done, rows, _ = run("512MB", 600, 0, tmp_path / "run.jsonl")
    stopped = [r for r in rows if r["kind"] == "stopped"]
    said = next(r for r in rows if r["kind"] == "limits")["limits"]
    print({"stopped": stopped, "limits": [r for r in said if r["limit"] == "memory"]})
    assert done.returncode == 124 and "done" not in done.stdout
    assert len(stopped) == 1 and (stopped[0]["limit"], stopped[0]["value"]) == ("memory", "512MB")
    assert stopped[0]["by"] == "watched by hlyn (PSS)" and stopped[0]["seen"] > 512 << 20
    seen = stopped[0]["seen"] / (1 << 20)
    assert done.stderr.startswith(f"hlyn: ✗ stopped: the run used {seen:.0f} MB of memory, past --memory "
                                  "512MB.\n      Allow more with --memory 1GB\n")
    memory = next(r for r in said if r["limit"] == "memory")
    assert memory["by"].startswith("watched by hlyn (the run's RSS, confirmed by PSS past it), then ended; "
                                   "no cgroup: ")
