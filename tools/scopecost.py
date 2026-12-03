# SPDX-License-Identifier: Apache-2.0
"""What a clean `hlyn run` costs with the cgroup every Linux run gets where a
user manager runs (HL-116.2), against the same run with no manager to ask,
and whether any run leaves its scope behind.

    python3 tools/scopecost.py [--runs N]

Run as an ordinary user with a systemd user manager (GitHub's ubuntu runner,
tools/sdtest.sh). First one run of each kind with a record, to show each is
what it claims (the record's `left_running.ended_by`: `cgroup`, `scans`):
a with/without comparison whose "with" never happened measured nothing
(FINDINGS, T38). Then the two kinds in turn, N runs each, twice. Exit 1 if
any scope is left after the runs, 2 if a kind isn't what it claims.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
UNMANAGING = ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")


def _scopes() -> set[str]:
    uid = os.getuid()
    return set(glob.glob(f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/**/hlyn-*.scope",
                         recursive=True))


def _run(env: dict[str, str], *flags: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-m", "hlyn.cli", "run", *flags, "--", "true"], env=env,
                          capture_output=True, text=True, check=False, timeout=60)


def _ended_by(env: dict[str, str]) -> str:
    """How a run of this kind ends what is left, from its own record."""
    with tempfile.TemporaryDirectory() as folder:
        log = os.path.join(folder, "r.jsonl")
        done = _run(env, "--log", log)
        if done.returncode != 0:
            return f"(the run failed: {done.stderr.strip()[-200:]})"
        with open(log, encoding="utf-8") as fh:
            rows = [json.loads(line) for line in fh if line.strip()]
    usage = [row for row in rows if row.get("kind") == "usage"]
    return str(usage[-1].get("left_running", {}).get("ended_by")) if usage else "(no usage record)"


def main() -> int:
    parser = argparse.ArgumentParser(description="A clean run's cost with its cgroup and without.")
    parser.add_argument("--runs", type=int, default=20, help="runs of each kind, each round (default 20)")
    runs = parser.parse_args().runs
    managed = {**os.environ, "PYTHONPATH": SRC}
    managed.pop("PYTHONDONTWRITEBYTECODE", None)  # else every run compiles every module (startbench)
    bare = {k: v for k, v in managed.items() if k not in UNMANAGING}
    kinds = {"cgroup": managed, "scans": bare}
    for name, env in kinds.items():
        got = _ended_by(env)
        print(f"{name:7} a run of this kind is ended by: {got}")
        if got != name:
            print(f"{name}: not what it claims, so nothing is measured", file=sys.stderr)
            return 2
    left: set[str] = set()
    for name, env in list(kinds.items()) * 2:
        times = []
        before = _scopes()
        for _ in range(runs):
            began = time.monotonic()
            done = _run(env, "--no-log", "--no-report")
            times.append(time.monotonic() - began)
            if done.returncode != 0:
                print(f"{name}: a run failed: {done.stderr.strip()[-300:]}", file=sys.stderr)
                return 2
        time.sleep(0.5)
        now = _scopes() - before
        left |= now
        ms = sorted(round(t * 1000) for t in times)
        print(f"{name:7} n={runs} median {statistics.median(ms):.0f} ms, min {ms[0]}, max {ms[-1]}; "
              f"scopes left {len(now)}")
    if left:
        print(f"scopes left behind: {sorted(left)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
