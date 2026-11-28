# SPDX-License-Identifier: Apache-2.0
"""`$HLYN_LIMITS`: the run's limits, where the command and its harness's hooks
can read them (HL-17.24; DESIGN-resource-limits.md §7, "Telling the agent").

A budget shown to an agent as it works keeps it on time, where one only in
its prompt doesn't; hlyn can't write into tool results, so it says the
deadline and the caps in a variable a hook can show. Values only: no path,
no other variable.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

import pytest
from conftest import SRC, enforces

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")

SHOW = "import os\nprint(os.environ.get('HLYN_LIMITS'))\n"


def seen(*flags: str, env: dict[str, str] | None = None) -> tuple[dict, float, float]:
    """What the command finds in $HLYN_LIMITS under `flags`, and when the run
    began and ended (seconds since the epoch)."""
    began = time.time()
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--no-report", *flags, "--",
                           sys.executable, "-c", SHOW], capture_output=True, text=True, timeout=60,
                          check=False, env={**os.environ, "PYTHONPATH": SRC, **(env or {})})
    ended = time.time()
    print(f"exit {done.returncode}; the command saw {done.stdout.strip()}; said {done.stderr[-300:]!r}")
    assert done.returncode == 0
    return json.loads(done.stdout), began, ended


def test_the_command_sees_its_deadline_and_caps(tmp_path):
    told, began, ended = seen("--no-log", "--time", "30m", "--idle", "5m", "--file-size", "64MB",
                              "--files", "256")
    assert told["v"] == 1
    assert began + 1800 <= told["deadline"] <= ended + 1800
    limits = told["limits"]
    said = (limits["time"], limits["idle"], limits["file-size"], limits["files"])
    assert said == ("30m", "5m", "64MB", "256")


def test_with_no_limit_given_there_is_no_deadline_and_the_defaults_are_said():
    """The twin: no flag, the same variable: no deadline, what every run has."""
    told, _, _ = seen("--no-log")
    assert told["deadline"] is None
    assert told["limits"]["log-full"] == "stop after 5s"
    assert "time" not in told["limits"] and "idle" not in told["limits"]


def test_it_says_values_only_never_a_path_or_a_variable(tmp_path):
    """The record's path and a variable the command is given are in the run,
    and in neither form in $HLYN_LIMITS."""
    log = tmp_path / "secret-folder-7f3a" / "run.jsonl"
    log.parent.mkdir()
    told, _, _ = seen("--log", str(log), "--env", "TOKEN", "--time", "1h",
                      env={"TOKEN": "tok-8d1e-not-for-limits"})
    text = json.dumps(told)
    assert "secret-folder-7f3a" not in text and "tok-8d1e" not in text and os.sep not in text
    assert set(told) == {"v", "deadline", "limits"}


def test_a_parents_own_hlyn_limits_does_not_reach_the_command():
    """Set before hlyn starts, and kept by name (--env), it is still
    replaced: the command finds only hlyn's."""
    told, _, _ = seen("--no-log", "--env", "HLYN_LIMITS", "--time", "2h",
                      env={"HLYN_LIMITS": '{"deadline": 0}'})
    assert told["deadline"] != 0 and told["limits"]["time"] == "2h"


def test_without_scratch_tmpdir_is_the_agents_own_folder():
    """No --scratch: TMPDIR is the agent's own scratch folder (hlyn-…), never
    a tmpfs path and never something a default stood in for."""
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--no-report", "--no-log", "--",
                           sys.executable, "-c", "import os\nprint(os.environ.get('TMPDIR'))\n"],
                          capture_output=True, text=True, timeout=60, check=False,
                          env={**os.environ, "PYTHONPATH": SRC})
    tmpdir = done.stdout.strip()
    print(f"exit {done.returncode}; TMPDIR {tmpdir!r}; said {done.stderr[-300:]!r}")
    assert done.returncode == 0 and os.path.isabs(tmpdir)
    assert os.path.basename(tmpdir).startswith("hlyn-") and not tmpdir.endswith("/scratch")
