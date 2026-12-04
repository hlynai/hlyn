# SPDX-License-Identifier: Apache-2.0
"""macOS: a command macOS reported nothing from is said to be unheard (HL-109).

Seatbelt reports every program's start (/dev/dtracehelper, refused by the
profile; 90 runs of 90 heard it from Python, Rust and C), so a run that
heard nothing at all from the command's own process lost its reports. A
program just built, run the first time after the Mac sat idle, was heard
from not at all three runs in a row, its refusal of a secret unlisted and
nothing said (FINDINGS, "every refusal of a just-built program").

The real loss can't be made on demand (it needs a cold Mac), so the test
makes the listener deaf: every report it would take is dropped. The twin is
the same run with the listener as it is.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import SRC, enforces

pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="macOS's system log")

# hlyn, with every report the listener would take dropped (`DEAF`) or not.
DRIVER = """
import os, sys
if os.environ.get("DEAF"):
    from hlyn.core import oslog
    oslog.parse = lambda line, tag: None
from hlyn.cli import main
raise SystemExit(main())
"""


def _run(tmp_path: Path, deaf: bool) -> dict:
    secret = tmp_path / "outside" / "secret.txt"
    secret.parent.mkdir()
    secret.write_text("s")
    env = {**os.environ, "PYTHONPATH": SRC, **({"DEAF": "1"} if deaf else {})}
    done = subprocess.run([sys.executable, "-c", DRIVER, "run", "--no-log", "--json", "--", "/bin/cat",
                           str(secret)], capture_output=True, text=True, timeout=120, env=env, check=False)
    report = json.loads(done.stderr.strip().splitlines()[-1])
    print(f"deaf={deaf}: exit {done.returncode}, stdout {done.stdout!r}, blocked "
          f"{[item['target'] for item in report['blocked']]}, why {report['why']!r}")
    return report


def test_a_command_heard_from_not_at_all_is_said_to_be_unheard(tmp_path):
    if not enforces():
        pytest.skip("this machine can't enforce")
    report = _run(tmp_path, deaf=True)
    assert report["exit"] == 1  # cat was refused the secret: it ran
    assert report["why"] == ("macOS reported nothing from cat, not even its start, so what it was refused "
                             "may be missing (seen for a program just built)")


def test_a_command_heard_from_says_nothing_more(tmp_path):
    """The twin: the same run, heard, lists the refusal and adds no note."""
    if not enforces():
        pytest.skip("this machine can't enforce")
    report = _run(tmp_path, deaf=False)
    assert report["exit"] == 1
    secret = os.path.realpath(tmp_path / "outside" / "secret.txt")  # the report says /var, not /private/var
    assert [os.path.realpath(item["target"]) for item in report["blocked"]] == [secret]
    assert report["why"] is None


def test_a_command_that_finished_unheard_says_so_in_one_line(tmp_path):
    """A run that succeeded is otherwise silent: unheard, it may have worked
    around refusals no one will see, so it says so."""
    if not enforces():
        pytest.skip("this machine can't enforce")
    env = {**os.environ, "PYTHONPATH": SRC, "DEAF": "1"}
    done = subprocess.run([sys.executable, "-c", DRIVER, "run", "--no-log", "--", "/bin/echo", "hi"],
                          capture_output=True, text=True, timeout=120, env=env, check=False)
    print(f"exit {done.returncode}; stdout {done.stdout!r}; stderr {done.stderr!r}")
    assert done.returncode == 0 and done.stdout == "hi\n"
    assert done.stderr == ("hlyn: the command finished, but what hlyn blocked could not be listed: "
                           "macOS reported nothing from echo, not even its start, so what it was refused "
                           "may be missing (seen for a program just built).\n")


def test_a_command_that_never_started_is_not_called_unheard(tmp_path):
    """Nothing to hear from a program that never ran: its exec failed after
    hlyn's fork (not an executable), and the one message about it is enough."""
    junk = tmp_path / "junk"
    junk.write_bytes(b"not a program\0\1")
    junk.chmod(0o755)
    record = tmp_path / "r.jsonl"
    env = {**os.environ, "PYTHONPATH": SRC, "DEAF": "1"}
    done = subprocess.run([sys.executable, "-c", DRIVER, "run", "--log", str(record), "--", str(junk)],
                          capture_output=True, text=True, timeout=120, env=env, check=False)
    rows = [json.loads(line) for line in record.read_text().splitlines()]
    used = next(row for row in rows if row.get("kind") == "usage")
    print(f"exit {done.returncode}; stderr {done.stderr!r}; usage {used}")
    assert done.returncode == 1
    assert done.stderr == f"hlyn: can't start {junk}: Exec format error.\n"
    assert used["status"] == "hlyn-error" and "refusals_incomplete" not in used  # the record says no more
