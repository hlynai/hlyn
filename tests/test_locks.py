# SPDX-License-Identifier: Apache-2.0
"""After hlyn stops a run, the git locks it left are named (HL-17.21, T8).

A program stopped mid-`git commit` leaves `.git/index.lock`; every git
command there then fails until it is removed. hlyn names each lock newer than
the run in the folders the run could write, with the line that removes it,
and removes nothing itself. The stop here is the record's disk filling.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest
from conftest import SRC, enforces
from smalldisk import disk
from test_record_full import FILES, ROOM, STOPPED, THEN

from hlyn import locks

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")


@pytest.fixture(autouse=True)
def folders(tmp_path, monkeypatch):
    """As in test_record_full.py: FILES writes beside `work`, refused, so each
    refusal is a record for the full disk."""
    for name in ("work", "outside"):
        (tmp_path / name).mkdir()
    monkeypatch.chdir(tmp_path / "work")


LOCKS = "import os\nos.makedirs('repo/.git', exist_ok=True)\nopen('repo/.git/index.lock', 'w').close()\n"


def run(tmp_path, code: str) -> tuple[int, str]:
    with disk(str(tmp_path)) as small:
        log = small.record(ROOM)
        done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--log", log, "--write",
                               str(tmp_path / "work"), "--", sys.executable, "-c", code],
                              capture_output=True, text=True, timeout=90, check=False,
                              env={**os.environ, "PYTHONPATH": SRC})
    print(f"exit {done.returncode}; said {done.stderr[-600:]!r}")
    return done.returncode, done.stderr


def test_a_lock_left_by_a_stopped_run_is_named_with_how_to_remove_it(tmp_path):
    code, said = run(tmp_path, LOCKS + FILES + THEN)
    lock = os.path.realpath(tmp_path / "work" / "repo" / ".git" / "index.lock")
    assert code == STOPPED
    assert f"hlyn: the stop left a git lock: {lock}." in said
    assert f"      If no git command is running there, remove it: rm {lock}" in said
    assert os.path.exists(lock), "named, never removed"


def test_a_lock_older_than_the_run_is_not_named(tmp_path):
    """The twin: the same lock, there before the run started (someone else's
    git command), is not the stop's."""
    old = tmp_path / "work" / "repo" / ".git"
    old.mkdir(parents=True)
    (old / "index.lock").touch()
    os.utime(old / "index.lock", (time.time() - 60, time.time() - 60))
    code, said = run(tmp_path, FILES + THEN)
    assert code == STOPPED and "git lock" not in said


def test_a_run_that_ends_by_itself_names_no_lock(tmp_path):
    """Only a stop is said to leave one: a command that ends by itself left
    what it meant to."""
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--write", str(tmp_path / "work"), "--",
            sys.executable, "-c", LOCKS]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False,
                          env={**os.environ, "PYTHONPATH": SRC})
    print(done.returncode, repr(done.stderr))
    assert done.returncode == 0 and "git lock" not in done.stderr


def test_locks_are_looked_for_in_the_folder_and_just_under_it(tmp_path):
    """Bounded: the granted folder's repository and its direct subfolders'."""
    for where in ("", "a/", "a/b/"):
        (tmp_path / f"{where}.git").mkdir(parents=True)
        (tmp_path / f"{where}.git" / "index.lock").touch()
    found = locks.left([str(tmp_path)], time.time() - 5)
    print(found)
    want = [str(tmp_path / ".git" / "index.lock"), str(tmp_path / "a" / ".git" / "index.lock")]
    assert sorted(found) == sorted(want)
