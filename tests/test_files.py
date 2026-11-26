# SPDX-License-Identifier: Apache-2.0
"""`--files N`: each of the command's processes holds at most N open files and
sockets at once (HL-17.18). The kernel enforces it (RLIMIT_NOFILE, soft and
hard alike, so the command can't raise it back): past it, `open` fails with
EMFILE. Set after hlyn seals, which opens files of its own."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest
from conftest import SRC, enforces

from hlyn import cli, limits

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")

# Opens /dev/null until refused or `most` are open; says how many descriptors
# were open before (probed with fstat: nothing read), how many it opened, the
# errno that stopped it, and whether raising its own limit worked.
OPENS = """
import errno, json, os, resource, sys
most = int(sys.argv[1])
def open_now():
    n = 0
    for fd in range(4096):
        try:
            os.fstat(fd)
            n += 1
        except OSError:
            pass
    return n
before, opened, stopped = open_now(), 0, None
while opened < most:
    try:
        os.open("/dev/null", os.O_RDONLY)
        opened += 1
    except OSError as exc:
        stopped = errno.errorcode.get(exc.errno, exc.errno)
        break
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
try:  # down to 64 (always allowed), then up to 128: allowed only if the hard limit is above it
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(soft, 64), hard))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, hard))
    raised = True
except (OSError, ValueError):
    raised = False
print(json.dumps({"before": before, "opened": opened, "stopped": stopped, "soft": soft, "hard": hard,
                  "raised": raised}))
"""


def opens(most: int, *flags: str) -> dict:
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report", *flags, "--",
                           sys.executable, "-c", OPENS, str(most)],
                          capture_output=True, text=True, timeout=60, check=False,
                          env={**os.environ, "PYTHONPATH": SRC})
    assert done.returncode == 0, done.stderr
    got = json.loads(done.stdout.strip().splitlines()[-1])
    print(flags, got)
    return got


def test_opening_past_n_fails_with_emfile_at_exactly_n():
    got = opens(1000, "--files", "64")
    assert got["stopped"] == "EMFILE" and got["before"] + got["opened"] == 64
    assert (got["soft"], got["hard"]) == (64, 64)


def test_n_files_can_be_open():
    """The allowed twin: as many as fit under the same N all open."""
    got = opens(40, "--files", "64")
    assert got["stopped"] is None and got["opened"] == 40


def test_the_command_cant_raise_it_back():
    got = opens(1, "--files", "64")
    assert got["raised"] is False


def test_without_n_the_command_can_raise_its_own_soft_limit():
    """The twin of the above: the same raise, with no hard limit from hlyn, works."""
    got = opens(1)
    assert got["raised"] is True


def test_with_no_n_given_many_more_open():
    got = opens(1000)
    assert got["stopped"] is None and got["opened"] == 1000


@pytest.mark.parametrize(("given", "row"), [
    ([], None), (["--files", "256"], {"limit": "files", "value": "256", "by": "kernel (RLIMIT_NOFILE)"})])
def test_the_record_says_n(given, row):
    chosen = limits.read(cli.build().parse_args(["run", *given, "--", "true"]))
    rows = [r for r in chosen.rows() if r["limit"] == "files"]
    print(given, rows)
    assert rows == ([row] if row else [])


def test_more_than_the_system_allows_is_refused_with_the_most():
    most = limits._most_files()
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--files", str(most + 1), "--",
                           "/usr/bin/true"], capture_output=True, text=True, timeout=30, check=False,
                          env={**os.environ, "PYTHONPATH": SRC})
    print(most, done.returncode, repr(done.stderr))
    assert done.returncode == 2
    assert done.stderr == f"hlyn: --files {most + 1} is too large.\n      The most is --files {most}\n"


@pytest.mark.parametrize("n", [4, 5])
def test_a_small_n_still_starts_the_command(n):
    """Set after hlyn seals: Landlock's sealing opens each granted path, and
    held to 4 or 5 it can't (measured on Linux: "a path in the policy could
    not be opened"). The command is held to N, hlyn's own start is not."""
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report",
                           "--files", str(n), "--", "/bin/echo", "started"],
                          capture_output=True, text=True, timeout=60, check=False,
                          env={**os.environ, "PYTHONPATH": SRC})
    print(n, done.returncode, repr(done.stdout), repr(done.stderr[-200:]))
    assert done.returncode == 0 and done.stdout == "started\n"
