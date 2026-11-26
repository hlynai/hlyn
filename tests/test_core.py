# SPDX-License-Identifier: Apache-2.0
"""No crash dumps of the command by default (HL-17.19, T30).

A core file is a copy of the crashed process's memory: an agent's holds the
keys and prompts it was working with, written where anyone who reads the
folder finds them. hlyn sets RLIMIT_CORE to 1, soft and hard, in the command
(1 writes no file, a core needing a page; and it is the one value at which
the kernel also skips a piped core). --core-dumps leaves it as it was.
macOS keeps its own crash reports (ReportCrash), which this does not cover:
the limits row says so.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest
from conftest import SRC, enforces

from hlyn import cli, limits

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")

# Says its core limit, raises it as far as it may, then crashes (abort) in
# the folder it was started in.
CRASHES = """
import json, os, resource, sys
before = resource.getrlimit(resource.RLIMIT_CORE)
try:
    resource.setrlimit(resource.RLIMIT_CORE, (before[1], before[1]))
except (OSError, ValueError):
    pass
print(json.dumps({"before": before, "after": resource.getrlimit(resource.RLIMIT_CORE)}), flush=True)
os.abort()
"""


def crash(tmp_path, *flags: str) -> tuple[dict, int, list[str]]:
    work = tmp_path / "work"
    work.mkdir()
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report", *flags,
                           "--write", str(work), "--", sys.executable, "-c", CRASHES],
                          capture_output=True, text=True, timeout=60, check=False, cwd=work,
                          env={**os.environ, "PYTHONPATH": SRC})
    said = json.loads(done.stdout.strip().splitlines()[0])
    cores = sorted(name for name in os.listdir(work) if name.startswith("core"))
    print(flags, said, f"exit {done.returncode}; core files {cores}")
    return said, done.returncode, cores


def file_cores() -> bool:
    """Whether this kernel writes a core as a file in the crashed process's folder."""
    try:
        with open("/proc/sys/kernel/core_pattern") as fh:
            return fh.read().strip() in ("core", "core.%p")
    except OSError:
        return False


def test_the_commands_core_limit_is_1_and_it_cant_raise_it(tmp_path):
    """Both systems: the limit the command finds, and keeps after trying."""
    said, code, _ = crash(tmp_path)
    assert said["before"] == [1, 1] and said["after"] == [1, 1]
    assert code == 134


@pytest.mark.skipif(not file_cores(), reason="core files go elsewhere here (core_pattern), HL-83")
def test_a_crash_writes_no_core_file(tmp_path):
    _, code, cores = crash(tmp_path)
    assert code == 134 and cores == []


@pytest.mark.skipif(not file_cores(), reason="core files go elsewhere here (core_pattern), HL-83")
def test_with_core_dumps_allowed_the_same_crash_writes_one(tmp_path):
    """The allowed twin: --core-dumps, the same crash, and the core is there."""
    said, code, cores = crash(tmp_path, "--core-dumps")
    assert code == 134 and said["after"][0] != 1 and cores == ["core"]


@pytest.mark.parametrize(("given", "value"), [([], "off"), (["--core-dumps"], "allowed")])
def test_the_record_says_whether_crash_dumps_are_allowed(given, value):
    rows = [r for r in limits.read(cli.build().parse_args(["run", *given, "--", "true"])).rows()
            if r["limit"] == "crash-dumps"]
    print(given, rows)
    assert len(rows) == 1 and rows[0]["value"] == value and rows[0]["by"].startswith("kernel (RLIMIT_CORE)")
    if sys.platform == "darwin":
        assert rows[0]["by"].endswith("macOS's own crash reports are not covered")
