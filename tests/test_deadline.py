# SPDX-License-Identifier: Apache-2.0
"""Every test has a hard deadline (pytest-timeout, set in pyproject.toml).

A stop that never ended while chains forked overloaded the Mac (2026-11-26).
Now a test that hangs fails, named, and its own cleanup still runs: the
deadline interrupts the test (the "signal" method), it doesn't kill pytest
and leave the test's processes behind.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
import time

import pytest

HANGS = textwrap.dedent("""
    import os, signal, subprocess, time

    def test_hangs(tmp_path):
        child = subprocess.Popen(["sleep", "60"], process_group=0)
        open(os.environ["HLYN_TEST_PID"], "w").write(str(child.pid))
        try:
            time.sleep(60)
        finally:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
""")


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


@pytest.mark.parametrize("deadline", [2, None])
def test_a_test_that_hangs_fails_by_the_deadline_and_its_cleanup_runs(tmp_path, deadline, pytestconfig):
    """With the deadline (2 s here) the hanging test fails, named, within it,
    and its child is ended by its own `finally`. The twin, the same test with
    the deadline off (`--timeout=0`) cut short by us at 6 s, shows it would
    otherwise have gone on."""
    (tmp_path / "test_hangs.py").write_text(HANGS)
    pid = tmp_path / "pid"
    flags = [f"--timeout={deadline}"] if deadline else ["--timeout=0"]
    flags += ["-o", f"timeout_method={pytestconfig.getini('timeout_method')}"]  # the suite's own
    began = time.monotonic()
    try:
        done = subprocess.run([sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-rA", *flags,
                               "-c", os.devnull, "--rootdir", str(tmp_path), str(tmp_path / "test_hangs.py")],
                              check=False, capture_output=True, text=True, timeout=6, cwd=tmp_path,
                              env={**os.environ, "HLYN_TEST_PID": str(pid)})
        out, ended = done.stdout, True
    except subprocess.TimeoutExpired as cut:
        said = cut.stdout or ""
        out, ended = said.decode() if isinstance(said, bytes) else said, False
    took = time.monotonic() - began
    child = int(pid.read_text())
    time.sleep(0.2)
    left = alive(child)
    if left:
        os.killpg(child, 9)
    summary = [row for row in out.splitlines() if row.startswith(("FAILED", "PASSED"))]
    print(f"deadline {deadline}: ended by itself {ended} after {took:.1f} s; {summary}; child left {left}")
    if deadline:
        # timed: the deadline is 2 s; without it the test hangs (cut at 6 s by the twin)
        assert ended and took < 6
        assert summary and summary[0].startswith("FAILED") and "Timeout" in out
        assert not left, "the test's own cleanup ran"
    else:
        assert not ended and took >= 6 and left


def test_the_suite_has_a_deadline(pytestconfig):
    """The default every test gets, unless it says otherwise."""
    got = pytestconfig.getini("timeout")
    print("timeout", got, pytestconfig.getini("timeout_method"))
    assert float(got) > 0 and pytestconfig.getini("timeout_method") == "signal"
