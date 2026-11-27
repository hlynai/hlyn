# SPDX-License-Identifier: Apache-2.0
"""--memory in the run's own cgroup (HL-17.31): memory.max with swap off and
the whole run killed together (oom.group); hlyn, outside the group, says so.

The cgroup cases run where the user's systemd gives the run a scope
(`tools/sdtest.sh`); the refusals everywhere. Sizes stay small (64 MB caps,
160 MB allocated) and every run has a deadline.
"""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
import sys
import textwrap

import pytest
from conftest import SRC, enforces

from hlyn import cgroup, cli, limits

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
tier = pytest.mark.skipif(sys.platform != "linux" or cgroup.manager() is not None,
                          reason="no cgroup tier here (tools/sdtest.sh has one)")

# Leaves a sleeper in a session of its own (what --keep-running would keep),
# then allocates MB megabytes and touches every page, so each is charged.
HOG = textwrap.dedent("""
    import os, sys, time
    pid = os.fork()
    if pid == 0:
        os.setsid()
        null = os.open("/dev/null", os.O_RDWR)  # let go of the caller's pipes: it waits for them to close
        for fd in (0, 1, 2):
            os.dup2(null, fd)
        time.sleep(30)
        os._exit(0)
    print("sleeper", pid, flush=True)
    size = int(sys.argv[1]) << 20
    block = bytearray(size)
    for at in range(0, size, 4096):
        block[at] = 1
    print("allocated", flush=True)
""")


def env(session: bool = True) -> dict[str, str]:
    """The user's session (the cgroup tier), or none (no tier)."""
    hidden = () if session else ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")
    return {**{k: v for k, v in os.environ.items() if k not in hidden}, "PYTHONPATH": SRC}


def hog(cap: str, mb: int, *flags: str,
        session: bool = True) -> tuple[subprocess.CompletedProcess, int | None]:
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--memory", cap, *flags, "--",
            sys.executable, "-c", HOG, str(mb)]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False, env=env(session))
    words = done.stdout.split()
    sleeper = int(words[1]) if words[:1] == ["sleeper"] else None
    print(f"--memory {cap}, {mb} MB: exit {done.returncode}; printed {done.stdout!r}; said {done.stderr!r}")
    return done, sleeper


def alive(pid: int | None) -> bool:
    if pid is None:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    with open(f"/proc/{pid}/stat", encoding="ascii") as fh:  # a zombie is gone, only not yet reaped
        return fh.read().rsplit(")", 1)[1].split()[0] != "Z"


@tier
def test_past_the_cap_the_whole_run_is_ended_and_hlyn_says_so(tmp_path):
    """160 MB under --memory 64MB, with a sleeper kept (--keep-running):
    the kernel ends every process of the run (oom.group), the sleeper too;
    hlyn, outside, reports the stop, exits 124 and records it."""
    log = tmp_path / "run.jsonl"
    done, sleeper = hog("64MB", 160, "--keep-running", "--log", str(log))
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    stopped = [(r["limit"], r["value"], r["by"]) for r in rows if r["kind"] == "stopped"]
    used = next(r for r in rows if r["kind"] == "usage")
    said = next(r for r in rows if r["kind"] == "limits")["limits"]
    print({"sleeper alive": alive(sleeper), "stopped": stopped, "usage": used})
    assert sleeper is not None and not alive(sleeper)
    assert done.returncode == 124 and "allocated" not in done.stdout
    assert done.stderr.startswith("hlyn: ✗ stopped: the run reached --memory 64MB, and the kernel ended "
                                  "every process of it.\n      Allow more with --memory 128MB\n")
    assert "exited with signal 9" not in done.stderr  # the stop is said, not a crash to allow around
    assert stopped == [("memory", "64MB", "kernel (cgroup memory.max)")]
    assert used["status"] == "stopped"
    assert used["memory_peak"]["method"] == "cgroup memory.peak (the whole run)"
    assert 60 << 20 <= used["memory_peak"]["value"] <= 64 << 20  # held up to the cap, never past it
    assert {"limit": "memory", "value": "64MB",
            "by": "kernel (cgroup memory.max, swap off: the whole run ended together past it)"} in said


@tier
def test_under_the_cap_it_runs_and_the_kept_sleeper_stays():
    """The allowed twin: 160 MB under --memory 256MB allocates, exits 0,
    and the sleeper --keep-running keeps is still there (then ended here)."""
    done, sleeper = hog("256MB", 160, "--keep-running", "--no-log")
    try:
        assert done.returncode == 0 and done.stdout.endswith("allocated\n")
        assert alive(sleeper) and "stopped" not in done.stderr
    finally:
        if sleeper is not None:
            with contextlib.suppress(ProcessLookupError):
                os.kill(sleeper, signal.SIGKILL)


@pytest.mark.parametrize("also", [[], ["--processes", "50"]])
def test_without_a_cgroup_it_is_refused_with_the_reason(also):
    """No other tier yet (the watched one is HL-17.33): refused before
    anything runs, with --processes or without (alone, that one would fall
    back to the namespace count); on macOS, refused too (HL-17.34)."""
    if sys.platform == "linux" and cgroup.manager() is None and os.environ.get("XDG_RUNTIME_DIR"):
        session = False  # hide the session: no cgroup tier
    else:
        session = True
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--memory", "64MB", *also, "--",
            "/bin/echo", "ran"]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False, env=env(session))
    print(done.returncode, repr(done.stdout), repr(done.stderr))
    assert done.returncode == 2 and done.stdout == ""
    if sys.platform == "darwin":
        assert done.stderr == "hlyn: --memory isn't available on macOS yet.\n      Run without --memory\n"
        return
    lines = done.stderr.splitlines()
    assert lines[0] == "hlyn: --memory needs a cgroup of the run's own, and this machine can't give one:"
    assert lines[1].startswith("      cgroup:     ")
    assert lines[2:] == ["                  allowed by: a systemd login for this user (a desktop, or ssh "
                         "with pam_systemd)",
                         "      Run without --memory (hlyn probe shows what this machine allows)"]


@tier
def test_a_write_grant_over_the_cgroup_files_is_refused():
    """T43: the agent could lift its own cap: refused, naming --memory."""
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--memory", "64MB", "--write", "/sys", "--",
            "/bin/echo", "ran"]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False, env=env())
    print(done.returncode, repr(done.stderr))
    assert done.returncode == 2
    assert done.stderr == ("hlyn: --memory can't hold while --write /sys lets the command change its own "
                           "limit (it covers /sys/fs/cgroup).\n"
                           "      Narrow that grant, or run without --memory\n")


@pytest.mark.parametrize(("given", "row"), [
    ([], None),
    (["--memory", "512MB"], {"limit": "memory", "value": "512MB",
                             "by": "kernel (cgroup memory.max, swap off: the whole run ended together "
                                   "past it)"})])
def test_the_record_says_the_cap(given, row):
    rows = [r for r in limits.read(cli.build().parse_args(["run", *given, "--", "true"])).rows()
            if r["limit"] == "memory"]
    print(given, rows)
    assert rows == ([row] if row else [])
