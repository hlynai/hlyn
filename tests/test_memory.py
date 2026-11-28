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
                                   "past it)" if sys.platform == "linux" else
                                   "watched by hlyn (the run's footprints, confirmed by proportional "
                                   "shares past it), then ended"})])
def test_the_record_says_the_cap(given, row):
    rows = [r for r in limits.read(cli.build().parse_args(["run", *given, "--", "true"])).rows()
            if r["limit"] == "memory"]
    print(given, rows)
    assert rows == ([row] if row else [])


SWAPS_HEADER = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"


@pytest.mark.parametrize(("content", "said"), [
    (SWAPS_HEADER, False),  # the header alone: no swap
    (SWAPS_HEADER + "/swapfile                               file\t\t2097148\t\t0\t\t-2\n", True),
    (None, True)], ids=["none", "a swap file", "unreadable"])
def test_swap_is_read_from_proc_swaps(tmp_path, monkeypatch, content, said):
    """Whether the machine swaps decides if swap that can't be turned off for
    the run refuses --memory. (Mutation, 2026-11-28: nothing tested it.)"""
    import builtins

    from hlyn import memory

    fake = tmp_path / "swaps"
    if content is not None:
        fake.write_text(content)
    real = builtins.open

    def opened(path, *args, **kwargs):
        return real(fake if path == "/proc/swaps" else path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", opened)
    got = memory.swapping()
    print(f"/proc/swaps {content!r}: swapping {got}")
    assert got is said


class _Group:
    """A run group whose writes fail where told."""

    run = "/sys/fs/cgroup/hlyn-1.scope/run"

    def __init__(self, failing: set[str]) -> None:
        self.failing, self.written = failing, []

    def limit(self, name: str, value: str) -> None:
        if name in self.failing:
            raise PermissionError(13, "Permission denied")
        self.written.append((name, value))


@pytest.mark.parametrize(("failing", "swaps", "said"), [
    ({"memory.swap.max"}, True, "swap couldn't be turned off for the run (Permission denied), and it "
                                "could stay under the cap by swapping"),
    ({"memory.swap.max"}, False, None),  # nothing to swap into: the cap still holds
    ({"memory.oom.group"}, False, "the cap couldn't be written in /sys/fs/cgroup/hlyn-1.scope/run: "
                                  "Permission denied"),
    (set(), False, None)], ids=["swap stays, swapping", "swap stays, none", "cap refused", "all written"])
def test_a_cap_that_cant_be_written_says_why(monkeypatch, failing, swaps, said):
    """Each failure of set_cap, said with the reason (the twin: every write
    goes through). (Mutation, 2026-11-28: the messages were never checked.)"""
    from hlyn import memory

    monkeypatch.setattr(memory, "swapping", lambda: swaps)
    group = _Group(failing)
    got = memory.set_cap(group, 64 << 20)
    print(f"failing {failing}, swaps {swaps}: {got!r}; written {group.written}")
    assert got == said
    if said is None and not failing:
        assert group.written == [("memory.swap.max", "0"), ("memory.oom.group", "1"),
                                 ("memory.max", str(64 << 20))]
