# SPDX-License-Identifier: Apache-2.0
"""What the command leaves running is ended when it ends (HL-17.14, T36, T40).

By default each program it left (detached, a daemon) is asked to go with
SIGTERM, given 2 s to save its work, then ended by the stop procedure; with
--keep-running it stays, confined, and the report names it. Routes: the
launcher as a subreaper (Linux), the canary (macOS), and the agent's own
process view, whose pid 1 asks them itself before it exits (Linux).
"""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys
import tempfile
import textwrap
import time

import pytest
from conftest import SRC, enforces, namespaces_ok

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")

# The command: a daemon of its own (setsid, a double fork) that says its pid,
# and when asked to go (SIGTERM) writes "saved" first, or with "deaf" ignores
# it; then the command exits.
DAEMON = textwrap.dedent("""
    import os, signal, sys, time
    out, deaf = sys.argv[1], sys.argv[2] == "deaf"
    if os.fork() == 0:
        os.setsid()
        if os.fork() == 0:
            def save(*_):
                time.sleep(0.5)  # work that takes a moment
                open(out + "/saved", "w").write("saved")
                os._exit(0)
            signal.signal(signal.SIGTERM, signal.SIG_IGN if deaf else save)
            null = os.open(os.devnull, os.O_RDWR)
            for fd in (0, 1, 2):
                os.dup2(null, fd)
            open(out + "/pid", "w").write(str(os.getpid()))
            time.sleep(60)
            os._exit(0)
        os._exit(0)
    os.wait()
    while not os.path.exists(out + "/pid"):
        time.sleep(0.02)
""")

# The run in the agent's own process view, as `hlyn claude` makes it.
OWN = ("import sys\nfrom hlyn import cli, limits\nfrom hlyn.policy import Policy\n"
       "keep = sys.argv[1] == 'keep'\n"
       "sys.exit(cli._launch([sys.executable, '-c', sys.argv[2], *sys.argv[3:]],\n"
       "                     Policy(write=(sys.argv[3],), log=False), own=True,\n"
       "                     chosen=limits.Limits(keep_running=keep)))\n")


def env() -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": SRC}


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def run(tmp_path, how: str, *flags: str, own: bool = False) -> tuple[subprocess.CompletedProcess, int, float]:
    out = tmp_path / "out"
    out.mkdir()
    if own:
        keep = "keep" if "--keep-running" in flags else "end"
        argv = [sys.executable, "-c", OWN, keep, DAEMON, str(out), how]
    else:
        argv = [sys.executable, "-m", "hlyn.cli", "run", "--no-log", *flags, "--write", str(out), "--",
                sys.executable, "-c", DAEMON, str(out), how]
    began = time.monotonic()
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False, env=env())
    took = time.monotonic() - began
    pid = int((out / "pid").read_text()) if (out / "pid").exists() else -1
    return done, pid, took


def namespaced():
    if sys.platform != "linux":
        pytest.skip("the agent's own process view is Linux's")

    if not namespaces_ok():
        pytest.skip("pid and user namespaces can't be made here")


@pytest.mark.parametrize("route", ["launcher", "own process view"])
def test_a_daemon_left_running_is_asked_to_go_and_saves_its_work(tmp_path, route):
    """Asked with SIGTERM, it has time to save (0.5 s of its 2) and is gone."""
    own = route == "own process view"
    if own:
        namespaced()
    done, pid, took = run(tmp_path, "saves", own=own)
    saved = (tmp_path / "out" / "saved").exists()
    left = pid > 0 and alive(pid)
    if left:
        os.kill(pid, 9)
    print(f"{route}: exit {done.returncode} after {took:.1f} s; the daemon {pid} saved {saved}, "
          f"alive after {left}; said {done.stderr[-300:]!r}")
    assert done.returncode == 0 and pid > 0
    assert saved and not left


@pytest.mark.parametrize("route", ["launcher", "own process view"])
def test_a_daemon_that_ignores_being_asked_is_ended_anyway(tmp_path, route):
    """It ignores SIGTERM: after the grace it is killed, never saving."""
    own = route == "own process view"
    if own:
        namespaced()
    done, pid, took = run(tmp_path, "deaf", own=own)
    left = pid > 0 and alive(pid)
    if left:
        os.kill(pid, 9)
    print(f"{route}: exit {done.returncode} after {took:.1f} s; the daemon {pid} alive after {left}")
    assert done.returncode == 0 and pid > 0 and not left
    assert not (tmp_path / "out" / "saved").exists()
    assert took >= 2.0, "it had its grace first"


def test_keep_running_leaves_the_daemon_and_names_it(tmp_path):
    """The twin: with --keep-running it is never asked, stays running, and
    the report gives its pid and how to stop it."""
    done, pid, took = run(tmp_path, "saves", "--keep-running")
    left = pid > 0 and alive(pid)
    if left:
        os.kill(pid, 9)
    print(f"exit {done.returncode} after {took:.1f} s; the daemon {pid} alive after {left}; "
          f"said {done.stderr!r}")
    assert done.returncode == 0 and left
    assert not (tmp_path / "out" / "saved").exists()
    assert "hlyn: kept running, still confined: 1 program (" in done.stderr
    assert f"      Stop them with: kill {pid}" in done.stderr


def test_keep_running_in_the_agents_own_process_view_is_refused(tmp_path):
    """Its pid 1 exits with the command and the kernel ends what is left: a
    program can't be kept there. Refused before the command starts, naming
    the flag (T40)."""
    namespaced()
    done, pid, _ = run(tmp_path, "saves", "--keep-running", own=True)
    print(f"exit {done.returncode}; said {done.stderr!r}; the daemon {pid}")
    assert done.returncode != 0 and pid == -1
    assert "--keep-running can't keep programs in the agent's own process view" in done.stderr


# One fork-and-exit chain left by a command that then exits by itself: each
# link forks the next and exits at once, so the chain's one live process is
# new every moment. It says its process group (the command's: nothing else
# runs in it) and every link exits by itself past END, so it ends even if
# hlyn and the test's sweep both miss it (HL-89). A link that ends early (an
# exception, a signal it can catch) writes why to the file it is given, so a
# chain gone too soon is told, not guessed at.
CHAIN = textwrap.dedent("""
    import os, signal, sys, time
    END = time.time() + float(sys.argv[1])
    told = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)  # now: later it may not open
    def said(text):
        os.write(told, f"{os.getpid()} {text}\\n".encode())
    print(os.getpgrp(), flush=True)
    if os.fork() == 0:
        null = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(null, fd)
        for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGPIPE):
            signal.signal(number, lambda n, _: (said(f"signal {n}"), os._exit(0)))
        try:
            while time.time() < END:
                if os.fork():
                    os._exit(0)
            said("reached its end")
        except BaseException as exc:
            said(repr(exc))
        os._exit(0)
""")
RUNS = 10


def chain_pids(mark: str, group: int) -> dict[int, tuple[str, int]]:
    """The chain's live processes, each with its state and process group as
    `ps` here sees them. On Linux, those whose command line holds `mark` (the
    run's own file: no other process has it), not the group the command
    printed: in a pid namespace of its own that number is not this one's. On
    macOS, which has no pid namespaces and won't show a confined process's
    command line to `ps`, the group it printed."""
    rows = subprocess.run(["ps", "-axwwo", "pid=,pgid=,stat=,args="], capture_output=True, text=True,
                          check=True).stdout.split("\n")
    found = {}
    for row in rows:
        cells = row.split(None, 3)
        if len(cells) < 4 or cells[2].startswith("Z"):
            continue
        # Not hlyn's own helpers: forks of `hlyn.cli run ... -- <the chain>`, their command line holds it too.
        ours = int(cells[1]) == group if sys.platform == "darwin" else (mark in cells[3]
                                                                        and "hlyn.cli" not in cells[3])
        if ours:
            found[int(cells[0])] = (cells[2], int(cells[1]))
    return found


def chain_left(mark: str, group: int, looks: int = 10) -> list[str]:
    """The chain's processes, each as "pid state", seen in any of `looks`
    snapshots over about 0.3 s: one `ps` can pass between a chain's links as
    hlyn's own scan could (it saw none in 1 of 4 runs on the systemd bed
    while the chain ran), and a test reading "none left" from one look
    would pass on a miss."""
    seen: dict[int, str] = {}
    for _ in range(looks):
        for pid, (state, _) in chain_pids(mark, group).items():
            seen.setdefault(pid, state)
        time.sleep(0.03)
    return [f"{pid} {state}" for pid, state in seen.items()]


def chain_swept(mark: str, group: int) -> None:
    """Freeze, then kill, the chain's process group: the one `ps` shows its
    links in (never this test's own: hlyn runs in a group of its own,
    `process_group=0`). Looked for up to ten times: a look can miss it."""
    import signal

    groups: set[int] = set()
    for _ in range(10):
        groups = {seen for _, seen in chain_pids(mark, group).values()}
        if groups:
            break
        time.sleep(0.03)
    assert os.getpgrp() not in groups, "the chain is in the test's own group"
    for seen in groups:
        # A link mid-fork can miss one signal to the group (macOS): stop the
        # group until ps shows every process in it stopped, then kill it
        # until none is left.
        for _ in range(200):
            with contextlib.suppress(ProcessLookupError):
                os.killpg(seen, signal.SIGSTOP)
            states = [state for state, at in chain_pids(mark, group).values() if at == seen]
            if all(state.startswith("T") for state in states):
                break
        for _ in range(200):
            with contextlib.suppress(ProcessLookupError):
                os.killpg(seen, signal.SIGKILL)
            if not [at for _, at in chain_pids(mark, group).values() if at == seen]:
                break
            time.sleep(0.01)


def chain_run(*flags: str) -> tuple[int, list[str], float, str, str]:
    """One run leaving a chain: hlyn's exit status, the chain's processes
    seen 0.3 s after, how long hlyn took, what it said, and why any link
    ended early (the chain's own words, empty if none)."""
    with tempfile.TemporaryDirectory() as out:
        why, script = os.path.join(out, "why"), os.path.join(out, "chain.py")
        with open(script, "w") as fh:  # a file, not -c: its newlines would split ps's rows
            fh.write(CHAIN)
        began = time.monotonic()
        done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--write", out, *flags,
                               "--", sys.executable, script, "20", why], capture_output=True, text=True,
                              timeout=60, check=False, env=env(), process_group=0)
        took = time.monotonic() - began
        group = int(done.stdout.split()[0])  # as the command saw it
        time.sleep(0.3)
        left = chain_left(why, group)
        chain_swept(why, group)
        swept = chain_left(why, group, looks=3)
        for _ in range(10):  # killed, a link may still show while it exits
            if not swept:
                break
            time.sleep(0.1)
            swept = chain_left(why, group, looks=3)
        assert swept == [], f"the test's own sweep left part of the chain: {swept}"
        told = ""
        if os.path.exists(why):
            with open(why) as fh:
                told = fh.read()
    return done.returncode, left, took, done.stderr, told


def test_a_fork_and_exit_chain_left_by_a_finished_command_is_ended_every_time():
    """The command leaves one chain and exits. Ten runs: after each, nothing
    of the chain is left. One scan finding nothing can't be trusted (a link
    may be between forks): the ending looks again (HL-89)."""
    escaped = []
    for n in range(RUNS):
        status, left, took, said, why = chain_run()
        print(f"run {n + 1}: exit {status} after {took:.2f} s; left {left}; said {said[-200:]!r}; "
              f"the chain said {why!r}")
        assert status == 0
        if left:
            escaped.append(n + 1)
    print(f"escaped in runs {escaped} of {RUNS}")
    assert escaped == []


def test_keep_running_leaves_the_chain_running_and_says_so_every_time():
    """The twin: with --keep-running the chain is never ended, and the
    report names it in every one of ten runs. Its count is a scan too: one
    finding nothing said nothing in 1 of 10 runs on the root bed while the
    chain ran (2026-12-01), so it looks again."""
    silent = []
    for n in range(RUNS):
        status, left, took, said, why = chain_run("--keep-running")
        print(f"run {n + 1}: exit {status} after {took:.2f} s; left {left}; said {said!r}; "
              f"the chain said {why!r}")
        assert status == 0 and left, f"the chain is gone; it said {why!r}"
        if "hlyn: kept running, still confined:" not in said:
            silent.append(n + 1)
    print(f"said nothing in runs {silent} of {RUNS}")
    assert silent == []
