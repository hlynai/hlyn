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
# new every moment (some 16,000 a second on the systemd bed). It says its
# process group (the command's: nothing else runs in it) and every link exits
# by itself past END, so it ends even if hlyn and the test's sweep both miss
# it (HL-89). `ps` can't tell whether it is alive: it lists /proc, then reads
# each entry, and a link is gone by then (on GitHub's x86_64 runner it never
# saw one). So the chain says so itself: a beat, the time, every 10 ms (the
# last beat's time passes from link to link), and why a link ended early (an
# exception, a signal it can catch), to a file opened before its loop.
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
        beat = 0.0
        try:
            while (now := time.time()) < END:
                if now - beat >= 0.01:
                    os.write(told, f"beat {now}\\n".encode())
                    beat = now
                if os.fork():
                    os._exit(0)
            said("reached its end")
        except BaseException as exc:
            said(repr(exc))
        os._exit(0)
""")
RUNS = 10


def chain_beats(told: str) -> list[float]:
    """When the chain beat (each 10 ms while any link runs)."""
    with open(told) as fh:
        return [float(line.split()[1]) for line in fh if line.startswith("beat ")]


def chain_said(told: str) -> str:
    """Why links ended early, in the chain's own words."""
    with open(told) as fh:
        return "".join(line for line in fh if not line.startswith("beat "))


def chain_swept(group: int, told: str) -> None:
    """Freeze, then kill, the chain's process group (never this test's own:
    hlyn runs in a group of its own, `process_group=0`), and check it stopped
    beating. A link mid-fork can miss one signal to the group (macOS): it is
    frozen again until no beat comes."""
    import signal

    assert group != os.getpgrp(), "the chain is in the test's own group"
    for _ in range(100):
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(group, signal.SIGSTOP)
        frozen = time.time()
        time.sleep(0.05)
        if not [beat for beat in chain_beats(told) if beat > frozen]:
            break
    for _ in range(10):
        # macOS answers EPERM while a member of the group is exiting: the
        # beats, checked next, say whether the chain stopped.
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(group, signal.SIGKILL)
    killed = time.time()
    time.sleep(0.2)
    late = [beat for beat in chain_beats(told) if beat > killed]
    assert late == [], f"the test's own sweep left the chain beating: {late[:3]}"


def chain_run(*flags: str) -> tuple[int, int, float, str, str]:
    """One run leaving a chain: hlyn's exit status, how many times the chain
    beat in the 0.3 s after hlyn returned (none: gone), how long hlyn took,
    what it said, and why links ended early (the chain's own words)."""
    with tempfile.TemporaryDirectory() as out:
        told, script = os.path.join(out, "told"), os.path.join(out, "chain.py")
        with open(script, "w") as fh:
            fh.write(CHAIN)
        began = time.monotonic()
        done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--write", out, *flags,
                               "--", sys.executable, script, "20", told], capture_output=True, text=True,
                              timeout=60, check=False, env=env(), process_group=0)
        returned, took = time.time(), time.monotonic() - began
        group = int(done.stdout.split()[0])  # no pid namespace of its own here: the group ps knows
        time.sleep(0.3)
        after = [beat for beat in chain_beats(told) if beat > returned + 0.05]
        chain_swept(group, told)
        words = chain_said(told)
    return done.returncode, len(after), took, done.stderr, words


def test_a_fork_and_exit_chain_left_by_a_finished_command_is_ended_every_time():
    """The command leaves one chain and exits. Ten runs: after each, nothing
    of the chain is left. One scan finding nothing can't be trusted (a link
    may be between forks): the ending looks again (HL-89)."""
    escaped = []
    for n in range(RUNS):
        status, beats, took, said, why = chain_run()
        print(f"run {n + 1}: exit {status} after {took:.2f} s; the chain beat {beats} times after; "
              f"said {said[-200:]!r}; the chain said {why!r}")
        assert status == 0
        if beats:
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
        status, beats, took, said, why = chain_run("--keep-running")
        print(f"run {n + 1}: exit {status} after {took:.2f} s; the chain beat {beats} times after; "
              f"said {said!r}; the chain said {why!r}")
        assert status == 0 and beats, f"the chain stopped beating; it said {why!r}"
        if "hlyn: kept running, still confined:" not in said:
            silent.append(n + 1)
    print(f"said nothing in runs {silent} of {RUNS}")
    assert silent == []
