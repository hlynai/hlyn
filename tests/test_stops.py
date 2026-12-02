# SPDX-License-Identifier: Apache-2.0
"""Stops: of the command by the user (Ctrl-Z, a shell resuming the job), and,
from HL-17.12, of the whole run by hlyn.

hlyn run stops with its command so the shell sees the job stop. Resumed, it
woke the gate itself, and that SIGCONT woke a command that had stopped again
meanwhile: the shell never saw the second stop (HL-87; macOS lost it 24 times
in 30, Linux 4). It now wakes the gate only when nothing else did.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import sys
import time

import pytest
from conftest import SRC, enforces
from ptystate import run

from hlyn import tree

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")


def env() -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": SRC, "TERM": "xterm"}


def confined(code: str, *flags: str) -> list[str]:
    return [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report", *flags, "--",
            sys.executable, "-c", code]


@pytest.mark.parametrize("stops", [2, 3])
def test_every_stop_in_a_row_reaches_the_shell(stops):
    """The command stops itself `stops` times with nothing between; a shell
    resumes the job after each. Every one is seen, ten runs of ten."""
    code = "import os, signal\n" + "os.kill(os.getpid(), signal.SIGSTOP)\n" * stops
    seen = [run(confined(code), env=env()) for _ in range(10)]
    print([(s.exit, len(s.stops)) for s in seen])
    assert [(s.exit, len(s.stops)) for s in seen] == [(0, stops)] * 10


def test_a_resume_sent_to_hlyn_alone_still_wakes_the_command():
    """The twin: not a shell resuming the whole job, but a SIGCONT to hlyn's
    process only. Nothing else wakes the gate, so hlyn does, and the command
    runs on and ends."""
    code = "import os, signal\nos.kill(os.getpid(), signal.SIGSTOP)\nprint('back', flush=True)\n"
    # A group of its own, so no SIGCONT reaches the rest by group. Waited for
    # here with WUNTRACED, which Popen's own wait doesn't report.
    hlyn = subprocess.Popen(confined(code), env=env(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            process_group=0)
    pid, read = hlyn.pid, hlyn.stdout.fileno()
    try:
        _, status = os.waitpid(pid, os.WUNTRACED)
        stopped = os.WIFSTOPPED(status)
        os.kill(pid, signal.SIGCONT)
        end = time.monotonic() + 30
        while True:
            got, status = os.waitpid(pid, os.WNOHANG | os.WUNTRACED)
            if got and not os.WIFSTOPPED(status):
                break
            if time.monotonic() > end:
                os.killpg(pid, signal.SIGKILL)
                pytest.fail("the command was never woken")
            time.sleep(0.05)
        out = os.read(read, 1024).decode()
    finally:
        hlyn.returncode = 0  # waited for above
        hlyn.stdout.close()
    code = os.waitstatus_to_exitcode(status)
    print(f"hlyn stopped with its command: {stopped}; then exit {code}, said {out!r}")
    assert stopped
    assert code == 0 and out == "back\n"


def states(root: int) -> str:
    """Each process from `root` down (Linux): pid, group, state, and its
    pending, blocked, ignored and caught signals. Elsewhere, `root` only."""
    if sys.platform != "linux":
        return f"{root} (Linux only)"
    rows, todo = [], [root]
    while todo:
        pid = todo.pop()
        fields = {}
        try:
            with open(f"/proc/{pid}/status") as fh:
                for line in fh:
                    key, _, value = line.partition(":")
                    if key in ("State", "SigPnd", "ShdPnd", "SigBlk", "SigIgn", "SigCgt", "NSpgid"):
                        fields[key] = value.split()[0]
            todo += tree.children(pid)
        except OSError:
            fields["gone"] = "yes"
        rows.append(f"{pid} {fields}")
    return "\n".join(rows)


@pytest.mark.parametrize("net", [(), ("--net", "example.com")], ids=["no-gate", "behind-a-gate"])
def test_ctrl_z_sent_to_hlyn_alone_stops_the_whole_run(net):
    """`kill -TSTP` to hlyn's pid: hlyn passes it on, as it does SIGTERM,
    and stops only once the command has; never first (the shell would take
    the job for stopped while the command ran). The command ticks every
    20 ms: none while stopped; the twin, the shell's resume, and it ticks
    again; then Ctrl-C ends it. Behind --net's gate too, which on macOS
    takes the command's stop without reaping its exit (HL-117.1)."""
    code = ("import signal, sys, time\n"
            "signal.signal(signal.SIGINT, lambda *_: (print('heard INT', flush=True), sys.exit(3)))\n"
            "print('ready', flush=True)\n"
            "while True:\n"
            "    print('tick', flush=True)\n"
            "    time.sleep(0.02)\n")
    hlyn = subprocess.Popen(confined(code, *net), env=env(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            process_group=0)
    pid, read = hlyn.pid, hlyn.stdout.fileno()
    os.set_blocking(read, False)

    def ticks(wait: float) -> int:
        time.sleep(wait)
        got = b""
        with contextlib.suppress(BlockingIOError):
            while chunk := os.read(read, 65536):
                got += chunk
        return got.count(b"tick")

    try:
        while not ticks(0.05):
            pass
        os.kill(pid, signal.SIGTSTP)  # hlyn alone
        end = time.monotonic() + 10
        while not (seen := os.waitpid(pid, os.WNOHANG | os.WUNTRACED))[0] and time.monotonic() < end:
            time.sleep(0.001)
        stopped = bool(seen[0]) and os.WIFSTOPPED(seen[1])
        ticks(0.05)  # what was on its way
        while_stopped = ticks(0.5)
        os.killpg(pid, signal.SIGCONT)  # the shell's fg
        # Up to 5 s for it to tick on again: 0.5 s gave 5 ticks, not 25, once
        # on a busy GitHub macOS runner (2026-12-02), and the claim is that it
        # resumes, not how fast.
        resumed, until = 0, time.monotonic() + 5
        while resumed <= 5 and time.monotonic() < until:
            resumed += ticks(0.1)
        os.killpg(pid, signal.SIGINT)
        end = time.monotonic() + 30
        while not (got := os.waitpid(pid, os.WNOHANG))[0]:
            if time.monotonic() > end:
                found = states(pid)
                os.killpg(pid, signal.SIGKILL)
                pytest.fail(f"the command never heard Ctrl-C; the run:\n{found}")
            time.sleep(0.05)
    finally:
        hlyn.returncode = 0  # waited for above
        hlyn.stdout.close()
    ended = os.waitstatus_to_exitcode(got[1])
    print(f"hlyn stopped: {stopped}; ticks while stopped {while_stopped}, after the resume {resumed}; "
          f"exit {ended}")
    assert stopped and while_stopped == 0 and resumed > 5 and ended == 3


def test_the_terminals_keys_reach_the_command_when_no_terminal_is_handed_over():
    """Standard input not a terminal: the command leads a process group of
    its own (HL-89), which no terminal signals, and the terminal's Ctrl-Z
    and Ctrl-C reach hlyn's group only. hlyn passes them on to the
    command's group whole (`pgroup.KEYS`): Ctrl-Z stops the command and
    hlyn with it, the shell's resume continues both, Ctrl-C ends it."""
    code = ("import signal, sys, time\n"
            "signal.signal(signal.SIGINT, lambda *_: (print('heard INT', flush=True), sys.exit(3)))\n"
            "print('ready', flush=True)\n"
            "time.sleep(30)\n")
    hlyn = subprocess.Popen(confined(code), env=env(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            process_group=0)
    pid, read = hlyn.pid, hlyn.stdout.fileno()
    try:
        ready = os.read(read, 64).decode()
        os.killpg(pid, signal.SIGTSTP)  # Ctrl-Z, sent to the job as a terminal sends it
        end = time.monotonic() + 10
        while not (seen := os.waitpid(pid, os.WNOHANG | os.WUNTRACED))[0] and time.monotonic() < end:
            time.sleep(0.001)  # a shell sees the stop at once
        stopped = bool(seen[0]) and os.WIFSTOPPED(seen[1])
        # A shell knows hlyn only: once hlyn has stopped, the job has, and
        # fg may come at once. So everything below hlyn must have stopped
        # first (Linux: its gate; it once hadn't, and the run stayed stopped).
        below = states(pid).splitlines()[1:]
        os.killpg(pid, signal.SIGCONT)  # the shell's fg, at once
        time.sleep(0.3)
        os.killpg(pid, signal.SIGINT)  # Ctrl-C
        end = time.monotonic() + 30
        while not (got := os.waitpid(pid, os.WNOHANG))[0]:
            if time.monotonic() > end:
                found = states(pid)
                os.killpg(pid, signal.SIGKILL)
                pytest.fail(f"the command never heard Ctrl-C; stopped with it {stopped}; the run:\n{found}")
            time.sleep(0.05)
        out = ready + os.read(read, 1024).decode()
    finally:
        hlyn.returncode = 0  # waited for above
        hlyn.stdout.close()
    code = os.waitstatus_to_exitcode(got[1])
    print(f"stopped with the command: {stopped}; below it then: {below}; then exit {code}, said {out!r}")
    assert stopped and out == "ready\nheard INT\n" and code == 3
    assert (below or sys.platform != "linux") and all("'State': 'T'" in row for row in below)


# The stop procedure (`tree.stop`, HL-17.12), against a process table of the
# test's own: nothing forks, so each race is the same every run, on both
# systems. Each scan moves a fake clock on by `step`. A real run's chains are
# in test_record_full.py; there, on macOS, removing any one fix still passed
# (archive/limits-build/17.12-stop-mac-plants.py), so each fix is pinned here.
class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now


class World:
    """Processes: pid -> [who, state ("run", "stop", "dead"), whether the run's,
    scans it stays unseen]. `chain`: a running link, once a scan has passed it,
    forks the next and exits (a link lives less than a scan). `on_kill`: what
    a SIGKILL of that pid starts (a fork in flight)."""

    def __init__(self, clock: Clock, step: float = 0.1) -> None:
        self.clock, self.step = clock, step
        self.procs: dict[int, list] = {}
        self.chain: set[int] = set()
        self.on_kill: dict[int, tuple[int, int]] = {}  # pid -> (its child's pid, scans it stays unseen)
        self.stuck: set[int] = set()  # a SIGKILL doesn't end it yet (state D)
        self.spawner = False  # something unseen starts a new member on every scan
        self.scans = self.forked = 0
        self.sent: list[tuple[int, int]] = []
        self.add(999, member=False)  # not the run's: never signalled

    def add(self, pid: int, *, member: bool = True, unseen: int = 0) -> None:
        self.procs[pid] = [f"who-{pid}", "run", member, unseen]

    def live(self) -> list[int]:
        return [pid for pid, p in self.procs.items() if p[1] != "dead" and p[2]]

    def scan(self, found_one) -> list[tuple[int, str]]:
        self.scans += 1
        if self.scans > 5_000:  # a stop this long has no budget
            raise RuntimeError("the stop never ended")
        self.clock.now += self.step
        if self.spawner:
            self.add(1000 + self.scans)
        found = []
        for pid, p in list(self.procs.items()):
            if p[1] == "dead" or not p[2]:
                continue
            if p[3] > 0:
                p[3] -= 1
                continue
            found.append((pid, p[0]))
            found_one(pid, p[0])
            if pid in self.chain and p[1] == "run":
                self.forked += 1
                self.add(pid + 1)
                self.chain.add(pid + 1)
                p[1] = "dead"
        return found

    def signal(self, pid: int, who: str, number: int) -> bool:
        p = self.procs.get(pid)
        if p is None or p[0] != who or p[1] == "dead":
            return False
        self.sent.append((pid, number))
        if number == signal.SIGSTOP:
            p[1] = "stop"
        elif number == signal.SIGKILL and pid not in self.stuck:
            p[1] = "dead"
            if pid in self.on_kill:
                child, unseen = self.on_kill[pid]
                self.add(child, unseen=unseen)
        return True

    def stop(self, **kw) -> object:
        ended = tree.stop(self.scan, self.signal, lambda pid: f"p (pid {pid})", **kw)
        print(f"{ended}; scans {self.scans}, forked {self.forked}, at {self.clock.now:.2f}s; "
              f"live {self.live()}")
        assert 999 not in [pid for pid, _ in self.sent], "a process not the run's was signalled"
        assert self.procs[999][1] == "run"
        return ended


@pytest.fixture
def world(monkeypatch):
    clock = Clock()
    monkeypatch.setattr(tree, "time", clock)
    return World(clock)


def test_a_process_the_scans_miss_for_a_while_is_stopped_before_the_kill(world):
    """Missed by six scans in a row (a scan of every process races its
    forks): the scans go on, ten with nothing new, so it is frozen and
    killed with the rest, in the one pass given."""
    world.add(1)
    world.add(2, unseen=6)
    ended = world.stop(passes=1)
    assert ended.done and ended.ended == 2 and world.live() == []
    assert world.scans > 7, "the late one was there to be missed"


def test_the_scans_go_on_for_a_time_as_well_as_a_count(world):
    """Fast scans: ten pass in 0.1 s. One missed for fifteen is still found,
    since a quiet must also last `quiet_for`."""
    world.step = 0.01
    world.add(1)
    world.add(2, unseen=15)
    ended = world.stop(passes=1)
    assert ended.done and ended.ended == 2 and world.live() == []


def test_a_chain_is_frozen_the_moment_a_scan_finds_a_link(world):
    """Each link forks the next and exits before the scan that saw it ends:
    frozen only once the scan returns, it would be gone, and its child
    unseen, every time."""
    twin = World(Clock())
    twin.add(1)
    twin.chain.add(1)
    for _ in range(5):
        twin.scan(lambda pid, who: None)
    print(f"unfrozen, the chain forked {twin.forked} times in 5 scans; live {twin.live()}")
    assert twin.forked == 5 and twin.live() == [6]

    world.add(1)
    world.chain.add(1)
    ended = world.stop(budget=5.0)
    assert ended.done and ended.ended == 1 and world.forked == 0 and world.live() == []


def test_what_a_kill_starts_is_found_by_scanning_after_it(world):
    """A fork in flight lands as its parent is killed, and the first two
    scans after miss it: scanning goes on for `settle`, finds it, and a
    second pass ends it."""
    world.add(1)
    world.on_kill[1] = (2, 2)
    ended = world.stop()
    assert ended.done and ended.passes == 2 and ended.ended == 2 and world.live() == []
    assert world.procs[2][3] == 0 and world.scans > 2, "the child was there, and missed at first"


def test_a_process_that_wont_die_is_named_and_the_stop_ends_in_time(world):
    """Stuck in the kernel, a SIGKILL doesn't end it: past `budget` hlyn
    names it and stops trying, rather than holding the run forever."""
    world.add(1)
    world.stuck.add(1)
    ended = world.stop(budget=5.0)
    assert ended.left == ["p (pid 1)"] and not ended.done
    assert world.clock.now <= 5.0 + 1.0 + 0.2, "within the budget and one settle"


def test_a_run_that_never_goes_quiet_still_ends_in_time(world):
    """Something the scans never see starts a new process on every scan: no
    scan is ever quiet, and the budget ends it."""
    world.spawner = True
    ended = world.stop(budget=5.0)
    assert ended.left and not ended.done
    assert world.clock.now <= 5.0 + 1.0 + 0.2, "within the budget and one settle"
