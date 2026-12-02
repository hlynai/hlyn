# SPDX-License-Identifier: Apache-2.0
"""The command's own process group, signalled whole (HL-89).

`hlyn run` puts the command in a process group of its own before the exec
(the launcher, or the gate in front of it, both sides setting it as shells
do), and what the command starts stays in it unless it leaves (`setsid`,
`setpgid`). One signal to the group reaches every member at once. On Linux
that holds even for one in the middle of a fork: a fork that a group signal
interrupts is restarted, or its child gets the signal too (kernel/fork.c,
copy_process: "Collect up signals sent to multiple processes that happen
during the fork"). A fork-and-exit chain, whose one process is new every
moment, outran every scan of /proc and every signal sent by pid on GitHub's
x86_64 runner (3 runs in 10, HL-89); it can't outrun this. macOS promises
nothing of the kind (a link mid-fork missed one, measured), so the stop
procedure sends it again before each of its scans.

dumb-init and tini (-g) signal the child's group the same way, after the
child is reaped, when its number may already be another group's. hlyn sends
only while the group is provably the run's (`pinned`):
- its leader, the launcher's own child, not yet reaped (`held`): a zombie
  keeps its group (measured on Linux 7.0 and macOS 27: `kill(-N, 0)` answers
  0 or EPERM while the zombie is there, ESRCH once it is reaped);
- Linux: a child of the launcher still in the group, alive or not yet
  reaped. The launcher is a subreaper, so every orphan of the run comes to
  it, and only it reaps its children.
Otherwise nothing is sent and the scans alone end the run, as before. A
program that has left the group is not reached by it: the scans are for that.
"""

from __future__ import annotations

import contextlib
import os
import signal
import sys
from collections.abc import Callable
from typing import Any

from . import waitid

# Raised by the terminal at its foreground group: passed on by the launcher
# when the command's group doesn't hold the terminal, as the gate does.
KEYS = (signal.SIGINT, signal.SIGQUIT, signal.SIGTSTP)


def terminal() -> int | None:
    """Standard input's descriptor, if it is a terminal whose foreground is
    this process's group; otherwise None (nothing to hand over)."""
    try:
        if os.isatty(0) and os.tcgetpgrp(0) == os.getpgrp():
            return 0
    except OSError:
        pass
    return None


def give(tty: int, group: int) -> None:
    """Put `group` in the terminal's foreground. From a background group this
    raises SIGTTOU, which is ignored for the call, as tini does."""
    old = signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    try:
        with contextlib.suppress(OSError):
            os.tcsetpgrp(tty, group)
    finally:
        signal.signal(signal.SIGTTOU, old)


def lead(tty: int | None) -> None:
    """In the command's process, before its exec: lead a group of its own,
    with the terminal when the launcher had it (tini's `isolate_child`)."""
    os.setpgid(0, 0)
    if tty is not None:
        give(tty, os.getpgrp())


def led(number: int, held: Callable[[], bool]) -> list[Group]:
    """The group `number` leads, if it does and it isn't hlyn's own: one
    `Group`, or none (nothing will be sent by group). `held`: whether the
    leader is still the launcher's child, unreaped."""
    try:
        leads = os.getpgid(number) == number
    except OSError:
        return []
    return [Group(number, held)] if leads and number != os.getpgrp() else []


# Whether an exit can be seen without reaping it (`waitid` with WNOWAIT):
# Linux, and macOS (Python's own from 3.13, the C library's before: `waitid`,
# HL-117). Without it the leader is reaped when it exits, and its group is no
# longer held (`Child.held`).
HOLD = waitid.AVAILABLE
_EXITS = waitid.EXITS


class Child:
    """The launcher's child (the command, or its gate), waited for without
    reaping its exit where the platform can (`HOLD`): then it is held, and
    holds its group, until `reap`."""

    def __init__(self, pid: int) -> None:
        self.pid = pid
        self.taken: tuple[int, Any] | None = None  # its status and resource use, once reaped

    def held(self) -> bool:
        """Whether it is still this process's child, not yet reaped."""
        return self.taken is None

    def exited(self) -> bool:
        """Whether it has exited, seen without taking anything (a stop is
        left for `event`); reaped or gone counts. Only where `HOLD`."""
        if self.taken is not None:
            return True
        try:
            seen = waitid.child(self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            return True
        return seen is not None and seen.si_code in _EXITS

    def event(self, continued: bool = False) -> str | None:
        """"exit", "stop", "continue" (only if `continued`), or None. A
        stop or a resume is taken; an exit is only seen, where it can be."""
        if self.taken is not None:
            return "exit"
        resumes = os.WCONTINUED if continued else 0
        if HOLD:
            # Only an exit's codes: macOS answers this with a stopped child
            # too (CLD_STOPPED, measured on macOS 27), which is no exit.
            seen = waitid.child(self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if seen is not None and seen.si_code in _EXITS:
                return "exit"
            try:
                got = waitid.child(self.pid, os.WSTOPPED | resumes | os.WNOHANG)
            except ChildProcessError:
                # It exited between the two: asked for stops only, Linux
                # answers ECHILD for a child that is a zombie (the kernel's
                # wait_task_zombie wants WEXITED). hlyn exited 1 with this
                # traceback, 1 run in 300 on the root bed (2026-12-02).
                seen = waitid.child(self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if seen is not None and seen.si_code in _EXITS:
                    return "exit"
                raise
            if got is None:
                return None
            return "continue" if got.si_code == os.CLD_CONTINUED else "stop"
        done, status, used = os.wait4(self.pid, os.WNOHANG | os.WUNTRACED | resumes)
        if not done:
            return None
        if os.WIFSTOPPED(status):
            return "stop"
        if os.WIFCONTINUED(status):
            return "continue"
        self.taken = (status, used)
        return "exit"

    def reap(self) -> tuple[int, Any]:
        """Its status and resource use, waiting for it if it hasn't exited."""
        if self.taken is None:
            _, status, used = os.wait4(self.pid, 0)
            self.taken = (status, used)
        return self.taken


def wake(pid: int, group: Group | None, tty: int | None) -> None:
    """Continue the launcher's stopped child. One leading the command's
    group (no gate) is woken whole, with the terminal back: the shell
    continued hlyn's group only. Otherwise the child alone: a gate, which
    wakes the command itself."""
    if group is not None and group.number == pid:
        if tty is not None:
            give(tty, pid)
        if group.send(signal.SIGCONT):
            return
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.kill(pid, signal.SIGCONT)


def _of(pid: int) -> int | None:
    """A process's group, from /proc (Linux); None once it is gone. Its name
    can hold any bytes, so fields are counted from the last ')'."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            text = fh.read()
    except OSError:
        return None
    return int(text[text.rindex(b")") + 2:].split()[2])


class Group:
    """The command's process group, `number` (its leader's pid), and how to
    tell that it is still the run's."""

    def __init__(self, number: int, held: Callable[[], bool]) -> None:
        self.number = number
        self.held = held  # whether the leader is the launcher's child, not yet reaped

    def pinned(self) -> bool:
        """Whether `number` is surely still the run's group (above)."""
        if self.number <= 1 or self.number == os.getpgrp():
            return False  # never hlyn's own group, nor everything it may signal
        if self.held():
            return True
        if sys.platform != "linux":
            return False
        from . import tree

        return any(_of(kid) == self.number for kid in tree.children(os.getpid()))

    def send(self, number: int) -> bool:
        """Signal every member at once, while the group is pinned; whether
        it was sent. macOS answers EPERM while a member is exiting, or when
        only the held leader is left: sent to all it could reach."""
        if not self.pinned():
            return False
        try:
            os.killpg(self.number, number)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    def live(self) -> bool:
        """Whether a member still runs, the held leader (a zombie) left out;
        only while the group is pinned. macOS: one can still be signalled (a
        zombie can't there: EPERM). Linux, which answers 0 for a zombie: a
        child of the launcher in the group, not exited. Every process of the
        run that runs is one of those or below one, and a member below one
        that isn't in the group is missed: then this says no."""
        if not self.pinned():
            return False
        if sys.platform == "linux":
            from . import tree

            for kid in tree.children(os.getpid()):
                got = tree.stat(kid)
                if got is not None and got[1] != "Z" and _of(kid) == self.number:
                    return True
            return False
        try:
            os.killpg(self.number, 0)
        except OSError:
            return False
        return True
