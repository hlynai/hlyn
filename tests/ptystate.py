# SPDX-License-Identifier: Apache-2.0
"""What a command did to the terminal it ran on.

`run(argv)` runs a command on a pseudo-terminal of its own, the way a shell
runs a foreground job, and returns what a person would be left with: the
terminal's settings (cooked or raw, echo), the screen modes still on (the
alternate screen, a hidden cursor), and every time the shell saw the job stop.

The shell's part is a small program of ours (`LEADER`), not bash: bash puts
the terminal in its own mode to show a prompt and repairs it after a job that
died, so the settings left by the job can't be read from under it. The leader
touches nothing between the job's end and reading them.
"""

from __future__ import annotations

import contextlib
import json
import os
import pty
import re
import select
import signal
import subprocess
import sys
import termios
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

# Session leader of the terminal. argv: descriptor for the answer, seconds
# allowed, then the job. Each stop of the job is noted and the job is put back
# in front and continued, as `fg` does.
LEADER = r"""
import fcntl, json, os, signal, sys, termios, time

said, allowed, job = int(sys.argv[1]), float(sys.argv[2]), sys.argv[3:]
os.set_inheritable(said, False)
fcntl.ioctl(0, termios.TIOCSCTTY, 0)

def settings():
    values = termios.tcgetattr(0)
    return values[:6] + [[c if isinstance(c, int) else c[0] for c in values[6]]]

before = settings()
go_r, go_w = os.pipe()
pid = os.fork()
if pid == 0:
    try:  # both sides set the group, whichever runs first; macOS may refuse the second (EPERM)
        os.setpgid(0, 0)
    except OSError:
        pass
    if os.getpgrp() != os.getpid():
        os.write(2, b"ptystate: the job is not in a group of its own\n")
        os._exit(126)
    os.close(go_w)
    os.read(go_r, 1)  # until the terminal is handed over
    # A suite started in the background passes these on as ignored.
    for name in ("INT", "QUIT", "TSTP", "TTIN", "TTOU", "PIPE"):
        signal.signal(getattr(signal, "SIG" + name), signal.SIG_DFL)
    try:
        os.execvp(job[0], job)
    except OSError as exc:
        os.write(2, f"ptystate: {exc}\n".encode())
        os._exit(127)
os.close(go_r)
signal.signal(signal.SIGTTOU, signal.SIG_IGN)  # or taking the terminal back would stop this process
try:
    os.setpgid(pid, pid)
except OSError:
    pass  # it did that itself
os.tcsetpgrp(0, pid)
os.write(go_w, b"x")
os.close(go_w)

stops, late, status = [], False, None
end = time.monotonic() + allowed
while True:
    got, status = os.waitpid(pid, os.WNOHANG | os.WUNTRACED)
    if got and not os.WIFSTOPPED(status):
        break
    if got:
        stops.append(os.WSTOPSIG(status))
        os.tcsetpgrp(0, pid)
        os.killpg(pid, signal.SIGCONT)
    elif time.monotonic() > end:
        # Asked first, so hlyn ends its command and helpers; then made to.
        os.killpg(pid, signal.SIGKILL if late else signal.SIGTERM)
        late, end = True, time.monotonic() + 3
    else:
        time.sleep(0.005)
holder = os.tcgetpgrp(0)
answer = {"before": before, "after": settings(), "stops": stops, "late": late,
          "status": os.waitstatus_to_exitcode(status), "job": pid, "holder": holder}
os.write(said, json.dumps(answer).encode())
"""

# ESC [ ? n ; n h (on) or l (off); ESC c and ESC [ ! p put everything back.
_MODE = re.compile(rb"\x1b(?:\[\?([0-9;]+)([hl])|(c)|(\[!p))")
_ALTERNATE = {47, 1047, 1049}
_CURSOR = 25  # on is this one's normal state


def modes(output: bytes) -> set[int]:
    """The DEC private modes the output left away from normal: on, or, for
    the cursor (25), off. Autowrap (7) is on normally too, and is not followed."""
    left: set[int] = set()
    for numbers, way, full, soft in _MODE.findall(output):
        if full or soft:
            # A soft reset shows the cursor but does not leave the alternate screen.
            left = left & _ALTERNATE if soft else set()
            continue
        for text in numbers.split(b";"):
            if not text or int(text) == 7:
                continue
            number = int(text)
            changed = (way == b"h") != (number == _CURSOR)
            if number in _ALTERNATE:
                left -= _ALTERNATE  # one alternate screen, whichever number names it
            (left.add if changed else left.discard)(number)
    return left


def _settled(values: list[Any]) -> list[Any]:
    """Without PENDIN, which is state, not a setting: macOS's kernel turns it on
    when a program returns from raw mode (measured), even when the program put
    back exactly what it had read."""
    return [*values[:3], values[3] & ~getattr(termios, "PENDIN", 0), *values[4:]]


@dataclass(frozen=True)
class Seen:
    exit: int  # as subprocess gives it: negative for a signal
    stops: list[int]  # the signal of each stop the shell saw
    before: list[Any]  # tcgetattr when the job started, and when it had ended (`_settled`)
    after: list[Any]
    output: bytes
    front: bool  # the terminal was still with the job's group when it ended

    @property
    def raw(self) -> bool:
        return not self.after[3] & termios.ICANON

    @property
    def echo(self) -> bool:
        return bool(self.after[3] & termios.ECHO)

    @property
    def modes(self) -> set[int]:
        return modes(self.output)

    @property
    def alternate(self) -> bool:
        return bool(self.modes & _ALTERNATE)

    @property
    def changed(self) -> list[str]:
        """The settings that differ from the start."""
        names = ("iflag", "oflag", "cflag", "lflag", "ispeed", "ospeed", "cc")
        return [n for n, a, b in zip(names, self.before, self.after, strict=True) if a != b]

    def __str__(self) -> str:
        return (f"exit {self.exit}; stops {[signal.Signals(n).name for n in self.stops]}; "
                f"{'raw' if self.raw else 'cooked'}, echo {'on' if self.echo else 'off'}, "
                f"changed {self.changed}; alternate screen {self.alternate}, modes {sorted(self.modes)}; "
                f"terminal with the job {self.front}")


def run(argv: Sequence[str], *, typed: Sequence[tuple[bytes, bytes] | tuple[bytes, bytes, float]] = (),
        env: Mapping[str, str] | None = None, cwd: str | None = None, timeout: float = 30) -> Seen:
    """Run `argv` as the foreground job of a new terminal. `typed` is keys to
    send: each (what to wait for in the output, what to type), in order, every
    wait starting after the last match; a third item, seconds to wait after
    the match before typing (a person's pause). A job still there after `timeout`
    seconds, or a wait never met, fails with what the terminal showed."""
    master, slave = pty.openpty()
    said_r, said_w = os.pipe()
    out = bytearray()
    try:
        leader = subprocess.Popen([sys.executable, "-c", LEADER, str(said_w), str(timeout), *argv],
                                  stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
                                  pass_fds=(said_w,), env=env, cwd=cwd)
    except BaseException:
        for fd in (master, slave, said_r, said_w):
            os.close(fd)
        raise
    os.close(slave)
    os.close(said_w)
    waiting = [(key[0], key[1], key[2] if len(key) > 2 else 0.0) for key in typed]
    at = 0
    due: float | None = None  # when the key matched last is typed
    end = time.monotonic() + timeout + 10
    try:
        # Read to the end: macOS drains a terminal's output when its last
        # process closes it, so one nobody reads can't finish exiting.
        while time.monotonic() < end:
            ready, _, _ = select.select([master], [], [], 0.05)
            if ready:
                try:
                    data = os.read(master, 65536)
                except OSError:  # EIO: the last process on the terminal has gone (Linux)
                    data = b""
                if not data:
                    break
                out += data
            elif leader.poll() is not None:
                break  # something it left may hold the terminal open: the answer is in
            while waiting:
                if due is None:
                    if (found := out.find(waiting[0][0], at)) < 0:
                        break
                    at = found + len(waiting[0][0])
                    due = time.monotonic() + waiting[0][2]
                if time.monotonic() < due:
                    break
                os.write(master, waiting.pop(0)[1])
                due = None
        with contextlib.suppress(subprocess.TimeoutExpired):
            leader.wait(timeout=5)
        answer = b""
        if leader.returncode is not None:
            while select.select([said_r], [], [], 0)[0] and (block := os.read(said_r, 65536)):
                answer += block
    finally:
        if leader.poll() is None:
            leader.kill()
            leader.wait()
        os.close(master)
        os.close(said_r)
    shown = bytes(out).decode(errors="replace")
    if not answer:
        raise AssertionError(f"the terminal's leader gave no answer (exit {leader.returncode}):\n{shown}")
    told = json.loads(answer)
    if told["late"]:
        raise AssertionError(f"still running after {timeout} s; the terminal showed:\n{shown}")
    if waiting:
        raise AssertionError(f"never saw {waiting[0][0]!r}; the terminal showed:\n{shown}")
    return Seen(told["status"], told["stops"], _settled(told["before"]), _settled(told["after"]),
                bytes(out), told["holder"] == told["job"])
