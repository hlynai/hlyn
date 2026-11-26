# SPDX-License-Identifier: Apache-2.0
"""The person's terminal, put back as it was after hlyn stops a run (T6).

Claude Code and OpenCode switch the terminal to raw mode, hide the cursor,
turn on bracketed paste and mouse reports, and some move to the alternate
screen. Ended by a signal, they can't undo any of it, and the shell is left
with no echo, keys arriving one by one, and the screen they drew. hlyn is not
between the command and the terminal (the command writes to it directly), so
it can't see what was turned on; it keeps what it can know:

- the terminal's settings (`tcgetattr`) when the run started, put back after;
- modes whose reset is harmless when they were never on (the cursor shown,
  bracketed paste, focus and mouse reports off), reset;
- the alternate screen, left only when the terminal says it is on: asked with
  DECRQM (`ESC [ ? 1049 $ p`, as neovim and crossterm ask), since leaving it
  when it wasn't on moves the cursor on some terminals. A terminal that
  doesn't answer within `WAIT` is left on the screen it shows, and `put_back`
  says so.

Only when hlyn holds the terminal (its process group is in front): a run in
the background must not read from it (SIGTTIN) or write over the person's
next command.
"""

from __future__ import annotations

import contextlib
import os
import re
import select
import termios
import time
from dataclasses import dataclass, field
from typing import Any

WAIT = 0.15  # seconds a terminal has to answer
# Harmless when never turned on: cursor shown; bracketed paste, focus reports
# and every mouse report off.
SAFE = b"\x1b[?25h\x1b[?2004l\x1b[?1004l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l"
SCREENS = (1049, 1047, 47)
_ANSWER = re.compile(rb"\x1b\[\?(\d+);(\d)\$y")


@dataclass
class Saved:
    """The terminal as the run found it."""

    fd: int
    settings: list[Any]  # tcgetattr's: six numbers and the control characters
    done: list[str] = field(default_factory=list)  # what `put_back` did, for the report


def _front(fd: int) -> bool:
    try:
        return os.tcgetpgrp(fd) == os.getpgrp()
    except OSError:
        return False


def save(path: str = "/dev/tty") -> Saved | None:
    """The terminal's settings now, or None with no terminal, or one hlyn
    doesn't hold (then nothing is put back: it isn't hlyn's to touch)."""
    try:
        fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if not _front(fd):
            os.close(fd)
            return None
        return Saved(fd, termios.tcgetattr(fd))
    except (OSError, termios.error):
        os.close(fd)
        return None


def ask(fd: int, numbers: tuple[int, ...], wait: float = WAIT) -> dict[int, bool]:
    """Which of these DEC modes the terminal says are on (DECRQM). A mode it
    doesn't answer for is missing. The terminal must already be in a mode that
    neither echoes nor waits for a line."""
    os.write(fd, b"".join(b"\x1b[?%d$p" % n for n in numbers))
    heard, said = bytearray(), dict[int, bool]()
    end = time.monotonic() + wait
    while len(said) < len(numbers) and (left := end - time.monotonic()) > 0:
        ready, _, _ = select.select([fd], [], [], left)
        if not ready:
            break
        try:
            chunk = os.read(fd, 256)
        except OSError:
            break
        if not chunk:
            break
        heard += chunk
        # 1 set, 3 permanently set; 2 reset, 4 permanently reset, 0 unknown.
        said = {int(n): state in (b"1", b"3") for n, state in _ANSWER.findall(bytes(heard))
                if state != b"0" and int(n) in numbers}
    return said


def put_back(saved: Saved) -> list[str]:
    """Put the terminal back as `save` found it; what was done, in words.
    Never raises: a terminal gone or taken over meanwhile is left alone."""
    done = saved.done
    try:
        if not _front(saved.fd):
            done.append("the terminal was not hlyn's to put back")
            return done
        quiet = termios.tcgetattr(saved.fd)
        quiet[3] &= ~(termios.ICANON | termios.ECHO)
        quiet[6][termios.VMIN], quiet[6][termios.VTIME] = 0, 0
        termios.tcsetattr(saved.fd, termios.TCSANOW, quiet)
        on = ask(saved.fd, SCREENS)
        leave = b"".join(b"\x1b[?%dl" % n for n in SCREENS if on.get(n))
        os.write(saved.fd, leave + SAFE)
        termios.tcsetattr(saved.fd, termios.TCSADRAIN, saved.settings)
        done.append("settings put back")
        if leave:
            done.append("alternate screen left")
        elif not on:
            done.append("the terminal didn't say which screen it shows")
    except (OSError, termios.error) as exc:
        done.append(f"the terminal could not be put back: {exc}")
    return done


def close(saved: Saved | None) -> None:
    if saved is not None:
        with contextlib.suppress(OSError):
            os.close(saved.fd)
