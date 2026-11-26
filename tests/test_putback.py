# SPDX-License-Identifier: Apache-2.0
"""The terminal put back after hlyn stops a run (`terminal.py`, HL-17.13, T6).

A TUI (raw mode, the alternate screen, a hidden cursor, bracketed paste)
ended by a signal can't undo any of it. hlyn puts back the settings it found
and resets the harmless modes; it leaves the alternate screen only when the
terminal says it is on (DECRQM). Each run is on a terminal of its own
(`ptystate`), and stopped for real: its record's disk fills (`smalldisk`).
"""

from __future__ import annotations

import os
import sys

import pytest
from conftest import SRC, enforces
from ptystate import run as on_a_terminal
from smalldisk import disk
from test_record_full import DEAF, FILES, OWN, ROOM, STOPPED, THEN

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")

# Raw mode, the alternate screen, the cursor hidden, bracketed paste: what a
# TUI turns on, then a run hlyn must stop (it ignores being asked).
TUI = ("import os, tty\ntty.setraw(0)\nos.write(1, b'\\x1b[?1049h\\x1b[?25l\\x1b[?2004h')\n")
ASKED = b"\x1b[?1049$p"
KILLS = "import signal\nos.kill(os.getpid(), signal.SIGKILL)\n"
ON = b"\x1b[?1049;1$y\x1b[?1047;2$y\x1b[?47;2$y"  # a terminal's answer: 1049 on, the others off


@pytest.fixture(autouse=True)
def folders(tmp_path, monkeypatch):
    """As in test_record_full.py: FILES writes to the folder beside this one,
    which only hlyn refuses, so each refusal is a record for the full disk."""
    for name in ("work", "outside"):
        (tmp_path / name).mkdir()
    monkeypatch.chdir(tmp_path / "work")


def env() -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": SRC, "TERM": "xterm"}


def unlogged(code: str) -> list[str]:
    return [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--", sys.executable, "-c", code]


def stopped(tmp_path, code, typed=(), way="plain"):
    with disk(str(tmp_path)) as small:
        log = small.record(ROOM)
        argv = ([sys.executable, "-c", OWN, log, code] if way == "namespace" else
                [sys.executable, "-m", "hlyn.cli", "run", "--log", log, "--", sys.executable, "-c", code])
        seen = on_a_terminal(argv, typed=typed, env=env(), timeout=40)
    print(seen)
    print("said:", seen.output.decode(errors="replace").splitlines()[-3:])
    return seen


@pytest.mark.parametrize("way", ["plain", pytest.param("namespace", marks=pytest.mark.skipif(
    sys.platform != "linux", reason="the run's namespace is Linux's"))])
def test_a_stopped_tui_leaves_the_terminal_as_it_was(tmp_path, way):
    """The terminal answers that the alternate screen is on: hlyn leaves it,
    and the settings, cursor and paste mode are as before the run."""
    if way == "namespace":
        from hlyn import procns

        if not procns.possible():
            pytest.skip("pid and user namespaces can't be made here")
    seen = stopped(tmp_path, DEAF + TUI + FILES + THEN, typed=[(ASKED, ON)], way=way)
    assert seen.exit == STOPPED
    assert not seen.raw and seen.echo and seen.changed == []
    assert not seen.alternate and seen.modes == set()
    assert b"run: reset" not in seen.output


def test_a_terminal_that_doesnt_answer_keeps_its_screen_and_is_told_what_to_do(tmp_path):
    """Asked and not answered, hlyn doesn't leave the alternate screen (on
    some terminals that moves the cursor when it wasn't on), puts back the
    rest, and says how to fix the screen."""
    seen = stopped(tmp_path, DEAF + TUI + FILES + THEN)
    assert seen.exit == STOPPED
    assert not seen.raw and seen.echo and seen.changed == []
    assert seen.alternate and seen.modes == {1049}
    assert ASKED in seen.output and b"run: reset" in seen.output


def test_without_hlyn_a_killed_tui_leaves_the_terminal_broken():
    """The twin: the same program, not under hlyn, killed (SIGKILL): raw, no
    echo, on the alternate screen, the cursor hidden, bracketed paste on."""
    seen = on_a_terminal([sys.executable, "-c", TUI + KILLS], env=env(), timeout=30)
    print(seen)
    assert seen.exit == -9
    assert seen.raw and not seen.echo and "lflag" in seen.changed
    assert seen.alternate and {25, 2004} <= seen.modes


def test_a_command_that_ends_by_itself_is_not_touched(tmp_path):
    """A command that exits on its own left the terminal as it meant to:
    hlyn asks nothing and puts nothing back (here: echo left off)."""
    code = ("import termios\nt = termios.tcgetattr(0)\nt[3] &= ~termios.ECHO\n"
            "termios.tcsetattr(0, termios.TCSANOW, t)\n")
    seen = on_a_terminal(unlogged(code), env=env(), timeout=30)
    print(seen)
    assert seen.exit == 0 and not seen.echo and seen.changed == ["lflag"]
    assert ASKED not in seen.output


def test_a_command_killed_by_a_signal_gets_its_terminal_back():
    """Not stopped by hlyn but killed (SIGKILL, as the kernel's OOM killer
    would): it couldn't put the terminal back, so hlyn does."""
    seen = on_a_terminal(unlogged(TUI + KILLS), typed=[(ASKED, ON)], env=env(), timeout=30)
    print(seen)
    assert seen.exit == 128 + 9
    assert not seen.raw and seen.echo and seen.changed == [] and seen.modes == set()
