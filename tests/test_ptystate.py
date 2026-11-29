# SPDX-License-Identifier: Apache-2.0
"""The terminal helper (`ptystate.py`) sees what a command leaves behind.

Every later test that says "the terminal is fine after a stop" rests on this
helper, so each thing it reports is shown both ways: left behind, and not.
"""

from __future__ import annotations

import os
import signal
import sys
import time

import pytest
from conftest import SRC, enforces
from ptystate import modes, run

ALT, BACK = r"\x1b[?1049h\x1b[?25l", r"\x1b[?1049l\x1b[?25h"
RAW = "import os, signal, sys, termios, time, tty\nsaved = termios.tcgetattr(0)\ntty.setraw(0)\n"
RESTORE = "termios.tcsetattr(0, termios.TCSADRAIN, saved)\n"


def say(text: str) -> str:
    return f"os.write(1, b'{text}')\n"


def py(code: str) -> list[str]:
    return [sys.executable, "-c", code]


def confined(code: str, *flags: str) -> list[str]:
    return [sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report", *flags, "--", *py(code)]


def env() -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": SRC, "TERM": "xterm"}


seals = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
WAYS = [
    pytest.param(py, id="unconfined"),
    *(pytest.param(lambda code, f=flags: confined(code, *f), id=name, marks=seals)
      for name, flags in (("hlyn", ()), ("hlyn hosts", ("--net", "example.com")))),
]


@pytest.mark.parametrize("way", WAYS)
def test_a_command_that_touches_nothing_leaves_nothing(way):
    seen = run(way("print('hello')"), env=env())
    print(seen, seen.output)
    assert seen.exit == 0 and b"hello" in seen.output
    assert not seen.raw and seen.echo and not seen.alternate
    assert seen.changed == [] and seen.modes == set() and seen.stops == []
    assert seen.front


@pytest.mark.parametrize("way", WAYS)
def test_raw_mode_and_the_alternate_screen_left_behind_are_seen(way):
    """The planted bug: a full-screen program that ends without putting the
    terminal back. hlyn leaves a command's own ending as it is."""
    seen = run(way(RAW + say(ALT)), env=env())
    print(seen, seen.output)
    assert seen.exit == 0
    assert seen.raw and not seen.echo and "lflag" in seen.changed
    assert seen.alternate and seen.modes == {1049, 25}


@pytest.mark.parametrize("way", WAYS)
def test_a_full_screen_program_that_puts_it_back_leaves_nothing(way):
    seen = run(way(RAW + say(ALT) + say(BACK) + RESTORE), env=env())
    print(seen, seen.output)
    assert seen.exit == 0
    assert b"\x1b[?1049h" in seen.output, "it never was on the alternate screen"
    assert not seen.raw and seen.echo and not seen.alternate
    assert seen.changed == [] and seen.modes == set()


def test_echo_alone_is_told_from_raw_mode():
    seen = run(py("import termios\na = termios.tcgetattr(0)\na[3] &= ~termios.ECHO\n"
                  "termios.tcsetattr(0, termios.TCSANOW, a)"), env=env())
    print(seen)
    assert not seen.raw and not seen.echo and seen.changed == ["lflag"]


def test_a_killed_full_screen_program_leaves_its_modes_and_its_signal():
    seen = run(py(RAW + say(ALT) + "os.kill(os.getpid(), signal.SIGKILL)"), env=env())
    print(seen)
    assert seen.exit == -signal.SIGKILL
    assert seen.raw and seen.alternate


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize("number", [signal.SIGTSTP, signal.SIGSTOP])
def test_each_stop_the_shell_saw_is_counted(way, number):
    # The second apart: hlyn's own wake-up of a job it resumed can still be on
    # its way, and undoes a stop made meanwhile (HL-87, not the helper's doing).
    stop = f"os.kill(os.getpid(), {int(number)})\nprint('back', flush=True)\ntime.sleep(1)\n"
    seen = run(way("import os, time\n" + stop * 2), env=env())
    print(seen, seen.output)
    assert seen.exit == 0 and seen.output.count(b"back") == 2
    assert len(seen.stops) == 2
    if way is py:
        assert seen.stops == [number, number]


def test_a_stop_the_shell_does_not_see_is_not_counted():
    """The twin: a grandchild stops and is continued; the job itself never does."""
    seen = run(py("import os, signal, time\npid = os.fork()\n"
                  "if pid == 0:\n    os.kill(os.getpid(), signal.SIGSTOP)\n    os._exit(0)\n"
                  "print('child', os.WIFSTOPPED(os.waitpid(pid, os.WUNTRACED)[1]), flush=True)\n"
                  "os.kill(pid, signal.SIGCONT)\nos.waitpid(pid, 0)\n"), env=env())
    print(seen, seen.output)
    assert b"child True" in seen.output and seen.stops == [] and seen.exit == 0


@pytest.mark.parametrize("way", WAYS)
def test_keys_typed_reach_the_command_in_order(way):
    # Before each question nothing may have been typed yet: every key waits for its own.
    seen = run(way("import os, select, sys, time\nfor _ in range(2):\n    time.sleep(0.3)\n"
                   "    print('early', bool(select.select([0], [], [], 0)[0]), flush=True)\n"
                   "    print('ask', flush=True)\n"
                   "    print('got', os.read(0, 100).decode().strip(), flush=True)\n"),
               typed=[(b"ask", b"one\n"), (b"ask", b"two\n")], env=env())
    print(seen, seen.output)
    assert seen.exit == 0
    assert seen.output.index(b"got one") < seen.output.index(b"got two")
    assert seen.output.count(b"early False") == 2 and b"early True" not in seen.output


@pytest.mark.parametrize("way", WAYS)
def test_ctrl_z_typed_stops_the_job(way):
    seen = run(way("import sys\nprint('ready', flush=True)\nline = sys.stdin.readline()\n"
                   "print('got', line.strip(), flush=True)\n"),
               typed=[(b"ready", b"\x1a"), (b"^Z", b"again\n")], env=env())
    print(seen, seen.output)
    assert len(seen.stops) == 1 and b"got again" in seen.output and seen.exit == 0


def test_a_command_that_never_ends_fails_with_what_it_showed():
    began = time.monotonic()
    with pytest.raises(AssertionError, match=r"(?s)still running after 1.*I am stuck"):
        run(py("import time\nprint('I am stuck', flush=True)\ntime.sleep(60)"), env=env(), timeout=1)
    print(f"failed after {time.monotonic() - began:.1f} s")
    # timed: the command never ends: unbounded, the helper waits for ever
    assert time.monotonic() - began < 10


def gone(pid: int, seconds: float = 8) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


@pytest.mark.parametrize("way", WAYS)
def test_a_run_given_up_on_leaves_no_process(way):
    with pytest.raises(AssertionError, match="still running after 3") as failed:
        run(way("import os, time\nprint('pid', os.getpid(), flush=True)\ntime.sleep(60)"),
            env=env(), timeout=3)
    pid = int(str(failed.value).split("pid ")[1].split()[0])
    print("the command was", pid)
    assert gone(pid)


def test_a_job_given_up_on_is_asked_before_it_is_killed():
    with pytest.raises(AssertionError, match=r"(?s)still running after 1.*asked to end"):
        run(py("import os, signal, time\n"
               "signal.signal(signal.SIGTERM, lambda *_: (os.write(1, b'asked to end'), os._exit(0)))\n"
               "time.sleep(60)"), env=env(), timeout=1)


def test_a_job_that_ignores_being_asked_is_killed():
    with pytest.raises(AssertionError, match="still running after 1") as failed:
        run(py("import os, signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
               "print('pid', os.getpid(), flush=True)\ntime.sleep(60)"), env=env(), timeout=1)
    assert gone(int(str(failed.value).split("pid ")[1].split()[0]))


def test_a_terminal_given_to_another_group_is_seen():
    seen = run(py("import os, signal, time\nsignal.signal(signal.SIGTTOU, signal.SIG_IGN)\n"
                  "r, w = os.pipe()\npid = os.fork()\n"
                  "if pid == 0:\n    os.setpgid(0, 0)\n    os.write(w, b'x')\n"
                  "    time.sleep(1)\n    os._exit(0)\n"
                  "os.read(r, 1)\nos.tcsetpgrp(0, pid)\n"), env=env())
    print(seen)
    assert seen.exit == 0 and not seen.front


def test_keys_never_asked_for_fail_the_run():
    with pytest.raises(AssertionError, match="never saw b'not printed'"):
        run(py("print('hello')"), typed=[(b"not printed", b"x")], env=env())


def test_a_command_that_can_not_start_is_127_not_a_hang():
    seen = run(["/no/such/program-hlyn"], env=env())
    print(seen, seen.output)
    assert seen.exit == 127 and b"No such file" in seen.output


def test_a_program_left_holding_the_terminal_does_not_hang_the_helper():
    began = time.monotonic()
    seen = run(py("import os, signal, time\nsignal.signal(signal.SIGHUP, signal.SIG_IGN)\n"
                  "if os.fork() == 0:\n    time.sleep(5)\n    os._exit(0)\n"), env=env())
    print(seen, f"{time.monotonic() - began:.1f} s")
    # timed: a held terminal would hang the helper for ever
    assert seen.exit == 0 and time.monotonic() - began < 4


def test_no_descriptor_is_left_open():
    def count() -> int:
        return len(os.listdir("/dev/fd"))
    run(py("pass"), env=env())
    before = count()
    for _ in range(5):
        run(py("pass"), env=env())
    print("descriptors", before, "->", count())
    assert count() == before


@pytest.mark.parametrize(("output", "left"), [
    (b"", set()),
    (b"\x1b[?1049h", {1049}),
    (b"\x1b[?1049h\x1b[?1049l", set()),
    (b"\x1b[?1049l\x1b[?1049h", {1049}),  # the last one counts, not the first
    (b"\x1b[?47h\x1b[?1049l", set()),  # one alternate screen under three numbers
    (b"\x1b[?1049;2004h", {1049, 2004}),
    (b"\x1b[?25l", {25}),
    (b"\x1b[?25l\x1b[?25h", set()),
    (b"\x1b[?25h", set()),
    (b"\x1b[?7l", set()),
    (b"\x1b[?1049h\x1b[?25l\x1bc", set()),
    (b"\x1b[?1049h\x1b[?25l\x1b[!p", {1049}),
    (b"\x1b[1049h", set()),  # not a private mode
    (b"[?1049h", set()),  # text, not an escape
    (b"\x1b[?;h", set()),
])
def test_modes_left_by_an_output(output, left):
    assert modes(output) == left
