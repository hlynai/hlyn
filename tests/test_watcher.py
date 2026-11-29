# SPDX-License-Identifier: Apache-2.0
"""The watched limits' poller (HL-17.32, T19): paced by headroom, in a
thread of its own, with the launcher's GIL switch interval lowered while it
runs, so a fast grower is stopped near the cap with the launcher busy.

The grower is a hog that allocates 8 MB blocks (about 8 GB/s) up to 1 GB at
most (the Mac host's ceiling for tests); the figure read is its own memory
(Linux: resident, /proc/PID/statm; macOS: phys_footprint), as 17.33 and
17.34 read a whole run's.
"""

from __future__ import annotations

import ctypes
import os
import signal
import subprocess
import sys
import threading
import time

import pytest
from conftest import BED, SRC, enforces

from hlyn import watcher

# Grows once told to go (a line on its stdin): the watcher has read once by
# then, so what is measured is its pacing near the cap, not how long its
# thread takes to start (on GitHub's loaded macOS runner the first read came
# after 265 MB had grown, measured 2026-11-28).
HOG = ("import sys, time\nsys.stdin.readline()\nkeep = []\nfor _ in range({blocks}):\n"
       "    keep.append(b'\\x01' * (8 << 20))\nprint('done', flush=True)\ntime.sleep(30)\n")
# Past the cap when frozen, with a thread spinning beside the watcher, on a
# quiet machine: measured at most 23 MB (macOS, 8 CPUs) and 47 MB (Linux, 4
# CPUs) over 15 runs each at about 8 GB/s; unpaced it went to 1037 MB, and
# with the GIL's 5 ms switch up to 391 MB. Asserted only on a bed that says it
# is quiet (HLYN_BED_HAS=quiet): on GitHub's loaded macOS runner (a shared
# 3-core VM) a read came about 40 ms late and the same run went 154, 208 and
# 309 MB past (2026-11-28, 2026-11-29); a loaded machine puts no fixed bound
# on it (SECURITY.md) until the watcher stops sharing the GIL (HL-17.56). What
# holds under any load is tested by itself: each wait is paced by the
# headroom, the first read past the cap stops the run, and it is frozen there.
QUIET = 64 << 20
# Past the read that passed, frozen within 0.1 ms of it (2026-11-29): macOS
# 0-11 MB over 20 runs (a block in flight and the allocator's own pages);
# Linux 0-27 MB over 30 (its resident count is kept per CPU and added up in
# batches, so it trails the pages touched). Not frozen at all: about 880 MB.
IN_FLIGHT = 64 << 20
quiet = pytest.mark.skipif("quiet" not in BED, reason="a timed bound: only on a bed that says it is quiet "
                                                       "(HLYN_BED_HAS=quiet; linuxtest and sdtest do)")


class _Asked(threading.Event):
    """The watcher's stop event, recorded: each wait asked is kept, then
    really waited."""

    def __init__(self) -> None:
        super().__init__()
        self.asked: list[float] = []

    def wait(self, timeout: float | None = None) -> bool:
        if timeout is not None:
            self.asked.append(timeout)
        return super().wait(timeout)


class _Rusage(ctypes.Structure):
    _fields_ = [("uuid", ctypes.c_uint8 * 16), *((name, ctypes.c_uint64) for name in (
        "user", "system", "pkg_idle_wkups", "interrupt_wkups", "pageins", "wired_size", "resident_size",
        "phys_footprint", "proc_start_abstime", "proc_exit_abstime"))]


def memory_of(pid: int):
    if sys.platform == "linux":
        def read() -> int | None:
            with open(f"/proc/{pid}/statm", encoding="ascii") as fh:
                return int(fh.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
        return read
    lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)

    def read() -> int | None:
        got = _Rusage()
        return got.phys_footprint if lib.proc_pid_rusage(pid, 0, ctypes.byref(got)) == 0 else None
    return read


class Grown:
    """What `grow` saw: the watcher, each figure it read (with when), each
    wait it asked for, and the hog's memory when frozen (or done)."""

    def __init__(self, watch: watcher.Watcher, figures: list[tuple[float, int | None]],
                 asked: list[float], final: int, froze: list[float], later: int) -> None:
        self.watch, self.figures, self.asked, self.final = watch, figures, asked, final
        self.froze = froze  # when the hog was frozen, if it was
        self.later = later  # its memory 50 ms after `final`


def grow(cap_mb: int, upto_mb: int, busy: bool = True) -> Grown:
    """A hog growing to `upto_mb`, watched against `cap_mb` with (`busy`) a
    thread spinning beside the watcher, as a busy launcher would: frozen the
    moment the watcher says it passed."""
    stop = threading.Event()

    def spin() -> None:
        count = 0
        while not stop.is_set():
            count += 1

    spinner = threading.Thread(target=spin, daemon=True)
    if busy:
        spinner.start()
    hog = subprocess.Popen([sys.executable, "-c", HOG.format(blocks=upto_mb // 8)], stdout=subprocess.PIPE,
                           stdin=subprocess.PIPE, text=True)
    passed = threading.Event()  # frozen past the cap, or done growing

    froze: list[float] = []

    def over(_used: int) -> None:
        os.kill(hog.pid, signal.SIGSTOP)
        froze.append(time.monotonic())
        passed.set()

    def finished() -> None:  # the hog says "done" once grown, under the cap
        if hog.stdout is not None and hog.stdout.readline():
            passed.set()

    figures: list[tuple[float, int | None]] = []
    reading = memory_of(hog.pid)

    def read() -> int | None:
        got = reading()
        figures.append((time.monotonic(), got))
        return got

    watch = watcher.Watcher(read, cap_mb << 20, watcher.MEMORY_RATE, over)
    asked = _Asked()
    watch._done = asked
    watch.start()
    reader = threading.Thread(target=finished, daemon=True)
    reader.start()
    try:
        end = time.monotonic() + 10
        while watch.reads == 0 and time.monotonic() < end:  # its first read made, then the hog grows
            time.sleep(0.001)
        assert hog.stdin is not None
        hog.stdin.write("go\n")
        hog.stdin.close()
        passed.wait(20)
        if watch.passed is None:  # done growing: the watcher reads once more at most SLOWEST later
            threading.Event().wait(watcher.SLOWEST + 0.05)
        final = memory_of(hog.pid)() or 0
        time.sleep(0.05)
        later = memory_of(hog.pid)() or 0
    finally:
        watch.stop()
        stop.set()
        hog.kill()
        hog.wait()
        reader.join()  # nothing left behind, even when the test fails (the leak guard)
        if busy:
            spinner.join()
        if hog.stdout is not None:
            hog.stdout.close()
    print(f"cap {cap_mb} MB, grown to {upto_mb} MB at most{' with a busy thread' if busy else ''}: "
          f"passed at {None if watch.passed is None else watch.passed >> 20} MB, {final >> 20} MB when "
          f"frozen or done, peak {watch.peak >> 20} MB, {watch.reads} reads")
    # One wait fewer than reads when the last read passed the cap (no wait after it).
    late = [round((b[0] - a[0] - wait) * 1000, 1)
            for a, b, wait in zip(figures, figures[1:], asked.asked, strict=False)]
    print(f"each read (MB): {[None if got is None else got >> 20 for _, got in figures]}; "
          f"waits asked (ms): {[round(w * 1000, 3) for w in asked.asked]}; late by (ms): {late}")
    return Grown(watch, figures, asked.asked, final, froze, later)


@pytest.mark.parametrize(("headroom", "rate", "want"), [
    (0, watcher.MEMORY_RATE, 0.001),  # at the cap: every millisecond
    (1 << 20, watcher.MEMORY_RATE, 0.001),  # 1 MB left at 16 GB/s: 33 us, floored
    (1e9, watcher.MEMORY_RATE, 0.03125),  # 1 GB left: half of it in 31.25 ms
    (64e9, watcher.MEMORY_RATE, 0.25),  # far: four times a second
    (1e9, watcher.DISK_RATE, 0.0625),  # 1 GB of disk at 8 GB/s: 62.5 ms
    (4e9, watcher.DISK_RATE, 0.25)])  # 4 GB: 250 ms
def test_the_wait_is_half_the_headroom_at_the_fastest_rate(headroom, rate, want):
    assert watcher.interval(headroom, rate) == pytest.approx(want)


def test_a_fast_grower_is_stopped_at_its_first_read_past_the_cap_with_the_launcher_busy():
    """T19: 1 GB at about 8 GB/s against 128 MB, a thread spinning beside the
    watcher. Under any load: each wait asked was half the headroom of the
    figure just read, every read but the last was under the cap, the last
    stopped the run, and the hog was frozen once, there, and not growing
    after (it may shrink: the machine can reclaim a frozen process's pages).
    How far past that read it was when frozen is the kernel's timing, so it
    is bounded only on a quiet bed (GitHub's loaded macOS VM: 94 MB past, the
    read 46 ms late, 2026-11-29). How late the watcher looked is printed."""
    cap = 128 << 20
    seen = grow(128, 1024)
    figures = [got for _, got in seen.figures if got is not None]
    passed = seen.watch.passed
    assert len(figures) == len(seen.figures) >= 2  # every read answered; one before the hog grew
    assert passed is not None and figures[-1] == passed > cap
    assert all(got <= cap for got in figures[:-1])
    # Stated here, not asked of watcher.interval: a broken interval would agree with itself.
    assert seen.asked == [min(0.25, max(0.001, (cap - got) / (2 * 16e9))) for got in figures[:-1]]
    assert len(seen.froze) == 1
    print(f"frozen {(seen.froze[0] - seen.figures[-1][0]) * 1000:.1f} ms after the read that passed; "
          f"{seen.final >> 20} MB then, {seen.later >> 20} MB 50 ms later")
    assert passed <= seen.final and seen.later <= seen.final


@quiet
def test_on_a_quiet_machine_a_fast_grower_is_stopped_near_the_cap():
    """The same run on a bed that says it is quiet: frozen within 64 MB of
    the cap (SECURITY.md: about 50 MB on an idle machine; unpaced 1037 MB,
    with the GIL's 5 ms switch 391 MB), and past the read that stopped it by
    no more than the figure trails (IN_FLIGHT) and the fastest grower adds
    between that read and the freeze."""
    seen = grow(128, 1024)
    passed = seen.watch.passed
    assert passed is not None and seen.final <= (128 << 20) + QUIET
    between = seen.froze[0] - seen.figures[-1][0]
    assert seen.final <= passed + IN_FLIGHT + between * watcher.MEMORY_RATE


def test_under_the_cap_it_is_never_stopped():
    """The allowed twin: grown to 256 MB under 512 MB, it is never stopped,
    and the watcher saw it grow."""
    seen = grow(512, 256)
    assert seen.watch.passed is None and 200 << 20 <= seen.watch.peak <= 300 << 20 and seen.final >= 200 << 20



def test_the_switch_interval_is_lowered_while_watching_and_put_back():
    """T19: only while a watcher runs, and back to what it was after the last
    (from a known 5 ms: a value left by an earlier test would make "back"
    pass by itself). Its effect on the overshoot is measured (watcher.py),
    not asserted here: some runs at 5 ms land inside any fair margin."""
    sys.setswitchinterval(0.005)
    before = sys.getswitchinterval()
    first = watcher.Watcher(lambda: 0, 1 << 30, watcher.MEMORY_RATE, lambda _used: None).start()
    second = watcher.Watcher(lambda: 0, 1 << 30, watcher.MEMORY_RATE, lambda _used: None).start()
    during = sys.getswitchinterval()
    first.stop()
    between = sys.getswitchinterval()
    second.stop()
    after = sys.getswitchinterval()
    print({"before": before, "during": during, "one stopped": between, "after": after})
    assert during == watcher.SWITCH and between == watcher.SWITCH and after == before


@pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
@pytest.mark.parametrize("limit", [["--disk-floor", "1MB"], ["--memory", "1GB"],
                                   ["--disk-floor", "1MB", "--memory", "1GB"]],
                         ids=["disk-floor", "memory", "both"])
def test_a_run_ends_its_watchers_whatever_they_watch(tmp_path, limit):
    """Found 2026-11-28: the watchers were stopped only when --memory was
    set, so a run with --disk-floor alone left its watcher and its statvfs
    thread running, and the GIL switch interval lowered, in the process that
    called it (a library's, a test's). Called as a library would, in a
    process of its own: no hlyn thread left, the switch interval put back."""
    script = (
        "import sys, threading\n"
        "from hlyn import cli\n"
        "switch = sys.getswitchinterval()\n"
        f"code = cli.main(['run', '--no-report', '--no-log', *{limit!r}, '--', '/bin/sh', '-c', 'exit 0'])\n"
        "left = sorted(t.name for t in threading.enumerate() if t.name.startswith('hlyn'))\n"
        "print(code, sys.getswitchinterval() == switch, left)\n"
    )
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False,
                          env={**os.environ, "PYTHONPATH": SRC}, cwd=tmp_path, timeout=60)
    print(f"{limit}: printed {done.stdout!r}; said {done.stderr!r}")
    assert done.stdout == "0 True []\n"


def _wait_for(check, seconds: float = 5.0) -> None:
    end = time.monotonic() + seconds
    while not check() and time.monotonic() < end:
        time.sleep(0.005)


def test_the_first_watcher_lowers_the_switch_interval_alone():
    """The test above starts two watchers before it looks; lowered only on
    the second start passed it (mutation, 2026-11-28). Here, after one."""
    sys.setswitchinterval(0.005)
    one = watcher.Watcher(lambda: 0, 1 << 30, watcher.MEMORY_RATE, lambda _used: None).start()
    during = sys.getswitchinterval()
    one.stop()
    after = sys.getswitchinterval()
    print({"during, one watcher": during, "after": after, "running": watcher._running})
    assert during == watcher.SWITCH and after == 0.005 and watcher._running == 0


def test_an_interval_already_lower_is_never_raised():
    """A program that set a shorter switch interval than the watcher's keeps
    it, during and after."""
    before = sys.getswitchinterval()
    sys.setswitchinterval(watcher.SWITCH / 5)
    lower = sys.getswitchinterval()  # as Python keeps it: 9.999e-05, not 0.0001
    try:
        one = watcher.Watcher(lambda: 0, 1 << 30, watcher.MEMORY_RATE, lambda _used: None).start()
        during = sys.getswitchinterval()
        one.stop()
        after = sys.getswitchinterval()
    finally:
        sys.setswitchinterval(before)
    print({"set": lower, "during": during, "after": after})
    assert lower < watcher.SWITCH and during == after == lower


def test_stop_returns_only_once_the_thread_has_ended():
    """A read in progress when stop is called: stop waits for it, so the
    run's record is written after the watcher's last read, never during."""
    began = threading.Event()

    def slow():
        began.set()
        time.sleep(0.3)
        return 0

    one = watcher.Watcher(slow, 1 << 30, watcher.MEMORY_RATE, lambda _used: None).start()
    assert began.wait(5)
    one.stop()
    alive = one._thread.is_alive()
    print({"alive after stop": alive, "reads": one.reads})
    assert not alive


def test_a_reader_that_fails_is_said_and_read_again():
    """A read that raises OSError is no figure: the watcher keeps why, waits
    and reads again; every read is counted once; a daemon thread (a hung
    reader never keeps the process alive)."""
    calls = []

    def read():
        calls.append(1)
        if len(calls) == 1:
            raise OSError("the run's processes can't be told: a test")
        return 10

    watch = watcher.Watcher(read, 1 << 30, watcher.MEMORY_RATE, lambda _used: None)
    daemon = watch._thread.daemon
    watch.start()
    _wait_for(lambda: len(calls) >= 3, watcher.SLOWEST * 6)
    watch.stop()
    print({"calls": len(calls), "reads": watch.reads, "why": watch.why, "peak": watch.peak, "daemon": daemon})
    assert len(calls) >= 3 and watch.reads == len(calls)
    assert watch.why == "the run's processes can't be told: a test" and watch.peak == 10 and daemon


def test_a_reader_that_never_reads_leaves_no_peak():
    watch = watcher.Watcher(lambda: (_ for _ in ()).throw(OSError("never")), 1 << 30, watcher.MEMORY_RATE,
                            lambda _used: None).start()
    _wait_for(lambda: watch.reads >= 1)
    watch.stop()
    print({"reads": watch.reads, "peak": watch.peak, "why": watch.why})
    assert watch.reads >= 1 and watch.peak == 0 and watch.why == "never"


def test_at_the_limit_is_not_past_it_and_one_more_byte_is():
    told: list[int] = []
    at = watcher.Watcher(lambda: 1000, 1000, watcher.MEMORY_RATE, told.append).start()
    _wait_for(lambda: at.reads >= 5)
    at.stop()
    past = watcher.Watcher(lambda: 1001, 1000, watcher.MEMORY_RATE, told.append).start()
    _wait_for(lambda: bool(told))
    past.stop()
    print({"told": told, "at the limit": at.passed, "one byte past": past.passed, "why at": at.why})
    assert at.passed is None and told == [1001] and past.passed == 1001 and at.why == ""


class _Waits:
    """The watcher's stop event, stood in for: each wait is recorded and
    returns at once; set after `left` waits."""

    def __init__(self, left: int) -> None:
        self.left = left
        self.asked: list[float] = []

    def is_set(self) -> bool:
        return self.left <= 0

    def wait(self, seconds: float) -> bool:
        self.asked.append(seconds)
        self.left -= 1
        return self.is_set()


@pytest.mark.parametrize(("used", "limit", "want"), [
    ((1 << 30) - 1, 1 << 30, watcher.FASTEST),
    (1 << 30, 1 << 31, (1 << 30) / (2 * watcher.MEMORY_RATE)),
    (0, 1 << 34, watcher.SLOWEST)], ids=["just-under", "1-GiB-under", "16-GiB-under"])
def test_the_wait_between_reads_is_paced_by_the_headroom(monkeypatch, used, limit, want):
    """Each wait the loop asks for is half the headroom (the cap less the
    figure, not the cap) at the fastest rate: a millisecond just under the
    cap, 0.034 s with 1 GiB left of 2, a quarter second with 16 GiB left.
    Asked waits, not a clock: 27 reads in 0.3 s on GitHub's loaded macOS
    runner failed a timed count of 30."""
    watch = watcher.Watcher(lambda: used, limit, watcher.MEMORY_RATE, lambda _used: None)
    waits = _Waits(5)
    monkeypatch.setattr(watch, "_done", waits)
    watch._run()
    print({"used": used, "reads": watch.reads, "waits asked": waits.asked})
    assert watch.reads == 5 and waits.asked == [want] * 5


def test_near_the_limit_it_reads_often():
    """The same on a real thread and clock: just under the cap it reads many
    times in 0.3 s (paced by a quarter second it would read twice at most;
    27 seen on a loaded runner, about 300 on an idle machine)."""
    limit = 1 << 30
    watch = watcher.Watcher(lambda: limit - 1, limit, watcher.MEMORY_RATE, lambda _used: None).start()
    time.sleep(0.3)
    watch.stop()
    print({"reads in 0.3 s": watch.reads})
    assert watch.reads >= 10


def test_stopping_twice_or_before_starting_counts_once():
    """The count of running watchers, which decides when the switch interval
    goes back, moves once per watcher whatever is called."""
    sys.setswitchinterval(0.005)
    never = watcher.Watcher(lambda: 0, 1 << 30, watcher.MEMORY_RATE, lambda _used: None)
    never.stop()
    running_after_never = watcher._running
    twice = watcher.Watcher(lambda: 0, 1 << 30, watcher.MEMORY_RATE, lambda _used: None).start()
    twice.stop()
    twice.stop()
    print({"after a stop never started": running_after_never, "after two stops": watcher._running,
           "switch": sys.getswitchinterval()})
    assert running_after_never == 0 and watcher._running == 0 and sys.getswitchinterval() == 0.005
