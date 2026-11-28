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
from conftest import SRC, enforces

from hlyn import watcher

# Grows once told to go (a line on its stdin): the watcher has read once by
# then, so what is measured is its pacing near the cap, not how long its
# thread takes to start (on GitHub's loaded macOS runner the first read came
# after 265 MB had grown, measured 2026-11-28).
HOG = ("import sys, time\nsys.stdin.readline()\nkeep = []\nfor _ in range({blocks}):\n"
       "    keep.append(b'\\x01' * (8 << 20))\nprint('done', flush=True)\ntime.sleep(30)\n")
# Past the cap when frozen, with a thread spinning beside the watcher:
# measured at most 23 MB (macOS, 8 CPUs) and 47 MB (Linux, 4 CPUs) over 15
# runs each at about 8 GB/s; unpaced it went to 1037 MB, and with the GIL's
# 5 ms switch up to 391 MB.
# On GitHub's loaded macOS runner (a shared 3-core VM) the same run went 154
# MB past (3 reads; 2026-11-28): the watcher shares the GIL with the busy
# thread. The bound is the promise SECURITY.md makes, about 200 MB on a
# loaded machine; it still fails a watcher that isn't paced (1037 MB) or the
# 5 ms switch interval (391 MB).
MARGIN = 192 << 20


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


def grow(cap_mb: int, upto_mb: int, busy: bool = True) -> tuple[watcher.Watcher, int]:
    """A hog growing to `upto_mb`, watched against `cap_mb` with (`busy`) a
    thread spinning beside the watcher, as a busy launcher would: frozen the
    moment the watcher says it passed. The watcher, and the hog's memory
    when it was frozen (or when it finished, under the cap)."""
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

    def over(_used: int) -> None:
        os.kill(hog.pid, signal.SIGSTOP)
        passed.set()

    def finished() -> None:  # the hog says "done" once grown, under the cap
        if hog.stdout is not None and hog.stdout.readline():
            passed.set()

    watch = watcher.Watcher(memory_of(hog.pid), cap_mb << 20, watcher.MEMORY_RATE, over).start()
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
    return watch, final


@pytest.mark.parametrize(("headroom", "rate", "want"), [
    (0, watcher.MEMORY_RATE, 0.001),  # at the cap: every millisecond
    (1 << 20, watcher.MEMORY_RATE, 0.001),  # 1 MB left at 16 GB/s: 33 us, floored
    (1e9, watcher.MEMORY_RATE, 0.03125),  # 1 GB left: half of it in 31.25 ms
    (64e9, watcher.MEMORY_RATE, 0.25),  # far: four times a second
    (1e9, watcher.DISK_RATE, 0.0625),  # 1 GB of disk at 8 GB/s: 62.5 ms
    (4e9, watcher.DISK_RATE, 0.25)])  # 4 GB: 250 ms
def test_the_wait_is_half_the_headroom_at_the_fastest_rate(headroom, rate, want):
    assert watcher.interval(headroom, rate) == pytest.approx(want)


def test_a_fast_grower_is_stopped_near_the_cap_with_the_launcher_busy():
    """T19: 1 GB at about 8 GB/s against 128 MB, a thread spinning beside the
    watcher: frozen within MARGIN of the cap (unpaced, it went to 1037 MB)."""
    watch, final = grow(128, 1024)
    assert watch.passed is not None and 128 << 20 < watch.passed <= (128 << 20) + MARGIN
    assert final <= (128 << 20) + MARGIN


def test_under_the_cap_it_is_never_stopped():
    """The allowed twin: grown to 256 MB under 512 MB, it is never stopped,
    and the watcher saw it grow."""
    watch, final = grow(512, 256)
    assert watch.passed is None and 200 << 20 <= watch.peak <= 300 << 20 and final >= 200 << 20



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
