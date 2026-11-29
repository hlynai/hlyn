# SPDX-License-Identifier: Apache-2.0
"""`memory.Use`: which figure it gives and what it calls it, on each platform,
with each process's numbers given (HL-17.52; mutation found the boundary and
the names unchecked). The cheap bound is the figure while it is at or under
the cap; past it, the dearer, truer one.
"""

from __future__ import annotations

import os

import pytest

from hlyn import memory

MB = 1 << 20


def use(monkeypatch, platform: str, cap: int, cheap: dict[int, int], true: dict[int, int]) -> memory.Use:
    """A Use over processes 11 and 12 whose cheap and true figures are given."""
    monkeypatch.setattr(memory.sys, "platform", platform)
    monkeypatch.setattr(memory, "_footprint", lambda pid: cheap[pid])
    monkeypatch.setattr(memory, "_proportional", lambda pid: true[pid])
    monkeypatch.setattr(memory.os, "sysconf", lambda name: {"SC_PAGE_SIZE": 4096}[name])
    monkeypatch.setattr(memory, "_field", lambda path, index: cheap[int(path.split("/")[2])] // 4096
                        if (path.endswith("/statm") and index == 1) else -1)
    monkeypatch.setattr(memory, "_pss", lambda pid: true[pid])
    return memory.Use(lambda: [(11, 1), (12, 2)], cap)


@pytest.mark.parametrize(("platform", "cheap_name", "true_name"), [
    ("darwin", "footprint", "proportional"), ("linux", "RSS", "PSS")])
@pytest.mark.parametrize(("cap", "want", "cheap"), [
    (300 * MB, 300 * MB, True), (300 * MB - 1, 120 * MB, False)], ids=["at-the-cap", "past-it"])
def test_the_bound_is_the_figure_up_to_the_cap_then_the_true_share(monkeypatch, platform, cheap_name,
                                                                   true_name, cap, want, cheap):
    """Two processes of 100 and 200 MB by the cheap count, 40 and 80 MB by
    the true one: at exactly the cap the cheap sum stands; a byte under it,
    the true sum is read and said."""
    got = use(monkeypatch, platform, cap, {11: 100 * MB, 12: 200 * MB}, {11: 40 * MB, 12: 80 * MB})
    figure = got()
    print(f"{platform}, cap {cap}: {figure} bytes, said {got.said()!r}, last {got.last}")
    assert figure == want
    assert got.said() == (cheap_name if cheap else true_name)
    assert got.last == [(11, 1), (12, 2)]


def test_a_scan_that_cant_tell_is_an_error_not_a_zero(monkeypatch):
    monkeypatch.setattr(memory.sys, "platform", "linux")
    with pytest.raises(OSError, match="can't tell the run's processes: a test"):
        memory.Use(lambda: "can't tell the run's processes: a test", MB)()


class Group:
    """A run's cgroup that answers memory.events and memory.peak as given."""

    def __init__(self, events: str, peak: str) -> None:
        self.files = {"memory.events": events, "memory.peak": peak}

    def read(self, name: str) -> str:
        return self.files[name]


QUIET = "low 0\nhigh 3\nmax 2\noom 1\n"


@pytest.mark.parametrize(("events", "peak", "want"), [
    (QUIET + "oom_kill 0\noom_group_kill 0\n", "123456\n", (False, 123456)),
    (QUIET + "oom_kill 1\noom_group_kill 0\n", "123456\n", (True, 123456)),
    (QUIET + "oom_kill 0\noom_group_kill 1\n", "123456\n", (True, 123456)),
    (QUIET + "oom_group_kill 2\n", "", (True, None)),
    (QUIET + "oom_kill 1 2\noom_kill x\n", "max\n", (False, None))],
    ids=["none", "oom_kill", "oom_group_kill", "no-peak", "malformed"])
def test_the_kernels_kill_and_peak_are_read_from_the_cgroup(events, peak, want):
    """Either kill count above 0 is the kernel's stop; a line that isn't a
    name and a number is no count; a peak that isn't a number is unknown."""
    got = memory.ended(Group(events, peak))
    print(f"{events!r} {peak!r}: {got}")
    assert got == want


class Libc:
    def __init__(self, result: int) -> None:
        self.result, self.calls = result, []

    def mlockall(self, flags: int) -> int:
        self.calls.append(flags)
        return self.result


@pytest.mark.parametrize(("result", "soft", "want"), [
    (0, 8 << 20, ""),
    (-1, 8 << 20, "Cannot allocate memory (RLIMIT_MEMLOCK is 8 MB; hlyn holds about 17 MB)"),
    (-1, "infinity", "Cannot allocate memory (RLIMIT_MEMLOCK is unlimited; hlyn holds about 17 MB)")],
    ids=["locked", "8MB", "unlimited"])
def test_the_lock_is_mlockall_current_and_says_why_not(monkeypatch, result, soft, want):
    """MCL_CURRENT (1) only, from this process's own C library (find_library
    forks ldconfig: HL-107, HL-110); a refusal says the errno, the memlock
    limit and what hlyn holds."""
    import ctypes
    import ctypes.util
    import errno
    import resource

    libc, asked = Libc(result), []
    monkeypatch.setattr(memory.sys, "platform", "linux")
    monkeypatch.setattr(ctypes.util, "find_library", lambda name: asked.append(name) or "libc.so.6")
    monkeypatch.setattr(ctypes, "CDLL", lambda path, use_errno=False: asked.append((path, use_errno)) or libc)
    monkeypatch.setattr(ctypes, "get_errno", lambda: errno.ENOMEM)
    soft = resource.RLIM_INFINITY if soft == "infinity" else soft
    monkeypatch.setattr(resource, "getrlimit", lambda which: (soft, resource.RLIM_INFINITY)
                        if which == resource.RLIMIT_MEMLOCK else (0, 0))
    monkeypatch.setattr(memory, "_resident_mb", lambda: 17)
    got = memory.lock()
    print(f"mlockall -> {result}: {got!r}; asked {asked}, flags {libc.calls}")
    assert got == want
    assert libc.calls == [1] and asked == [(None, True)]


def test_macos_has_no_lock():
    import sys

    if sys.platform != "darwin":
        pytest.skip("macOS's answer")
    assert memory.lock() == "macOS has no mlockall"


@pytest.mark.parametrize(("statm", "want"), [("1000 4352 300 1 0 900 0\n", 17), (None, 0), ("1000\n", 0)],
                         ids=["17MB", "gone", "short"])
def test_what_hlyn_holds_is_its_resident_pages(monkeypatch, tmp_path, statm, want):
    """statm's second field, resident pages, in MB."""
    import builtins

    real = builtins.open
    path = tmp_path / "statm"
    if statm is not None:
        path.write_text(statm, encoding="ascii")
    monkeypatch.setattr(memory.os, "sysconf", lambda name: {"SC_PAGE_SIZE": 4096}[name])
    monkeypatch.setattr(builtins, "open", lambda name, *a, **k: real(
        path if name == "/proc/self/statm" else tmp_path / "nothing", *a, **k))
    got = memory._resident_mb()
    print(f"statm {statm!r}: {got} MB")
    assert got == want


ROLLUP = ("55a0c0000000-7ffd0e1fd000 ---p 00000000 00:00 0    [rollup]\nRss:              100 kB\n"
          "Pss:               40 kB\nPss_Anon:          30 kB\nShared_Clean:      60 kB\n")


@pytest.mark.parametrize(("rollup", "want"), [
    (ROLLUP, 40 * 1024), (None, 0), ("Rss: 100 kB\n", 0), ("Pss: lots kB\n", 0)],
    ids=["pss", "gone", "no-pss", "not-a-number"])
def test_a_processs_share_is_its_pss_line(monkeypatch, tmp_path, rollup, want):
    """smaps_rollup's Pss, in bytes; Pss_Anon and the rest aren't it."""
    import builtins

    real = builtins.open
    path = tmp_path / "smaps_rollup"
    if rollup is not None:
        path.write_text(rollup, encoding="ascii")
    monkeypatch.setattr(builtins, "open", lambda name, *a, **k: real(
        path if name == "/proc/11/smaps_rollup" else tmp_path / "nothing", *a, **k))
    got = memory._pss(11)
    print(f"{rollup!r}: {got}")
    assert got == want


@pytest.mark.parametrize(("text", "want"), [("10 20 30\n", 20), (None, 0), ("10\n", 0), ("10 x 30\n", 0)],
                         ids=["read", "gone", "short", "not-a-number"])
def test_a_proc_field_is_its_number_or_0(tmp_path, text, want):
    """statm's fields for a process gone meanwhile, cut short or garbled:
    0, never an error and never another field."""
    path = tmp_path / "statm"
    if text is not None:
        path.write_text(text, encoding="ascii")
    got = memory._field(str(path), 1)
    print(f"{text!r}: {got}")
    assert got == want


def test_a_process_gone_has_no_footprint():
    """macOS: proc_pid_rusage fails for a reaped pid: 0, not a figure."""
    import subprocess
    import sys

    if sys.platform != "darwin":
        pytest.skip("phys_footprint is macOS's")
    gone = subprocess.Popen([sys.executable, "-c", "pass"])
    gone.wait(timeout=10)
    alive = memory._footprint(os.getpid())
    got = memory._footprint(gone.pid)
    print(f"this process {alive} bytes; pid {gone.pid}, reaped: {got}")
    assert alive > 1 << 20 and got == 0
