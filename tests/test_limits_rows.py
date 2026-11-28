# SPDX-License-Identifier: Apache-2.0
"""The record's `limits` row, `HLYN_LIMITS` and what `Limits.apply` sets, on
each platform, written out in full: what a person reads in the record and
what the kernel is asked for (HL-17.52; mutation found each of these
unchecked).
"""

from __future__ import annotations

import json
import resource

import pytest

from hlyn import limits
from hlyn.error import Error
from hlyn.limits import Limits

HEAD = [{"limit": "log-full", "value": "stop after 5s", "by": "watched by hlyn"},
        {"limit": "leftovers", "value": "ended when the command ends", "by": "hlyn"}]
OOM = {"limit": "out-of-memory", "value": "the agent goes first",
       "by": "kernel (oom_score_adj 1000 on the command)"}
CORE_LINUX = {"limit": "crash-dumps", "value": "off", "by": "kernel (RLIMIT_CORE)"}
CORE_MAC = {"limit": "crash-dumps", "value": "off",
            "by": "kernel (RLIMIT_CORE); macOS's own crash reports are not covered"}
NAMESPACE = {"limit": "namespace", "value": "the run's own user and pid namespace",
             "by": "made for --processes; in it, other users' files and groups show as nobody"}
COUNTED = "kernel (RLIMIT_NPROC in the run's user namespace; hlyn's 2 helpers there not counted in it)"
WATCHED = "watched by hlyn every 1 s, stopped past it; "


def rows(monkeypatch, platform: str, given: Limits) -> list[dict]:
    monkeypatch.setattr(limits.sys, "platform", platform)
    got = given.rows()
    print(f"{platform} {given}:\n" + "\n".join(f"  {row}" for row in got))
    return got


@pytest.mark.parametrize(("platform", "tail"), [("linux", [OOM, CORE_LINUX]), ("darwin", [CORE_MAC])])
def test_no_limit_given_says_the_defaults_and_nothing_else(monkeypatch, platform, tail):
    """No watcher row (no lock was tried), no processes or memory row."""
    assert rows(monkeypatch, platform, limits.DEFAULT) == HEAD + tail


@pytest.mark.parametrize(("given", "by", "extra"), [
    (Limits(processes=64), "kernel (cgroup pids.max)", []),
    (Limits(processes=64, nproc=64), COUNTED, [NAMESPACE]),
    (Limits(processes=64, nproc=64, nproc_why="no user systemd"), COUNTED + "; no cgroup: no user systemd",
     [NAMESPACE])], ids=["cgroup", "namespace", "namespace-why"])
def test_linux_says_what_counts_the_processes(monkeypatch, given, by, extra):
    assert rows(monkeypatch, "linux", given) == [*HEAD, {"limit": "processes", "value": "64", "by": by},
                                                 *extra, OOM, CORE_LINUX]


@pytest.mark.parametrize(("given", "by"), [
    (Limits(processes=64, backstop=300),
     WATCHED + "kernel backstop near it (RLIMIT_NPROC), shared with the user's other processes"),
    (Limits(processes=64, backstop_why="the user already runs 900"),
     WATCHED + "no kernel backstop: the user already runs 900"),
    (Limits(processes=64), WATCHED + "no kernel backstop: not worked out for this run")],
    ids=["backstop", "why-not", "not-planned"])
def test_macos_says_the_watch_and_its_backstop(monkeypatch, given, by):
    assert rows(monkeypatch, "darwin", given) == [*HEAD, {"limit": "processes", "value": "64", "by": by},
                                                  CORE_MAC]


@pytest.mark.parametrize(("platform", "given", "by"), [
    ("linux", Limits(memory=512 << 20),
     "kernel (cgroup memory.max, swap off: the whole run ended together past it)"),
    ("linux", Limits(memory=512 << 20, memory_why="no user systemd"),
     "watched by hlyn (the run's RSS, confirmed by PSS past it), then ended; no cgroup: no user systemd"),
    ("darwin", Limits(memory=512 << 20),
     "watched by hlyn (the run's footprints, confirmed by proportional shares past it), then ended")],
    ids=["cgroup", "watched", "macos"])
def test_the_memory_row_says_what_holds_it(monkeypatch, platform, given, by):
    got = rows(monkeypatch, platform, given)
    assert got[2] == {"limit": "memory", "value": "512MB", "by": by}


@pytest.mark.parametrize(("locked", "row"), [
    ("", {"limit": "watcher", "value": "locked in memory", "by": "mlockall"}),
    ("Cannot allocate memory (RLIMIT_MEMLOCK is 8 MB)",
     {"limit": "watcher", "value": "not locked",
      "by": "mlockall: Cannot allocate memory (RLIMIT_MEMLOCK is 8 MB)"})],
    ids=["locked", "not-locked"])
def test_the_watcher_row_says_whether_it_is_locked(monkeypatch, locked, row):
    assert rows(monkeypatch, "linux", Limits(locked=locked)) == [*HEAD, row, OOM, CORE_LINUX]


def test_the_scratch_row_says_its_file_count(monkeypatch):
    """64 MB of tmpfs at one inode a page: 16384 files."""
    got = rows(monkeypatch, "linux", Limits(scratch=64 << 20))
    assert got[2] == {"limit": "scratch", "value": "64MB",
                      "by": "kernel (a tmpfs of the run's own as TMPDIR, 16384 files at most; "
                            "counts as memory; the agent's other writes in its folder aren't capped)"}


def test_the_deadline_is_told_to_the_millisecond(monkeypatch):
    monkeypatch.setattr(limits.sys, "platform", "linux")
    told = json.loads(Limits(time=30).told(1000.00049))
    print(told)
    assert told == {"v": 1, "deadline": 1030.0, "limits": {
        "log-full": "stop after 5s", "leftovers": "ended when the command ends", "time": "30s",
        "out-of-memory": "the agent goes first", "crash-dumps": "off"}}


class Kernel:
    """resource.getrlimit and setrlimit as the test says: what was set, kept."""

    def __init__(self, monkeypatch, core_hard: int) -> None:
        self.set: list[tuple[int, tuple[int, int]]] = []
        monkeypatch.setattr(resource, "getrlimit", lambda which: (0, core_hard))
        monkeypatch.setattr(resource, "setrlimit", lambda which, pair: self.set.append((which, pair)))


@pytest.mark.parametrize(("hard", "least"), [
    (resource.RLIM_INFINITY, 1), (5, 1), (1, 1), (0, 0)], ids=["unlimited", "5", "1", "0"])
def test_core_files_are_held_at_one_page_or_none(monkeypatch, hard, least):
    """1, not 0, where the hard limit lets it (no core file, no piped one);
    0 where the hard limit is already 0."""
    kernel = Kernel(monkeypatch, hard)
    Limits().apply()
    print(f"hard {hard}: set {kernel.set}")
    assert kernel.set == [(resource.RLIMIT_CORE, (least, least))]


@pytest.mark.parametrize(("inside", "own"), [(False, True), (True, False), (False, False)])
def test_processes_outside_the_runs_own_namespace_is_refused(monkeypatch, inside, own):
    """The cap set outside the run's namespace would meet the user's every
    process: refused, nothing set."""
    from hlyn import nproc, procns

    kernel = Kernel(monkeypatch, resource.RLIM_INFINITY)
    monkeypatch.setattr(procns, "inside", inside)
    monkeypatch.setattr(nproc, "own", lambda: own)
    with pytest.raises(Error) as refused:
        Limits(nproc=5, core_dumps=True).apply()
    print(f"inside {inside}, own {own}: {refused.value}; set {kernel.set}")
    assert str(refused.value).startswith("--processes is counted in the run's own user namespace")
    assert kernel.set == []


def test_processes_inside_it_is_set_and_the_backstop_only_on_macos(monkeypatch):
    """The twin: inside its own namespace the cap is set, soft = hard; the
    macOS backstop is laid only on macOS, and only when worked out."""
    from hlyn import nproc, processes, procns

    kernel = Kernel(monkeypatch, resource.RLIM_INFINITY)
    laid: list[int] = []
    monkeypatch.setattr(procns, "inside", True)
    monkeypatch.setattr(nproc, "own", lambda: True)
    monkeypatch.setattr(processes, "backstop", laid.append)
    monkeypatch.setattr(limits.sys, "platform", "linux")
    Limits(nproc=5, backstop=300, core_dumps=True).apply()
    assert kernel.set == [(resource.RLIMIT_NPROC, (5, 5))] and laid == []
    monkeypatch.setattr(limits.sys, "platform", "darwin")
    Limits(core_dumps=True).apply()
    Limits(backstop=300, core_dumps=True).apply()
    print(f"set {kernel.set}; backstops laid {laid}")
    assert laid == [300]


def test_the_watched_limits_rows_say_how_each_is_held(monkeypatch):
    """--time, --idle, --disk-floor and --cpu: each row's value as typed and
    what holds it."""
    got = rows(monkeypatch, "linux", Limits(time=7200, idle=300, disk_floor=1 << 30, cpu=90))
    assert got == [*HEAD,
                   {"limit": "time", "value": "2h", "by": "watched by hlyn"},
                   {"limit": "idle", "value": "5m", "by": "watched by hlyn"},
                   {"limit": "disk-floor", "value": "1GB",
                    "by": "watched by hlyn (statvfs on the filesystems it writes to), stopped at once"},
                   {"limit": "cpu", "value": "90s",
                    "by": "watched by hlyn every 1 s (the whole run's CPU), stopped past it"},
                   OOM, CORE_LINUX]


@pytest.mark.parametrize(("value", "want"), [
    (4 << 30, "4GB"), (1536 << 20, "1536MB"), (1024, "1KB"), (1000, "1000 bytes"), (3 << 40, "3072GB")])
def test_a_size_is_said_in_the_largest_unit_it_is_whole_in(value, want):
    print(f"{value} -> {limits.said(value)}")
    assert limits.said(value) == want


@pytest.mark.parametrize(("value", "want"),
                         [(7200, "2h"), (5400, "90m"), (300, "5m"), (90, "90s"), (1, "1s")])
def test_a_time_is_said_in_the_largest_unit_it_is_whole_in(value, want):
    print(f"{value} -> {limits.said_time(value)}")
    assert limits.said_time(value) == want


def test_processes_outside_its_namespace_is_refused_in_two_rows(monkeypatch):
    from hlyn import nproc, procns

    Kernel(monkeypatch, resource.RLIM_INFINITY)
    monkeypatch.setattr(procns, "inside", False)
    monkeypatch.setattr(nproc, "own", lambda: True)
    with pytest.raises(Error) as refused:
        Limits(nproc=5, core_dumps=True).apply()
    print(refused.value)
    assert str(refused.value) == ("--processes is counted in the run's own user namespace, and the command "
                                  "isn't in one.\n      Run without --processes")


def test_the_agent_not_made_first_to_go_is_said(monkeypatch, capsys):
    """Linux: /proc/self/oom_score_adj refused: said, the run goes on."""
    import builtins

    real = builtins.open

    def refuse(path, *a, **k):
        if path == "/proc/self/oom_score_adj":
            raise PermissionError(13, "Permission denied")
        return real(path, *a, **k)

    monkeypatch.setattr(limits.sys, "platform", "linux")
    monkeypatch.setattr(builtins, "open", refuse)
    Limits.first()
    said = capsys.readouterr().err
    print(said)
    assert said == "hlyn: couldn't make the agent the first to go when memory runs out: Permission denied\n"


@pytest.mark.parametrize(("answer", "refused"), [(0, False), (-1, True)], ids=["dropped", "refused"])
def test_as_root_the_capability_is_dropped_or_the_command_never_starts(monkeypatch, answer, refused):
    """Linux as root: CAP_SYS_RESOURCE out of the bounding set before the
    limits (prctl PR_CAPBSET_DROP, 24); where that is refused, the command
    doesn't start, since it could lift its own limits."""
    import ctypes
    import errno

    asked = []

    class Libc:
        def prctl(self, *args):
            asked.append(args)
            return answer

    kernel = Kernel(monkeypatch, resource.RLIM_INFINITY)
    monkeypatch.setattr(limits.sys, "platform", "linux")
    monkeypatch.setattr(limits.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ctypes, "CDLL", lambda path, use_errno=False: Libc())
    monkeypatch.setattr(ctypes, "get_errno", lambda: errno.EPERM)
    if refused:
        with pytest.raises(Error) as stopped:
            Limits(file_size=1 << 20).apply()
        print(stopped.value)
        assert str(stopped.value) == ("couldn't take CAP_SYS_RESOURCE from the command (Operation not "
                                      "permitted): as root it could raise its own limits.\n"
                                      "      Run hlyn as an ordinary user")
        assert kernel.set == []
    else:
        Limits(file_size=1 << 20).apply()
        print(f"asked {asked}; set {kernel.set}")
        assert kernel.set[0] == (resource.RLIMIT_FSIZE, (1 << 20, 1 << 20))
    assert asked == [(24, 24, 0, 0, 0)]


def test_an_ordinary_user_drops_nothing(monkeypatch):
    """The twin: not root, no prctl at all (an ordinary user has no
    CAP_SYS_RESOURCE to drop, and may not drop from its bounding set)."""
    import ctypes

    def never(*a, **k):
        raise AssertionError("no C library call for an ordinary user")

    Kernel(monkeypatch, resource.RLIM_INFINITY)
    monkeypatch.setattr(limits.sys, "platform", "linux")
    monkeypatch.setattr(limits.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(ctypes, "CDLL", never)
    Limits(core_dumps=True).apply()
