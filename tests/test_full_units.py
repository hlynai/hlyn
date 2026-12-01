# SPDX-License-Identifier: Apache-2.0
"""The launcher's watch (`full.Full`) as units, on any machine: each stop at
its exact boundary, its words on stderr and its `stopped` row, the grace and
what ends after it (HL-17.52: full.py's mutation sweep left 136 of 239
alive; the end-to-end tests check exit codes, not these). The clock, the
signals and the record are stood in for: nothing real is signalled."""

from __future__ import annotations

import signal

import pytest

from hlyn import full
from hlyn.tree import Ended

PID, GATE = 4242, 4343  # the launcher's child, and the command behind a gate


class World:
    """A clock tests move, and what was signalled and recorded."""

    def __init__(self, monkeypatch) -> None:
        self.now = 1000.0
        self.signals: list[tuple[str, int, int]] = []
        self.rows: list[tuple] = []
        self.asked = 0
        monkeypatch.setattr(full.os, "kill", lambda pid, n: self.signals.append(("kill", pid, n)))
        monkeypatch.setattr(full.os, "killpg", lambda group, n: self.signals.append(("killpg", group, n)))
        monkeypatch.setattr(full.usage, "stopped", lambda *row: self.rows.append(("stopped", *row)))
        monkeypatch.setattr(full.usage, "near", lambda *row: self.rows.append(("near", *row)))

    def clock(self) -> float:
        return self.now

    def ask(self) -> None:
        self.asked += 1


@pytest.fixture
def world(monkeypatch) -> World:
    return World(monkeypatch)


def said(capsys) -> str:
    return capsys.readouterr().err


# --- --time ------------------------------------------------------------------

def test_time_stops_at_exactly_the_deadline_and_says_so(world, capsys):
    watch = full.Full(None, clock=world.clock, deadline=60)
    world.now += 59.999
    watch.tick(None, "", PID, None, ask=world.ask)
    assert watch.stopped is None and world.rows == [] and said(capsys) == ""
    world.now += 0.00149  # 60.00049 s in: the row rounds to the millisecond
    watch.tick(None, "", PID, None, ask=world.ask)
    out = said(capsys)
    print(out, world.rows, world.signals)
    assert out == ("hlyn: ✗ stopping the command: it ran for --time 1m.\n"
                   "      Give it longer with --time, e.g. --time 2m\n")
    assert world.rows == [("stopped", "time", "1m", 60.0, "watched by hlyn")]
    assert world.signals == [("kill", PID, signal.SIGTERM)] and world.asked == 1
    assert watch.reason == "it ran past --time 1m" and watch.stopped == world.now and not watch.killed


# --- the grace, and what is ended after it ---------------------------------

def stopped(world) -> full.Full:
    watch = full.Full(None, clock=world.clock, deadline=1)
    world.now += 1
    watch.tick(None, "", PID, None, ask=world.ask)
    world.signals.clear()
    return watch


def test_the_grace_is_10_seconds_then_the_run_is_ended(world, capsys):
    watch = stopped(world)
    said(capsys)
    began = watch.stopped
    assert watch.left() == 10.0
    world.now = began + 3
    assert watch.left() == 7.0
    world.now = began + 9.999
    ends = []
    watch.tick(None, "", PID, None, end=lambda: ends.append(1) or Ended())
    assert ends == [] and not watch.killed
    world.now = began + 10
    two = Ended(left=["sleep (pid 5)", "cat (pid 6)"], exact=["7"])  # the cgroup held one more
    watch.tick(None, "", PID, None, end=lambda: ends.append(1) or two)
    out = said(capsys)
    print(out, world.signals)
    assert ends == [1] and watch.killed and world.signals == []
    assert out == ("hlyn: these could not be ended: sleep (pid 5), cat (pid 6), "
                   "pid 7, still in the run's cgroup after its kill.\n")
    world.now = began + 12
    assert watch.left() == 0.0
    watch.tick(None, "", PID, None, end=lambda: ends.append(1) or Ended())
    assert ends == [1], "ended once"


def test_before_any_stop_no_grace_is_left(world):
    assert full.Full(None, clock=world.clock).left() == 0.0


@pytest.mark.parametrize(("command", "kill"), [(GATE, ("killpg", GATE, signal.SIGKILL)),
                                               (PID, ("kill", PID, signal.SIGKILL)),
                                               (None, ("kill", PID, signal.SIGKILL))],
                         ids=["behind-a-gate", "the-child-itself", "no-command"])
def test_what_cant_be_told_apart_is_killed_whole(world, capsys, command, kill):
    """When the stop procedure can't tell the run's processes, the command is
    killed: its own group behind a gate, never the gate; else the child."""
    watch = stopped(world)
    said(capsys)
    world.now += 10
    watch.tick(None, "", PID, command, end=lambda: Ended(why="can't tell the run's processes: a test"))
    out = said(capsys)
    print(out, world.signals)
    assert world.signals == [kill]
    assert out == ("hlyn: programs the command left in the background may still run, confined: "
                   "can't tell the run's processes: a test.\n")


def test_with_no_stop_procedure_the_child_is_killed_and_nothing_said(world, capsys):
    watch = stopped(world)
    said(capsys)
    world.now += 10
    watch.tick(None, "", PID, GATE, end=None)
    assert world.signals == [("killpg", GATE, signal.SIGKILL)] and said(capsys) == ""


def test_finish_ends_what_the_command_left_once_after_a_stop(world, capsys):
    watch = full.Full(None, clock=world.clock)
    ends = []
    watch.finish(lambda: ends.append(1) or Ended())
    assert ends == [], "no stop: nothing to finish"
    watch = stopped(world)
    said(capsys)
    watch.finish(lambda: ends.append(1) or Ended(left=["a (pid 1)", "b (pid 2)"], why="a test",
                                                      exact=["cgroup.kill: Permission denied"]))
    out = said(capsys)
    print(out)
    assert ends == [1] and watch.killed
    assert out == ("hlyn: these could not be ended: a (pid 1), b (pid 2), "
                   "the run's cgroup: cgroup.kill: Permission denied.\n"
                   "hlyn: programs the command left in the background may still run, confined: a test.\n")
    watch.finish(lambda: ends.append(1) or Ended())
    assert ends == [1]


# --- --idle and --processes ------------------------------------------------

class Watched:
    """An Idle or a Count: its limit, and what its check says each time."""

    def __init__(self, limit: int, answers: list) -> None:
        self.limit, self.answers = limit, list(answers)

    def check(self, scan):
        return self.answers.pop(0)


def test_idle_stops_with_how_long_nothing_ran(world, capsys):
    watch = full.Full(None, clock=world.clock)
    watch.idle = Watched(300, [None, 300.00049])
    watch.tick(None, "", PID, None, scan=lambda: [], ask=world.ask)
    assert watch.stopped is None
    watch.tick(None, "", PID, None, scan=lambda: [], ask=world.ask)
    assert said(capsys) == ("hlyn: ✗ stopping the command: nothing in it ran for --idle 5m.\n"
                            "      Give it longer with --idle, e.g. --idle 10m\n")
    assert world.rows == [("stopped", "idle", "5m", 300.0, "watched by hlyn")]
    assert watch.reason == "nothing in it ran for --idle 5m"
    assert world.signals == [("kill", PID, signal.SIGTERM)]


def test_processes_stop_names_the_count_and_twice_the_limit(world, capsys):
    watch = full.Full(None, clock=world.clock, processes=20)
    assert watch.processes is not None and watch.processes.limit == 20
    watch.processes = Watched(20, [None, 23])
    watch.tick(None, "", PID, None, scan=lambda: [], ask=world.ask)
    assert watch.stopped is None
    watch.tick(None, "", PID, None, scan=lambda: [], ask=world.ask)
    assert said(capsys) == ("hlyn: ✗ stopping the command: it had 23 processes at once, past "
                            "--processes 20.\n"
                            "      Allow more with --processes 40\n")
    assert world.rows == [("stopped", "processes", "20", 23, "watched by hlyn")]
    assert watch.reason == "it had 23 processes at once, past --processes 20"


def test_without_a_scan_idle_and_processes_are_not_asked(world):
    watch = full.Full(None, clock=world.clock)
    watch.idle = Watched(300, [])
    watch.processes = Watched(20, [])
    watch.tick(None, "", PID, None, scan=None)
    assert watch.stopped is None


# --- --cpu ---------------------------------------------------------------------

class Counts:
    how = "a test"

    def __init__(self, answers: list) -> None:
        self.answers, self.asked = list(answers), 0

    def __call__(self):
        self.asked += 1
        return self.answers.pop(0)


def test_cpu_is_counted_once_a_second_and_stops_at_the_limit(world, capsys):
    watch = full.Full(None, clock=world.clock)
    watch.cpu, watch.cpu_limit = Counts([25.0, 30.00049]), 30
    watch.tick(None, "", PID, None, ask=world.ask)
    world.now += 0.999
    watch.tick(None, "", PID, None, ask=world.ask)
    assert watch.cpu.asked == 1 and watch.stopped is None and watch.cpu_used == 25.0
    world.now += 0.001
    watch.tick(None, "", PID, None, ask=world.ask)
    assert watch.cpu.asked == 2
    assert said(capsys) == ("hlyn: ✗ stopping the command: it used 30.0 s of CPU, past --cpu 30s.\n"
                            "      Allow more with --cpu 1m\n")
    assert world.rows == [("stopped", "cpu", "30s", 30.0, "watched by hlyn (a test)")]
    assert watch.reason == "it used 30s of CPU (--cpu 30s)"


# --- --memory and --disk-floor: ended at once ------------------------------

class Over:
    def __init__(self, limit: int, passed: int | None) -> None:
        self.limit, self.passed = limit, passed


def test_memory_past_the_cap_ends_the_run_at_once(world, capsys):
    watch = full.Full(None, clock=world.clock)
    watch.memory, watch.memory_how = Over(512 << 20, 600 << 20), lambda: "RSS"
    ends = []
    watch.tick(None, "", PID, GATE, end=lambda: ends.append(1) or Ended())
    out = said(capsys)
    print(out, world.rows, world.signals)
    assert out == ("hlyn: ✗ stopped: the run used 600 MB of memory, past --memory 512MB.\n"
                   "      Allow more with --memory 1GB\n")
    assert world.rows == [("stopped", "memory", "512MB", 600 << 20, "watched by hlyn (RSS)")]
    assert ends == [1] and watch.killed and world.signals == []
    assert watch.reason == "it used more than --memory 512MB"


def test_memory_with_no_stop_procedure_kills_the_command_s_group(world, capsys):
    watch = full.Full(None, clock=world.clock)
    watch.memory = Over(512 << 20, 600 << 20)
    watch.tick(None, "", PID, GATE, end=None)
    assert world.signals == [("killpg", GATE, signal.SIGKILL)]


def test_memory_with_no_stop_procedure_and_no_gate_kills_the_child(world, capsys):
    """No command behind a gate (None): the launcher's child is killed, not
    a group named None (that raised TypeError and the stop never came)."""
    watch = full.Full(None, clock=world.clock)
    watch.memory = Over(512 << 20, 600 << 20)
    watch.tick(None, "", PID, None, end=None)
    print(world.signals)
    assert world.signals == [("kill", PID, signal.SIGKILL)] and watch.killed


def test_what_an_emergency_stop_could_not_end_is_named(world, capsys):
    watch = full.Full(None, clock=world.clock)
    watch.memory = Over(512 << 20, 600 << 20)
    watch.tick(None, "", PID, None, end=lambda: Ended(left=["sleep (pid 5)", "cat (pid 6)"],
                                                                exact=["7"]))
    out = said(capsys)
    print(out)
    assert out.splitlines()[-1] == ("hlyn: these could not be ended: sleep (pid 5), cat (pid 6), "
                                    "pid 7, still in the run's cgroup after its kill.")


class Floor:
    def __init__(self, hung: list[str], where: str = "/work") -> None:
        self.hung, self.where = hung, where


def test_disk_floor_ends_the_run_at_once_naming_the_filesystem(world, capsys):
    watch = full.Full(None, clock=world.clock)
    watch.disk, watch.floor = Over(-(1 << 30), -(800 << 20)), Floor([])
    watch.tick(None, "", PID, None, end=Ended)
    assert said(capsys) == ("hlyn: ✗ stopped: 800 MB free on the filesystem of /work, below "
                            "--disk-floor 1GB.\n"
                            "      Make room there, or lower it with --disk-floor\n")
    assert world.rows == [("stopped", "disk-floor", "1GB", 800 << 20, "watched by hlyn (statvfs)")]
    assert watch.reason == "free space fell below --disk-floor 1GB"


def test_each_hung_filesystem_is_said_once(world, capsys):
    watch = full.Full(None, clock=world.clock)
    watch.disk, watch.floor = Over(-(1 << 30), None), Floor(["/a"])
    watch.tick(None, "", PID, None)
    watch.tick(None, "", PID, None)
    watch.floor.hung.append("/b")
    watch.tick(None, "", PID, None)
    out = said(capsys)
    print(out, world.rows)
    line = ("hlyn: the filesystem of {} didn't answer for free space in 0.5 s: it is no longer watched "
            "for --disk-floor.\n")
    assert out == line.format("/a") + line.format("/b")
    assert world.rows == [("near", "disk-floor", "unwatched", path) for path in ("/a", "/b")]


# --- the record that can't be written ---------------------------------------

def test_a_record_waiting_5_seconds_stops_the_run_naming_why(world, capsys):
    watch = full.Full("/x/run.jsonl", clock=world.clock)
    watch.hear("seal", 4.999)
    watch.tick(None, "No space left on device", PID, None, ask=world.ask)
    assert watch.stopped is None
    watch.hear("seal", 5.00049)
    watch.tick(None, "No space left on device", PID, None, ask=world.ask)
    out = said(capsys)
    print(out, world.rows)
    assert out == ("hlyn: ✗ stopping the command: for 5 s its record could not be written to\n"
                   "      /x/run.jsonl: No space left on device.\n"
                   "      Make room there, or run it unrecorded while the disk is full: "
                   "--log-full continue\n")
    assert world.rows == [("stopped", "log-full", "5s", 5.0, "watched by hlyn")]
    assert watch.reason == "its record could not be written"


def test_its_own_record_waiting_counts_and_no_reason_is_left_out(world, capsys):
    watch = full.Full("/x/run.jsonl", clock=world.clock)
    watch.tick(world.now - 6, "", PID, None, ask=world.ask)
    out = said(capsys)
    assert out.splitlines()[1] == "      /x/run.jsonl."
    assert world.rows == [("stopped", "log-full", "5s", 6.0, "watched by hlyn")]


@pytest.mark.parametrize(("path", "keep"), [(None, False), ("/x/run.jsonl", True)],
                         ids=["no-record", "continue"])
def test_with_no_record_or_log_full_continue_a_waiting_record_never_stops_it(world, path, keep):
    watch = full.Full(path, keep, clock=world.clock)
    watch.tick(world.now - 60, "full", PID, None)
    assert watch.stopped is None


def test_a_helper_that_says_nothing_waits_is_forgotten(world):
    watch = full.Full("/x/run.jsonl", clock=world.clock)
    watch.hear("seal", 30)
    watch.hear("seal", 0)
    watch.tick(None, "", PID, None)
    assert watch.told == {} and watch.stopped is None


def test_cpu_s_words_say_the_figure_the_row_records(world, capsys):
    """A count of 3.94996 s against --cpu 2s: the row records 3.95 and the
    words say 4.0, as the row reads (they said 3.9: seed 18 of the order
    sweep, GitHub's x86_64, 2026-11-29)."""
    watch = full.Full(None, clock=world.clock)
    watch.cpu, watch.cpu_limit = Counts([3.94996]), 2
    watch.tick(None, "", PID, None, ask=world.ask)
    out = said(capsys)
    print(out, world.rows)
    assert world.rows == [("stopped", "cpu", "2s", 3.95, "watched by hlyn (a test)")]
    assert out.startswith("hlyn: ✗ stopping the command: it used 4.0 s of CPU, past --cpu 2s.\n")


def test_cpu_at_exactly_the_limit_stops(world, capsys):
    watch = full.Full(None, clock=world.clock)
    watch.cpu, watch.cpu_limit = Counts([30.0]), 30
    watch.tick(None, "", PID, None, ask=world.ask)
    assert watch.stopped is not None
    assert world.rows == [("stopped", "cpu", "30s", 30.0, "watched by hlyn (a test)")]


def test_a_helper_s_record_waiting_part_of_a_second_is_counted(world, capsys):
    """Half a second waited, told by a helper: the stop comes 4.5 s later,
    not 5 s after the next word (a wait under a second is still a wait)."""
    watch = full.Full("/x/run.jsonl", clock=world.clock)
    watch.hear("seal", 0.5)
    world.now += 4.499
    watch.tick(None, "", PID, None, ask=world.ask)
    assert watch.stopped is None
    world.now += 0.001
    watch.tick(None, "", PID, None, ask=world.ask)
    print(world.rows)
    assert world.rows == [("stopped", "log-full", "5s", 5.0, "watched by hlyn")]


def test_a_record_waiting_exactly_5_seconds_stops(world, capsys):
    watch = full.Full("/x/run.jsonl", clock=world.clock)
    watch.hear("seal", 5.0)
    watch.tick(None, "", PID, None, ask=world.ask)
    assert watch.stopped is not None and world.rows == [("stopped", "log-full", "5s", 5.0, "watched by hlyn")]
