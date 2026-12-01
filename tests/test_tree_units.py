# SPDX-License-Identifier: Apache-2.0
"""tree.py as units, on any machine (HL-17.52: its mutation sweep left 124 of
275 alive; the end-to-end tests check that leftovers end, not how). /proc,
the clock, signals and waitpid are stood in for: nothing real is signalled.
The real procedure is in test_tree.py, test_leftovers.py and test_stops.py."""

from __future__ import annotations

import builtins
import signal

import pytest

from hlyn import tree


class Clock:
    """time.monotonic, moved by each scan (and each sleep) by `step`."""

    def __init__(self, monkeypatch, step: float) -> None:
        self.now, self.step = 0.0, step
        monkeypatch.setattr(tree.time, "monotonic", lambda: self.now)
        monkeypatch.setattr(tree.time, "sleep", self.sleep)

    def tick(self) -> None:
        self.now += self.step

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class Run:
    """A run's processes: `alive` pids answer the scan; SIGKILL ends one
    unless it is `stubborn`. Every signal and scan is kept."""

    def __init__(self, clock: Clock, alive: list[int], stubborn: tuple[int, ...] = ()) -> None:
        self.clock, self.alive, self.stubborn = clock, list(alive), set(stubborn)
        self.signals: list[tuple[int, int]] = []
        self.scans = 0

    def scan(self, found_one):
        self.clock.tick()
        self.scans += 1
        for pid in self.alive:
            found_one(pid, f"w{pid}")
        return [(pid, f"w{pid}") for pid in self.alive]

    def signal(self, pid: int, who, number: int) -> bool:
        self.signals.append((pid, number))
        if number == signal.SIGKILL and pid not in self.stubborn and pid in self.alive:
            self.alive.remove(pid)
        return pid in self.alive or number == signal.SIGKILL

    @staticmethod
    def named(pid: int) -> str:
        return f"p{pid} (pid {pid})"


# --- the stop procedure --------------------------------------------------

def test_stop_freezes_each_once_until_ten_quiet_scans_then_kills_and_settles(monkeypatch):
    """Scans 0.1 s apart: after the scan that froze them, ten without a new
    one (1 s, past quiet_for), then SIGKILL; then scans for `settle` (1 s)
    find none: done in one pass, nothing left."""
    clock = Clock(monkeypatch, 0.1)
    run = Run(clock, [11, 12])
    killed: set = set()
    out = tree.stop(run.scan, run.signal, run.named, killed=killed)
    print(out, run.scans, run.signals)
    assert (out.passes, out.ended, out.left, out.why) == (1, 2, [], "")
    assert run.signals == [(11, signal.SIGSTOP), (12, signal.SIGSTOP),
                           (11, signal.SIGKILL), (12, signal.SIGKILL)]
    assert killed == {(11, "w11"), (12, "w12")}
    assert run.scans == 11 + 10  # freeze: 1 + 10 quiet; settle: 1 s of scans, none found


def test_with_fast_scans_the_quiet_time_decides(monkeypatch):
    """Scans 1 ms apart: ten quiet scans come in 10 ms, so it scans on until
    0.3 s have passed with nothing new."""
    clock = Clock(monkeypatch, 0.001)
    run = Run(clock, [11])
    out = tree.stop(run.scan, run.signal, run.named, settle=0.0)
    print(out, run.scans)
    assert out.ended == 1 and 300 <= run.scans <= 302


def test_one_that_wont_die_is_tried_20_passes_then_named(monkeypatch):
    clock = Clock(monkeypatch, 0.1)
    run = Run(clock, [11, 13], stubborn=(13,))
    out = tree.stop(run.scan, run.signal, run.named, budget=1000.0)
    print(out.passes, out.left, out.ended)
    assert out.passes == 20 and out.left == ["p13 (pid 13)"]
    assert out.ended == 21  # 11 once, 13 once a pass
    assert run.signals.count((13, signal.SIGSTOP)) == 20


def test_past_the_budget_it_stops_trying_and_names_what_runs(monkeypatch):
    clock = Clock(monkeypatch, 0.1)
    run = Run(clock, [13], stubborn=(13,))
    out = tree.stop(run.scan, run.signal, run.named, budget=3.0)
    print(out.passes, out.left, clock.now)
    assert out.passes == 3 and out.left == ["p13 (pid 13)"]


@pytest.mark.parametrize("when", [1, 12], ids=["while-freezing", "while-settling"])
def test_a_scan_that_cant_tell_ends_nothing_more_and_says_why(monkeypatch, when):
    clock = Clock(monkeypatch, 0.1)
    run = Run(clock, [11])
    real = run.scan

    def scan(found_one):
        got = real(found_one)
        return "can't tell the run's processes: a test" if run.scans == when else got

    out = tree.stop(scan, run.signal, run.named)
    print(out, run.signals)
    assert out.why == "can't tell the run's processes: a test"
    assert (run.signals == [(11, signal.SIGSTOP)]) == (when == 1)


def test_ask_sends_sigterm_once_to_each_and_counts_those_sent(monkeypatch):
    clock = Clock(monkeypatch, 0.1)
    run = Run(clock, [11, 12, 13])
    sent = tree.ask(run.scan, lambda pid, who, n: run.signals.append((pid, n)) or pid != 12, run.named)
    assert sent.ended == 2 and run.signals == [(pid, signal.SIGTERM) for pid in (11, 12, 13)]
    assert tree.ask(lambda f: "a test", run.signal, run.named).why == "a test"


def test_end_asks_waits_out_the_grace_then_stops_the_rest(monkeypatch):
    """Six left: each asked once, the first five named, the grace waited in
    50 ms steps while any is there, then the stop procedure for the rest."""
    clock = Clock(monkeypatch, 0.01)
    run = Run(clock, [11, 12, 13, 14, 15, 16])
    out = tree.end(run.scan, run.signal, run.named, grace=0.2)
    print(out, clock.now)
    assert run.signals[:6] == [(pid, signal.SIGTERM) for pid in (11, 12, 13, 14, 15, 16)]
    assert out.names == [f"p{pid} (pid {pid})" for pid in (11, 12, 13, 14, 15)]
    assert out.ended == 6 and out.left == [] and clock.now >= 0.2


def test_end_with_nothing_left_or_nothing_to_tell(monkeypatch):
    clock = Clock(monkeypatch, 0.1)
    run = Run(clock, [])
    assert tree.end(run.scan, run.signal, run.named) == tree.Ended()
    assert tree.end(lambda f: "a test", run.signal, run.named).why == "a test"


class Hidden(Run):
    """A fork-and-exit chain that the first `misses` scans pass between."""

    def __init__(self, clock: Clock, alive: list[int], misses: int) -> None:
        super().__init__(clock, alive)
        self.misses = misses

    def scan(self, found_one):
        if self.scans < self.misses:
            self.clock.tick()
            self.scans += 1
            return []
        return super().scan(found_one)


@pytest.mark.parametrize(("looks", "ended"), [(0, 0), (1, 0), (2, 1), (3, 1)],
                         ids=["one-scan", "two", "three", "four"])
def test_end_looks_again_before_believing_nothing_is_left(monkeypatch, looks, ended):
    """HL-89: two scans miss the chain. One scan (as before) believes it
    gone; `looks` more scans find it once they pass the misses, and it is
    ended."""
    clock = Clock(monkeypatch, 0.01)
    run = Hidden(clock, [21], misses=2)
    out = tree.end(run.scan, run.signal, run.named, grace=0.1, looks=looks)
    print(looks, out, run.scans, run.signals)
    assert out.ended == ended and (run.signals[:1] == [(21, signal.SIGTERM)]) is bool(ended)


@pytest.mark.parametrize("unsure", [True, False], ids=["an-orphan-is-there", "none"])
def test_end_stops_the_run_when_its_own_check_is_unsure(monkeypatch, unsure):
    """Every look misses it, but the check of its own (Linux: an orphan the
    launcher took in) says one is there: the stop procedure, whose scans go
    on until quiet, finds and kills it. The twin: the check says none, and
    nothing more is done (one scan, the cost of a clean run)."""
    clock = Clock(monkeypatch, 0.01)
    run = Hidden(clock, [21], misses=4)
    out = tree.end(run.scan, run.signal, run.named, looks=0, unsure=lambda: unsure)
    print(unsure, out, run.scans, run.signals)
    if unsure:
        assert out.ended == 1 and (21, signal.SIGKILL) in run.signals and out.left == []
    else:
        assert out == tree.Ended() and run.scans == 1 and run.signals == []


class Grouped(Run):
    """A fork-and-exit chain in the command's process group that no scan
    catches between its links, until the group is frozen (`whole`): then its
    one process holds still and is found. Each signal to the group is kept,
    with the number of scans made before it."""

    def __init__(self, clock: Clock, alive: list[int]) -> None:
        super().__init__(clock, alive)
        self.frozen = False
        self.grouped: list[tuple[int, int]] = []

    def whole(self, number: int) -> bool:
        self.grouped.append((self.scans, number))
        self.frozen = (self.frozen or number == signal.SIGSTOP) and number != signal.SIGCONT
        if number == signal.SIGKILL:
            self.alive.clear()
        return True

    def scan(self, found_one):
        if not self.frozen:
            self.clock.tick()
            self.scans += 1
            return []
        return super().scan(found_one)


@pytest.mark.parametrize("grouped", [True, False], ids=["its-group", "no-group"])
def test_stop_freezes_the_group_before_every_scan_then_kills_it(monkeypatch, grouped):
    """HL-89: the chain outruns every scan. Frozen whole before each scan,
    it is found, killed and counted, and the group killed with it. The twin:
    with no group to signal, no scan ever finds it and nothing is ended."""
    clock = Clock(monkeypatch, 0.01)
    run = Grouped(clock, [21])
    out = tree.stop(run.scan, run.signal, run.named, whole=run.whole if grouped else None)
    print(grouped, out, run.scans, run.grouped, run.signals)
    if grouped:
        stops = [scans for scans, number in run.grouped if number == signal.SIGSTOP]
        assert run.grouped[0] == (0, signal.SIGSTOP) and stops == list(range(len(stops)))
        assert (21, signal.SIGKILL) in run.signals and signal.SIGKILL in [n for _, n in run.grouped]
        assert out.ended == 1 and out.left == [] and run.alive == []
    else:
        assert out.ended == 0 and run.alive == [21] and run.signals == []


@pytest.mark.parametrize("cgroup", [True, False], ids=["its-cgroup", "no-cgroup"])
def test_the_runs_cgroup_ends_what_left_the_group_after_the_kill(monkeypatch, cgroup):
    """HL-116: a chain that left the process group (no `whole` reaches it)
    and outruns every scan is ended by the run's cgroup, asked right after
    the stop's kill (`exact`), and the stop then scans to check, as always.
    The twin: with no cgroup, nothing ends it."""
    clock = Clock(monkeypatch, 0.01)
    run = Grouped(clock, [21])
    asked: list[int] = []

    def exact() -> list[str]:
        asked.append(run.scans)
        run.alive.clear()
        return []

    run.whole(signal.SIGCONT)  # never frozen: it left the group
    out = tree.end(run.scan, run.signal, run.named, grace=0.1, exact=exact if cgroup else None,
                   unsure=lambda: bool(run.alive))
    print(cgroup, out, asked, run.alive)
    if cgroup:
        assert len(asked) == 1 and out.exact == [] and run.alive == [] and out.left == []
    else:
        assert asked == [] and out.exact is None and run.alive == [21]


def test_end_freezes_the_group_then_finds_names_and_asks_what_is_in_it(monkeypatch):
    """HL-89: the group frozen first, the chain holds still and the first
    scan finds it: asked (SIGTERM) while frozen, by pid and by group, then
    let go to answer (SIGCONT), named and counted; what is left is stopped
    whole. `ask`, as a stop begins, asks the group too."""
    clock = Clock(monkeypatch, 0.01)
    run = Grouped(clock, [21])
    out = tree.end(run.scan, run.signal, run.named, grace=0.1, whole=run.whole)
    print(out, run.grouped, run.signals)
    assert run.grouped[:3] == [(0, signal.SIGSTOP), (1, signal.SIGTERM), (1, signal.SIGCONT)]
    assert run.signals[0] == (21, signal.SIGTERM) and out.names == ["p21 (pid 21)"]
    assert out.ended == 1 and run.alive == []
    asking = Grouped(clock, [31])
    tree.ask(asking.scan, asking.signal, asking.named, whole=asking.whole)
    print(asking.grouped)
    assert asking.grouped == [(0, signal.SIGTERM)]


def test_end_with_nothing_in_the_group_lets_it_go_as_it_was(monkeypatch):
    """A clean run: the group frozen, nothing found, nothing unsure: let go
    at once (SIGCONT), nothing asked or killed."""
    clock = Clock(monkeypatch, 0.01)
    run = Grouped(clock, [])
    out = tree.end(run.scan, run.signal, run.named, unsure=lambda: False, whole=run.whole)
    print(out, run.grouped, run.signals)
    assert out == tree.Ended() and run.grouped == [(0, signal.SIGSTOP), (1, signal.SIGCONT)]
    assert run.signals == []


@pytest.mark.parametrize(("kids", "want"), [
    ({}, False), ({7: (1, "S", 70)}, False), ({7: (1, "S", 70), 8: (1, "S", 80)}, True),
    ({8: (1, "Z", 80)}, True), ({8: None}, True)],
    ids=["none", "a-helper", "an-orphan", "an-exited-orphan", "gone-since-listed"])
def test_adopted_is_any_child_but_a_helper(monkeypatch, kids, want):
    """Pid 7 is the gate's successor (a helper); 8 an orphan of the run,
    alive, exited and not waited for, or gone between the list and its
    stat (unsure, so counted)."""
    helpers = tree.Helpers()
    helpers.known.add((7, 70))
    monkeypatch.setattr(tree, "children", lambda pid: list(kids))
    monkeypatch.setattr(tree, "stat", lambda pid: kids[pid])
    monkeypatch.setattr(tree, "_inner", lambda pid: [])
    assert tree.adopted(helpers, tree.Held(99)) is want  # 99: the held child, not among them


@pytest.mark.parametrize(("kids", "want"), [({9: (1, "Z", 90)}, False),
                                            ({9: (1, "Z", 90), 8: (1, "S", 80)}, True)],
                         ids=["only-the-held-child", "and-an-orphan"])
def test_adopted_leaves_out_the_launchers_held_child(monkeypatch, kids, want):
    """Pid 9 is the launcher's own child (the command, no gate), exited and
    held unreaped so its group stays the run's (`pgroup`): not an orphan of
    the run. Counted, every clean run would be taken for one with a chain
    left in it. The twin: an orphan beside it still is one."""
    monkeypatch.setattr(tree, "children", lambda pid: list(kids))
    monkeypatch.setattr(tree, "stat", lambda pid: kids[pid])
    monkeypatch.setattr(tree, "_inner", lambda pid: [])
    told, other = tree.adopted(tree.Helpers(), tree.Held(9)), tree.adopted(tree.Helpers(), tree.Held(99))
    print(kids, told, other)
    assert told is want and other is True


# --- names ---------------------------------------------------------------------

def proc(monkeypatch, files: dict[str, bytes]) -> None:
    """open() for /proc paths answers from `files`; others are refused."""
    real = builtins.open

    def opened(path, mode="r", *a, **k):
        if isinstance(path, str) and path.startswith("/proc/"):
            if path not in files:
                raise FileNotFoundError(2, "No such file or directory", path)
            import io
            return io.BytesIO(files[path]) if "b" in mode else io.StringIO(files[path].decode())
        return real(path, mode, *a, **k)

    monkeypatch.setattr(builtins, "open", opened)


def test_a_survivor_is_named_and_said_stuck_in_the_kernel(monkeypatch):
    proc(monkeypatch, {"/proc/5/comm": b"sleep\n", "/proc/6/comm": b"cat\n"})
    states = {5: (1, "S", 9), 6: (1, "D", 9)}
    monkeypatch.setattr(tree, "stat", states.get)
    assert tree.named(5) == "sleep (pid 5)"
    assert tree.named(6) == "cat (pid 6), stuck in the kernel"
    assert tree.named(7) == "? (pid 7)"


def test_names_are_the_first_five_cut_to_32_characters_whatever_the_bytes(monkeypatch):
    files = {f"/proc/{pid}/comm": b"x%d\n" % pid for pid in range(1, 8)}
    files["/proc/1/comm"] = b"a" * 40 + b"\n"
    files["/proc/2/comm"] = b"bad\xffname\n"
    proc(monkeypatch, files)
    got = tree.names([(pid, 0) for pid in range(1, 8)])
    print(got)
    assert got == ["a" * 32, "bad\\xffname", "x3", "x4", "x5"]


# --- reap, children, the namespace's helpers -------------------------------------

def test_reap_waits_for_exited_children_but_the_one_skipped(monkeypatch):
    monkeypatch.setattr(tree, "children", lambda pid: [10, 11, 12, 13, 14])
    states = {10: (1, "Z", 1), 11: (1, "S", 1), 12: (1, "Z", 1), 13: (1, "Z", 1), 14: (1, "Z", 1)}
    monkeypatch.setattr(tree, "stat", states.get)
    waited = []

    def waitpid(pid, flags):
        waited.append((pid, flags))
        return (0, 0) if pid == 13 else (pid, 0)

    monkeypatch.setattr(tree.os, "waitpid", waitpid)
    got = tree.reap(tree.Held(12))
    print(got, waited)
    assert got == 2 and waited == [(10, tree.os.WNOHANG), (13, tree.os.WNOHANG), (14, tree.os.WNOHANG)]


def test_without_the_kernel_s_children_file_children_come_from_every_parent(monkeypatch):
    monkeypatch.setattr(tree, "_listed", False)
    listed = ["1", "self", "10", "11", "12"]
    monkeypatch.setattr(tree.os, "listdir", lambda path: listed if path == "/proc" else [])
    parents = {1: (0, "S", 1), 10: (1, "S", 1), 11: (5, "S", 1), 12: (5, "S", 1)}
    monkeypatch.setattr(tree, "stat", parents.get)
    assert tree.children(5) == [11, 12] and tree.children(1) == [10]
    assert list(tree._parents()) == [(1, 0), (10, 1), (11, 5), (12, 5)]


def test_whether_the_children_file_is_there_is_asked_once(monkeypatch):
    monkeypatch.setattr(tree, "_listed", None)
    asked = []
    monkeypatch.setattr(tree.os.path, "exists", lambda path: asked.append(path) or False)
    monkeypatch.setattr(tree, "_parents", lambda: iter([(10, 5)]))
    assert tree.children(5) == [10] and tree.children(5) == [10]
    assert len(asked) == 1 and asked[0].endswith("/children")


@pytest.mark.parametrize(("status", "parent", "mine"), [
    (b"Name:\tx\nNSpid:\t500\t1\n", (7, 1), True), (b"NSpid:\t500\n", (7, 1), False),
    (b"NSpid:\t500\t1\n", (8, 1), False), (b"NSpid:\t500\t2\n", (7, 1), False), (None, (7, 1), False),
    (b"NSpid:\t1\n", (7, 1), False), (b"NSpid:\t900\t20\t1\n", (7, 1), True),
    (b"NSpid:\t900\t1\t20\n", (7, 1), False)],
    ids=["pid-1-of-ours", "no-namespace", "another-parent", "not-pid-1", "gone", "the-machine-s-init",
         "ours-in-a-container", "pid-1-of-the-middle-one"])
def test_a_namespace_s_pid_1_is_a_helper_only_under_ours(monkeypatch, status, parent, mine):
    proc(monkeypatch, {} if status is None else {"/proc/600/status": status})
    helpers = tree.Helpers()
    helpers.outer.add((7, 1))
    assert helpers.mine(600, 9, parent) is mine


def test_helpers_are_known_by_pid_and_start(monkeypatch):
    monkeypatch.setattr(tree, "stat", lambda pid: (1, "S", 77))
    helpers = tree.Helpers()
    helpers.add(5)
    helpers.add(6, outer=True)
    helpers.hear({"kind": "successor", "pid": 8, "start": 88})
    helpers.hear({"kind": "successor", "pid": "9", "start": 99})
    print(helpers.known, helpers.outer)
    assert helpers.known == {(5, 77), (8, 88)} and helpers.outer == {(6, 77)}
    proc(monkeypatch, {})
    assert helpers.mine(5, 77, None) and helpers.mine(8, 88, None) and not helpers.mine(5, 78, None)


def test_a_zombie_leader_with_live_threads_is_alive(monkeypatch):
    monkeypatch.setattr(tree.os, "listdir", lambda path: ["5", "6", "7"] if path == "/proc/5/task" else [])
    states = {6: (1, "Z", 1), 7: (1, "R", 1)}
    monkeypatch.setattr(tree, "stat", states.get)
    assert tree._threads(5) is True
    states[7] = (1, "X", 1)
    assert tree._threads(5) is False


def test_members_walk_the_launcher_s_descendants_but_helpers_and_the_dead(monkeypatch):
    """Under 1: 10 (running, with child 20), 11 (gone meanwhile), 12 (a
    zombie), 13 (a helper of hlyn's), 14 (running, walked after the gone one).
    Found: 10, 14 and 20, each once."""
    kids = {1: [14, 13, 12, 11, 10], 10: [20], 20: []}  # walked from the end: 10, 11 (gone), 12, 13, 14
    states = {10: (1, "S", 100), 12: (1, "Z", 120), 13: (1, "S", 130), 14: (1, "S", 140), 20: (10, "R", 200)}
    monkeypatch.setattr(tree, "children", lambda pid: kids.get(pid, []))
    monkeypatch.setattr(tree, "stat", states.get)
    monkeypatch.setattr(tree, "_threads", lambda pid: False)
    helpers = tree.Helpers()
    helpers.known.add((13, 130))
    seen = []
    got = tree.members(1, helpers, lambda pid, start: seen.append(pid))
    print(got, seen)
    assert sorted(got) == [(10, 100), (14, 140), (20, 200)] and sorted(seen) == [10, 14, 20]


class Libc:
    def __init__(self, set_answer: int, kept: int) -> None:
        self.set_answer, self.kept, self.calls = set_answer, kept, []

    def prctl(self, option, arg2, arg3, arg4, arg5):
        self.calls.append((option, arg3, arg4, arg5))
        if option == 37:  # PR_GET_CHILD_SUBREAPER
            arg2._obj.value = self.kept
            return 0
        return self.set_answer


@pytest.mark.parametrize(("set_answer", "kept", "why"), [
    (0, 1, None), (-1, 1, "the kernel refused to make hlyn a subreaper: Operation not permitted"),
    (0, 0, "the kernel didn't keep hlyn a subreaper")], ids=["made", "refused", "not-kept"])
def test_the_subreaper_is_asked_for_and_checked(monkeypatch, set_answer, kept, why):
    import ctypes
    import errno

    libc = Libc(set_answer, kept)
    monkeypatch.setattr(ctypes, "CDLL", lambda path, use_errno=False: libc)
    monkeypatch.setattr(ctypes, "get_errno", lambda: errno.EPERM)
    assert tree.subreaper() == why
    print(libc.calls)
    assert libc.calls[0] == (36, 0, 0, 0) and all(call[1:] == (0, 0, 0) for call in libc.calls)


def test_a_c_library_that_cant_be_loaded_is_said(monkeypatch):
    import ctypes

    def refused(path, use_errno=False):
        raise OSError("no libc here")

    monkeypatch.setattr(ctypes, "CDLL", refused)
    assert tree.subreaper() == "hlyn couldn't become a subreaper: no libc here"


def test_an_empty_run_takes_ten_quiet_scans(monkeypatch):
    """Nothing to freeze: ten scans with nothing new (the first counts), then
    the settle's scans, nothing killed."""
    clock = Clock(monkeypatch, 0.1)
    run = Run(clock, [])
    out = tree.stop(run.scan, run.signal, run.named, settle=0.0)
    print(out, run.scans)
    assert out.ended == 0 and run.scans == 10


def test_the_quiet_time_and_the_budget_end_at_exactly_their_seconds(monkeypatch):
    """A clock of exact binary steps (1/64 s): quiet for exactly 0.25 s ends
    the freezing; a budget reached exactly ends the passes."""
    clock = Clock(monkeypatch, 1 / 64)
    run = Run(clock, [11])
    tree.stop(run.scan, run.signal, run.named, settle=0.0, quiet_for=0.25)
    print(run.scans)
    assert run.scans == 17  # the one that froze it, then 16 more: 0.25 s
    clock = Clock(monkeypatch, 0.5)
    run = Run(clock, [13], stubborn=(13,))
    out = tree.stop(run.scan, run.signal, run.named, settle=0.0, budget=5.5)
    print(out.passes, run.scans, clock.now)
    assert (out.passes, run.scans) == (1, 11)


class Polite(Run):
    """Leftovers that go when asked (SIGTERM)."""

    def signal(self, pid, who, number):
        self.signals.append((pid, number))
        if number == signal.SIGTERM and pid in self.alive:
            self.alive.remove(pid)
        return True


def test_end_stops_waiting_once_every_leftover_is_gone(monkeypatch):
    clock = Clock(monkeypatch, 0.01)
    run = Polite(clock, [11, 12])
    stopped_at = []
    monkeypatch.setattr(tree, "stop", lambda *a, **k: stopped_at.append(clock.now) or tree.Ended())
    out = tree.end(run.scan, run.signal, run.named, grace=2.0)
    print(out, stopped_at, run.scans)
    assert out.ended == 2 and stopped_at == [pytest.approx(0.02)]


def test_end_looks_again_every_50_ms_through_the_grace(monkeypatch):
    clock = Clock(monkeypatch, 0.0)
    run = Run(clock, [11], stubborn=(11,))
    looks = []
    real = run.scan

    def scan(found_one):
        looks.append(clock.now)
        clock.now += 0.001
        return real(found_one)

    real_stop = tree.stop
    monkeypatch.setattr(tree, "stop", lambda *a, **k: tree.Ended())
    tree.end(scan, run.signal, run.named, grace=0.2)
    monkeypatch.setattr(tree, "stop", real_stop)
    print(len(looks), looks[:6])
    assert len(looks) >= 4


def test_a_pass_that_ends_at_exactly_the_budget_is_the_last(monkeypatch):
    """0.5 s scans, a 6 s budget: the first pass's freezing ends at 5.5 s and
    its settle scan, finding the one that won't die, at exactly 6 s: no
    second pass."""
    clock = Clock(monkeypatch, 0.5)
    run = Run(clock, [13], stubborn=(13,))
    out = tree.stop(run.scan, run.signal, run.named, budget=6.0)
    print(out.passes, out.left, clock.now)
    assert out.passes == 1 and out.left == ["p13 (pid 13)"] and clock.now == 6.0


def test_by_default_a_leftover_has_2_seconds_after_sigterm(monkeypatch):
    """REFERENCE's promise: asked, then 2 s to save its work, then stopped."""
    clock = Clock(monkeypatch, 0.0)
    run = Run(clock, [11], stubborn=(11,))
    stopped_at = []
    monkeypatch.setattr(tree, "stop", lambda *a, **k: stopped_at.append(clock.now) or tree.Ended())
    tree.end(run.scan, run.signal, run.named)
    print(stopped_at)
    assert stopped_at and 2.0 <= stopped_at[0] < 2.06


def test_a_parent_loop_in_proc_is_never_under_the_launcher(monkeypatch):
    """/proc read mid-change can name a process its own parent: the climb
    gives up, answering no, never yes."""
    monkeypatch.setattr(tree, "stat", lambda pid: (pid, "S", 1))
    assert tree._under(30, 10) is False


def test_a_process_gone_at_the_signal_is_not_counted_sent(monkeypatch):
    def gone(pid, number):
        raise ProcessLookupError(3, "No such process")

    monkeypatch.setattr(tree, "still", lambda pid, start: True)
    monkeypatch.setattr(tree, "_under", lambda pid, root: True)
    monkeypatch.setattr(tree.os, "kill", gone)
    assert tree.send(4242, 7, 9) is False


@pytest.mark.parametrize(("held", "want"), [
    (["4242"], ["pid 4242, still in the run's cgroup after its kill"]),
    (["cgroup.kill: Permission denied"], ["the run's cgroup: cgroup.kill: Permission denied"]),
    ([], [])],
    ids=["a-pid-left", "the-kill-refused", "emptied"])
def test_what_the_runs_cgroup_still_held_is_a_survivor(monkeypatch, held, want):
    """HL-116.1: a process the cgroup's kill didn't end, or why the kill
    couldn't be made, is said with the scan's survivors (the report, the
    record, the stop's line), even where no scan sees it; the run is not
    `done`. The twin: an emptied cgroup adds nothing."""
    clock = Clock(monkeypatch, 0.01)
    run = Grouped(clock, [21])
    out = tree.end(run.scan, run.signal, run.named, grace=0.1, exact=lambda: list(held),
                   unsure=lambda: bool(run.alive))
    print(out, out.survivors, out.done)
    assert out.left == [] and out.exact == held
    assert out.survivors == want and out.done is (not want)
    from hlyn import cli

    record = cli._ended(out)  # the record's `left_running`, and the report's row from it
    print(record)
    assert record.get("survivors", []) == want
