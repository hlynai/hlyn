# SPDX-License-Identifier: Apache-2.0
"""Linux: the processes of a run, found from the launcher down.

A program the command starts can leave it: `setsid` and a double fork, and its
parent is pid 1, outside anything hlyn could look at (measured: it outlives
`hlyn run`). Marked a child subreaper (`subreaper`), hlyn's launcher takes such
orphans in instead, so every process of the run stays one of its descendants
(tier S, DESIGN-resource-limits.md §4b, §5).

The run's processes are the launcher's descendants, less hlyn's own helpers
(T37): the gate, the successor it leaves for programs that outlive the command
(it says so: `Helpers.hear`), and, with the command's own /proc (`procns`),
the process outside the namespace and pid 1 inside it. A helper is known by
its pid **and** its start time, since a pid is reused. The proxy is pid 1's
child before the launcher becomes a subreaper (`route.start` waits for it to
detach), so it is never among them.

The orphans the launcher takes in are its children: `reap` waits for those
that have exited, each by its pid, never the gate, whose status is the
command's.
"""

from __future__ import annotations

import contextlib
import ctypes
import os
import signal
import time
from collections.abc import Callable, Hashable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any, NewType

# The launcher's own child (the command, or its gate), held unreaped
# (`pgroup.Child`): its status is taken there, and while held its process
# group can't become another's. Every reaper here is told it by this type, so
# a wildcard (`reap(0)`) fails the type check: twice the held child was taken
# by one, and hlyn exited 1 with ECHILD (HL-89; tests/test_waits.py).
Held = NewType("Held", int)

_PR_SET_CHILD_SUBREAPER = 36
_PR_GET_CHILD_SUBREAPER = 37

# Whether /proc/PID/task/TID/children exists here (CONFIG_PROC_CHILDREN), found
# the first time it is needed; without it, every process's parent is read.
_listed: bool | None = None


def subreaper(on: bool = True) -> str | None:
    """Make this process a child subreaper, or (`on` False) no longer one:
    orphans of its descendants come to it. None when that holds (checked by
    asking the kernel back), else why not."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)  # this process's libc: find_library forks ldconfig
        if libc.prctl(_PR_SET_CHILD_SUBREAPER, int(on), 0, 0, 0) != 0:
            return f"the kernel refused to make hlyn a subreaper: {os.strerror(ctypes.get_errno())}"
        state = ctypes.c_int(-1)
        if libc.prctl(_PR_GET_CHILD_SUBREAPER, ctypes.byref(state), 0, 0, 0) != 0 or state.value != int(on):
            return "the kernel didn't keep hlyn a subreaper"
    except (OSError, AttributeError) as exc:
        return f"hlyn couldn't become a subreaper: {exc}"
    return None


def stat(pid: int) -> tuple[int, str, int] | None:
    """A process's parent, state letter and start time (clock ticks after
    boot), or None once it is gone. The name, which the process sets, can hold
    any bytes, so fields are counted from the last ')'."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            text = fh.read()
    except OSError:
        return None
    rest = text[text.rindex(b")") + 2:].split()
    return int(rest[1]), rest[0].decode("ascii", "replace"), int(rest[19])


def children(pid: int) -> list[int]:
    """`pid`'s children, from every one of its threads (an orphan comes to
    whichever thread the kernel picks)."""
    global _listed
    if _listed is None:
        _listed = os.path.exists(f"/proc/{os.getpid()}/task/{os.getpid()}/children")
    if not _listed:
        return [kid for kid, parent in _parents() if parent == pid]
    found: list[int] = []
    with contextlib.suppress(OSError):
        for tid in os.listdir(f"/proc/{pid}/task"):
            with contextlib.suppress(OSError), open(f"/proc/{pid}/task/{tid}/children", "rb") as fh:
                found.extend(int(word) for word in fh.read().split())
    return found


def _parents() -> Iterator[tuple[int, int]]:
    for name in os.listdir("/proc"):
        if name.isdigit():
            got = stat(int(name))
            if got is not None:
                yield int(name), got[0]


def _inner(pid: int) -> list[str]:
    """The process's pid in each pid namespace it is in, outermost first (NSpid)."""
    with contextlib.suppress(OSError), open(f"/proc/{pid}/status", "rb") as fh:
        for line in fh:
            if line.startswith(b"NSpid:"):
                return line.decode("ascii", "replace").split()[1:]
    return []


class Helpers:
    """hlyn's own processes among the launcher's descendants, each by pid and
    start time."""

    def __init__(self) -> None:
        self.known: set[tuple[int, int]] = set()
        self.outer: set[tuple[int, int]] = set()  # outside a namespace whose pid 1 is ours too

    def add(self, pid: int, outer: bool = False) -> None:
        """A helper this process started, while it lives (`outer`: its child
        that is pid 1 of a pid namespace is one too)."""
        got = stat(pid)
        if got is not None:
            (self.outer if outer else self.known).add((pid, got[2]))

    def hear(self, event: dict[str, object]) -> None:
        """The gate's word that it left a successor: `{"kind": "successor",
        "pid", "start"}`. Only hlyn's processes hold the pipe it comes on."""
        pid, start = event.get("pid"), event.get("start")
        if isinstance(pid, int) and isinstance(start, int):
            self.known.add((pid, start))

    def mine(self, pid: int, start: int, parent: tuple[int, int] | None) -> bool:
        if (pid, start) in self.known or (pid, start) in self.outer:
            return True
        inner = _inner(pid)
        return parent in self.outer and len(inner) > 1 and inner[-1] == "1"


def members(root: int, helpers: Helpers,
            found_one: Callable[[int, int], object] | None = None) -> list[tuple[int, int]]:
    """The run's live processes under `root` (pid, start time): its
    descendants, through hlyn's helpers but not counting them, and none that
    has already exited. Not a frozen picture: one that forks meanwhile may
    be missed, which the stop procedure's repeated scans are for (§5).
    `found_one` is called on each as it is found, before its children are
    read: frozen then, it can fork no more while the walk goes on."""
    found: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()
    todo: list[tuple[int, tuple[int, int] | None]] = [(kid, None) for kid in children(root)]
    while todo:
        pid, parent = todo.pop()
        got = stat(pid)
        if got is None or (pid, got[2]) in seen:
            continue
        seen.add((pid, got[2]))
        if (got[1] not in ("Z", "X") or _threads(pid)) and not helpers.mine(pid, got[2], parent):
            found.append((pid, got[2]))
            if found_one is not None:
                found_one(pid, got[2])
        todo.extend((kid, (pid, got[2])) for kid in children(pid))
    return found


def _threads(pid: int) -> bool:
    """Whether a process whose first thread has exited (it reads as a zombie)
    still has threads running: it is alive, and a signal ends all of them."""
    with contextlib.suppress(OSError):
        for tid in os.listdir(f"/proc/{pid}/task"):
            got = stat(int(tid)) if tid != str(pid) else None
            if got is not None and got[1] not in ("Z", "X"):
                return True
    return False


def still(pid: int, start: int) -> bool:
    """Whether `pid` is still the process that started at `start`."""
    got = stat(pid)
    return got is not None and got[2] == start


def send(pid: int, start: int, number: int) -> bool:
    """Signal `pid` only while it is the process that started at `start`,
    and only while it descends from this process (the launcher, a subreaper:
    every process of the run does), checked again here, apart from how
    `members` chose it, so no fault there can reach a process outside the
    run (the macOS canary's twin of this, 2026-11-28)."""
    if not still(pid, start) or not _under(pid, os.getpid()):
        return False
    try:
        os.kill(pid, number)
    except ProcessLookupError:
        return False
    return True


def _under(pid: int, root: int) -> bool:
    """Whether `pid` descends from `root`, by its parents in /proc."""
    for _ in range(4096):  # a chain longer than any real one: a loop, or a race
        got = stat(pid)
        if got is None:
            return False
        if got[0] == root:  # first: hlyn may be pid 1 itself (a container's init)
            return True
        if got[0] <= 1:
            return False
        pid = got[0]
    return False


@dataclass
class Ended:
    """What the stop procedure did."""

    ended: int = 0  # processes sent SIGKILL
    passes: int = 0
    left: list[str] = field(default_factory=list)  # survivors, by name (and why, where known)
    why: str = ""  # why the run's processes couldn't be told: nothing was ended by the scan
    names: list[str] = field(default_factory=list)  # the first few ended, by name (`end`)
    exact: list[str] | None = None  # what the run's cgroup held after its kill (`stop`); None: not asked

    @property
    def survivors(self) -> list[str]:
        """What wasn't ended, as said: the scan's, then what the run's
        cgroup still held after its last kill (a pid each, or why the kill
        couldn't be made), which no scan may see."""
        held = [f"pid {item}, still in the run's cgroup after its kill" if item.isdigit()
                else f"the run's cgroup: {item}" for item in self.exact or []]
        return [*self.left, *held]

    @property
    def done(self) -> bool:
        return not self.why and not self.survivors


# A scan: the run's processes, each with who it is (its start time on Linux,
# its `canary.Ident` on macOS), or why they can't be told; it may call the
# function it is given on each as it finds it. A send: signal one only while
# it is still who it was.
Scan = Callable[[Callable[[int, Any], object]], "Sequence[tuple[int, Any]] | str"]
Send = Callable[[int, Any, int], bool]


# The command's whole process group, signalled at once while it is surely the
# run's (`pgroup.Group.send`): whether it was sent.
Whole = Callable[[int], bool]
# Every process of the run ended at once, where the kernel can (the run's
# cgroup): what is left, as text; none when all went.
Exact = Callable[[], list[str]]


def stop(scan: Scan, signal_: Send, named: Callable[[int], str], passes: int = 20,
         settle: float = 1.0, budget: float = 30.0, quiet_for: float = 0.3,
         killed: set[tuple[int, Hashable]] | None = None, whole: Whole | None = None,
         exact: Exact | None = None) -> Ended:
    """End every process the run has (DESIGN-resource-limits.md §5): freeze
    each one `scan` finds, the moment it finds it, again and again until no
    scan finds a new one for `quiet_for` seconds and ten scans (a process can
    fork between a scan and its stop, and a scan can miss one that lives less
    than a scan takes), kill the frozen set, then scan in full for `settle`
    seconds; up to `passes` times. Each is keyed by pid
    and who it is (a pid comes back in under a second), and signalled only
    while it is still that one (`signal_`). `scan` says why, as a string,
    when it can't tell the run's processes: then nothing is ended by it.
    Never longer than about `budget` seconds: past it, what is frozen is
    killed and what still runs is listed, so a run can't hold hlyn forever.
    `killed`, if given, collects each process sent SIGKILL. `whole`, if
    given, freezes the command's process group before every scan, so a
    fork-and-exit chain in it, which a scan can't catch, is frozen where it
    is and found, and kills the group with the rest (HL-89). `exact`, where
    the run has a cgroup of its own, ends everything in it at once after
    each kill (`cgroup.Group.end`): what left the process group, faster than
    any scan, too (HL-116); the scans then check, as everywhere."""
    out = Ended()
    left: Sequence[tuple[int, Hashable]] = ()
    deadline = time.monotonic() + budget
    frozen: dict[tuple[int, Hashable], None] = {}

    def freeze(pid: int, who: Hashable) -> None:
        if (pid, who) not in frozen and signal_(pid, who, signal.SIGSTOP):
            frozen[(pid, who)] = None

    while out.passes < passes:
        out.passes += 1
        frozen.clear()

        quiet, since = 0, time.monotonic()
        while (quiet < 10 or time.monotonic() - since < quiet_for) and time.monotonic() < deadline:
            before = len(frozen)
            if whole is not None:
                whole(signal.SIGSTOP)  # each time: on macOS a member mid-fork can miss one
            found = scan(freeze)
            if isinstance(found, str):
                out.why = found
                return out
            for pid, who in found:
                freeze(pid, who)
            if len(frozen) > before or any(item not in frozen for item in found):
                quiet, since = 0, time.monotonic()
            else:
                quiet += 1
        for pid, who in frozen:
            if signal_(pid, who, signal.SIGKILL):
                out.ended += 1
                if killed is not None:
                    killed.add((pid, who))
        if whole is not None:
            whole(signal.SIGKILL)  # what is in the group and no scan found: frozen, so still there
        if exact is not None:
            out.exact = exact()
        end = time.monotonic() + settle
        left = []
        while time.monotonic() < end:  # the whole time: one empty scan can miss a chain
            found = scan(lambda pid, who: None)
            if isinstance(found, str):
                out.why = found
                return out
            left = list(found)
            if left:
                break
        if not left or time.monotonic() >= deadline:
            break
    out.left = [named(pid) for pid, _ in left]
    return out


GRACE = 2.0  # seconds a leftover has to save its work after SIGTERM (T40)
# macOS: scans after an empty one before nothing left is believed (HL-89). No
# miss was seen in 40 runs of a chain there (Linux's count missed 3 of 30), so
# this is not tuned to a measured rate: each look costs a clean run ~11 ms.
LOOKS = 2


def ask(scan: Scan, signal_: Send, named: Callable[[int], str], whole: Whole | None = None,
        exact: Exact | None = None) -> Ended:
    """Ask every process of the run to go (SIGTERM), each once, as a stop
    begins (T8): the command's children too, which may not hear it from
    the command, and (`whole`) its process group at once. `Ended.ended`
    counts those sent it by pid. `exact` is taken as `stop` takes it, and
    not used: asking ends nothing."""
    if whole is not None:
        whole(signal.SIGTERM)
    found = scan(lambda pid, who: None)
    if isinstance(found, str):
        return Ended(why=found)
    return Ended(ended=sum(1 for pid, who in found if signal_(pid, who, signal.SIGTERM)))


def end(scan: Scan, signal_: Send, named: Callable[[int], str], grace: float = GRACE,
        looks: int = 0, unsure: Callable[[], bool] | None = None, whole: Whole | None = None,
        exact: Exact | None = None) -> Ended:
    """End what the command left running when it ended (T36): SIGTERM to
    each, `grace` seconds to exit by itself (a daemon saving its work), then
    the stop procedure for whatever is left, forks made meanwhile included.
    `Ended.ended` counts every process that was sent a signal; `names` the
    first few found, for the report.

    A scan finding nothing is not trusted alone (HL-89): a fork-and-exit
    chain's one process is new every moment, and a scan can pass between
    its links. `looks` more scans are made; then `unsure`, a check of its
    own (Linux: an orphan the launcher has taken in, `adopted`), says
    whether one may still be there, and if so the stop procedure, whose
    scans go on until quiet, ends it. A run that left nothing pays only
    those looks.

    `whole`: the command's process group is first frozen, every member at
    once, so a chain in it holds still and the scans find it, named and
    counted; asked while frozen (each found, and the group), then let go to
    answer; and frozen and killed whole by the stop procedure (`stop`)."""
    held = whole is not None and whole(signal.SIGSTOP)
    try:
        found = scan(lambda pid, who: None)
        for _ in range(looks):
            if isinstance(found, str) or found:
                break
            found = scan(lambda pid, who: None)
        if isinstance(found, str):
            return Ended(why=found)
        if not found:
            if unsure is None or not unsure():
                return Ended()
            caught: set[tuple[int, Hashable]] = set()
            out = stop(scan, signal_, named, killed=caught, whole=whole, exact=exact)
            out.ended = len(caught)
            return out
        asked: set[tuple[int, Hashable]] = {(pid, who) for pid, who in found
                                            if signal_(pid, who, signal.SIGTERM)}
        if whole is not None:
            whole(signal.SIGTERM)
    finally:
        if held and whole is not None:
            whole(signal.SIGCONT)  # let go: to answer SIGTERM, or as it was, with nothing found
    names = [named(pid) for pid, _ in list(found)[:5]]
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        left = scan(lambda pid, who: None)
        if isinstance(left, str) or not left:
            break
        time.sleep(0.05)
    killed: set[tuple[int, Hashable]] = set()
    out = stop(scan, signal_, named, killed=killed, whole=whole, exact=exact)
    out.ended = len(asked | killed)
    out.names = names
    return out


def named(pid: int) -> str:
    """A survivor's name, and if it is stuck in the kernel (state D: waiting
    on a disk, NFS or FUSE, it can't die until that returns), that too."""
    got = stat(pid)
    name = names([(pid, 0)])
    said = f"{name[0] if name else '?'} (pid {pid})"
    return said + (", stuck in the kernel" if got is not None and got[1] == "D" else "")


def names(found: Iterable[tuple[int, int]], most: int = 5) -> list[str]:
    """The programs' names, for the record: the first `most`. A process
    names itself, so any bytes are kept as text."""
    said = []
    for pid, _ in list(found)[:most]:
        with contextlib.suppress(OSError), open(f"/proc/{pid}/comm", "rb") as fh:
            said.append(fh.read(64).strip().decode("utf-8", "backslashreplace")[:32])
    return said


def adopted(helpers: Helpers, skip: Held) -> bool:
    """Whether this process (the launcher, a subreaper) has a child that is
    not one of hlyn's helpers, alive or exited and not yet waited for. A
    process whose parent exits is made the launcher's child before that
    parent is a zombie, so while any process of the run lives, one of them,
    or a parent of one still exiting, is listed here: where a scan of the
    tree can pass between a chain's links, this can't (HL-89). Call `reap`
    first, or a child that exited long ago counts. `skip`: the launcher's
    own child (the command, or its gate), held unreaped (`pgroup.Child`)."""
    for kid in children(os.getpid()):
        if kid == skip:
            continue
        got = stat(kid)
        if got is None or not helpers.mine(kid, got[2], None):  # gone since listed: unsure, so yes
            return True
    return False


def reap(skip: Held) -> int:
    """Wait for this process's children that have exited, but `skip` (the
    gate or the command, whose status the launcher takes itself). How many.
    Each is waited for by its pid: nothing else's status is taken, and the
    launcher starts no child of its own after the fork (checked 2026-11-26)."""
    count = 0
    for kid in children(os.getpid()):
        got = stat(kid)
        if kid != skip and got is not None and got[1] == "Z":
            with contextlib.suppress(ChildProcessError):
                if os.waitpid(kid, os.WNOHANG)[0]:
                    count += 1
    return count
