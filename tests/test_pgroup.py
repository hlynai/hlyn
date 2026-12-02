# SPDX-License-Identifier: Apache-2.0
"""pgroup.py on real processes: the command's process group is signalled
whole only while it is surely the run's (HL-89).

Each test makes its own groups, from children of this test only; nothing
else is signalled. A member's death is seen by the pipe it holds closing.
"""

from __future__ import annotations

import contextlib
import errno
import os
import select
import signal
import sys
import time

import pytest
from conftest import peekable

from hlyn import pgroup, waitid


def group_of_two() -> tuple[int, int]:
    """A child leading a group of its own, with one member, its child, that
    holds a pipe's write end until it dies, and sleeps. The leader exits at
    once. Returns the leader (this test's child, unreaped) and the pipe's
    read end."""
    read, write = os.pipe()
    leader = os.fork()
    if leader == 0:
        os.setpgid(0, 0)
        if os.fork() == 0:
            os.close(read)
            time.sleep(30)
            os._exit(0)
        os._exit(0)
    os.close(write)
    with contextlib.suppress(OSError):
        os.setpgid(leader, leader)
    return leader, read


def dead(read: int, wait: float = 2.0) -> bool:
    """Whether the member holding `read`'s other end has died (EOF)."""
    if not select.select([read], [], [], wait)[0]:
        return False
    return os.read(read, 1) == b""


def exists(group: int) -> str:
    try:
        os.killpg(group, 0)
    except OSError as exc:
        return errno.errorcode[exc.errno]
    return "0"


# Where no waitid can be had the leader is reaped at its exit and its group
# isn't held (pgroup.HOLD), so nothing pins it there. macOS before Python
# 3.13 has the C library's (`hlyn.waitid`, HL-117). Asked of the system, not
# of `pgroup.HOLD` or `hlyn.waitid`: a plant there must meet these tests,
# not skip them.
held_only = pytest.mark.skipif(not peekable(), reason="no waitid on this system")


@held_only
def test_a_group_is_signalled_while_its_leader_is_held_and_not_once_it_is_reaped():
    """Held (exited, not reaped), the leader pins its group: SIGKILL to it
    ends the member. Reaped, with no other child of ours in it, the group is
    no longer surely the run's: nothing is sent, and the member lives."""
    leader, read = group_of_two()
    child = pgroup.Child(leader)
    time.sleep(0.2)
    seen = child.event()
    held = pgroup.Group(leader, child.held)
    sent = held.send(signal.SIGKILL)
    ended = dead(read)
    print(f"held: exit seen {seen!r}, group {exists(leader)} before, sent {sent}, member ended {ended}")
    assert seen == "exit" and sent and ended
    status, _ = child.reap()
    os.close(read)

    leader, read = group_of_two()
    child = pgroup.Child(leader)
    time.sleep(0.2)
    child.reap()
    later = pgroup.Group(leader, child.held)
    sent = later.send(signal.SIGKILL)
    ended = dead(read, 0.5)
    print(f"reaped: exit {os.waitstatus_to_exitcode(status)}, pinned {later.pinned()}, sent {sent}, "
          f"member ended {ended}")
    try:
        assert not sent and not ended
    finally:
        with contextlib.suppress(OSError):
            os.killpg(leader, signal.SIGKILL)  # the member, this test's own
        os.close(read)


def test_hlyns_own_group_is_never_signalled():
    """Not this process's group, held or not, nor 0 or 1 (every process it
    may signal). Asked in a child leading a group of its own, so its group
    is neither 0 nor 1 wherever the test runs (a container's pytest is pid
    1). The twin: a group a held child leads is."""
    asker = os.fork()
    if asker == 0:
        os.setpgid(0, 0)
        refused = [not pgroup.Group(number, lambda: True).send(0) for number in (os.getpgrp(), 0, 1)]
        os._exit(sum(1 << n for n, ok in enumerate(refused) if ok))
    _, status = os.waitpid(asker, 0)
    refused = os.waitstatus_to_exitcode(status)
    leader, read = group_of_two()
    child = pgroup.Child(leader)
    try:
        twin = pgroup.Group(leader, child.held).send(0)
        print(f"refused (its own, 0, 1): {[bool(refused >> n & 1) for n in range(3)]}; a held child's {twin}")
        assert refused == 0b111 and twin
    finally:
        os.killpg(leader, signal.SIGKILL)
        child.reap()
        os.close(read)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux's own pin: a child of the launcher in the group")
def test_on_linux_a_child_still_in_the_group_pins_it():
    """The leader reaped, a child of this process still in its group (as
    an orphan of the run is the launcher's): the group is pinned, and a
    signal to it ends that child. The twin: that child gone too, it isn't."""
    leader = os.fork()
    if leader == 0:
        os.setpgid(0, 0)
        time.sleep(0.5)
        os._exit(0)
    os.setpgid(leader, leader)
    member = os.fork()
    if member == 0:
        time.sleep(30)
        os._exit(0)
    os.setpgid(member, leader)
    os.waitpid(leader, 0)
    group = pgroup.Group(leader, lambda: False)
    pinned, sent = group.pinned(), group.send(signal.SIGKILL)
    _, status = os.waitpid(member, 0)
    print(f"member in the group: pinned {pinned}, sent {sent}, member {os.waitstatus_to_exitcode(status)}; "
          f"gone: pinned {group.pinned()}")
    assert pinned and sent and os.waitstatus_to_exitcode(status) == -signal.SIGKILL
    assert not group.pinned()


@held_only
def test_a_stop_is_a_stop_and_an_exit_is_seen_without_reaping_it():
    """A stopped child is a stop (macOS's waitid answers one asked only for
    exits: not an exit), then a resume; its exit is seen and its group stays
    while it is held; reaping gives its status."""
    kid = os.fork()
    if kid == 0:
        os.setpgid(0, 0)
        os.kill(os.getpid(), signal.SIGSTOP)
        time.sleep(0.3)  # resumed: long enough for the resume to be seen before the exit
        os._exit(7)
    with contextlib.suppress(OSError):
        os.setpgid(kid, kid)
    child = pgroup.Child(kid)
    end = time.monotonic() + 5
    events = []
    while len(events) < 3 and time.monotonic() < end:
        got = child.event(continued=True)
        if got is not None:
            events.append(got)
            if got == "stop":
                os.kill(kid, signal.SIGCONT)
        time.sleep(0.01)
    group = exists(kid)
    status, used = child.reap()
    print(f"events {events}; group while held {group}, after reaping {exists(kid)}; "
          f"exit {os.waitstatus_to_exitcode(status)}, cpu {used.ru_utime:.3f} s")
    assert events == ["stop", "continue", "exit"]
    assert group in ("0", "EPERM") and exists(kid) == "ESRCH" and os.waitstatus_to_exitcode(status) == 7


def test_led_is_a_group_its_number_leads_and_none_other():
    """A child leading a group of its own gives one; this process (which
    doesn't lead the test's group) and a gone process give none."""
    leader, read = group_of_two()
    child = pgroup.Child(leader)
    try:
        mine = os.getpid() if os.getpgrp() != os.getpid() else None
        found = [len(pgroup.led(leader, child.held)), len(pgroup.led(mine, child.held)) if mine else 0]
        print(f"led: the child's {found[0]}, this process's {found[1]}")
        assert found == [1, 0]
    finally:
        os.killpg(leader, signal.SIGKILL)
        child.reap()
        os.close(read)
    print(f"gone: {pgroup.led(leader, child.held)}")
    assert pgroup.led(leader, child.held) == []


def test_live_is_a_member_that_runs_never_the_held_leader():
    """HL-113: the report names the command's group only while any of it
    runs. The held leader, a zombie, doesn't count (Linux answers 0 for a
    zombie, macOS EPERM); a member does: on Linux a child of this process
    (as an orphan of the run is the launcher's), on macOS any it can signal.
    The twins: that member gone, it is no longer live; the group no longer
    pinned, it is never live."""
    leader = os.fork()
    if leader == 0:
        os.setpgid(0, 0)
        os._exit(0)
    with contextlib.suppress(OSError):
        os.setpgid(leader, leader)
    member = os.fork()
    if member == 0:
        time.sleep(30)
        os._exit(0)
    os.setpgid(member, leader)
    time.sleep(0.2)  # the leader has exited: a zombie, held
    held = [True]
    group = pgroup.Group(leader, lambda: held[0])
    try:
        running = group.live()
        os.kill(member, signal.SIGKILL)
        os.waitpid(member, 0)
        zombie_only = group.live()
    finally:
        with contextlib.suppress(OSError):
            os.kill(member, signal.SIGKILL)
        with contextlib.suppress(ChildProcessError):
            os.waitpid(member, 0)
    os.waitpid(leader, 0)
    held[0] = False
    reaped = group.live()
    print(f"a member runs: {running}; only the held leader: {zombie_only}; reaped, no member: {reaped}")
    assert (running, zombie_only, reaped) == (True, False, False)


def test_the_keep_running_count_never_reaps_the_held_child(monkeypatch):
    """hlyn's --keep-running count reaps exited orphans while it looks again
    (HL-89); the launcher's own child, held unreaped, is left to it: reaped
    there, the run's last wait failed with ECHILD (`hlyn` exited 1 with a
    traceback, 1 of 4 runs on the root bed, 2026-12-01)."""
    from hlyn import cli, tree

    asked: list[tuple[str, int]] = []
    monkeypatch.setattr(tree, "members", lambda root, helpers: [])
    monkeypatch.setattr(tree, "reap", lambda skip: asked.append(("reap", skip)) or 0)
    monkeypatch.setattr(tree, "adopted", lambda helpers, skip=0: asked.append(("adopted", skip)) or True)
    cli._count(None, tree.Helpers(), None, None, None, None, kept=True, held=tree.Held(4242))
    print(asked[:4], len(asked))
    assert asked and all(skip == 4242 for _, skip in asked)


@held_only
@pytest.mark.parametrize("exited", [True, False], ids=["exited-between", "no-exit-to-see"])
def test_an_exit_between_the_two_looks_is_an_exit(monkeypatch, exited):
    """`event` looks for an exit (kept), then for a stop (taken). Exited in
    between, the child is a zombie, and Linux answers a wait for stops only
    with ECHILD: hlyn exited 1 with that traceback, 1 run in 300 on the root
    bed. It is an exit. The twin: ECHILD with no exit to see is raised."""
    # waitid_result: pid, uid, signo, status, code
    gone = waitid.Result(4242, os.getuid(), signal.SIGCHLD, 0, os.CLD_EXITED)
    looks: list[int] = []

    def fake(idtype, pid, options):
        looks.append(options)
        if options & os.WSTOPPED:
            raise ChildProcessError(errno.ECHILD, "No child processes")
        return gone if exited and len(looks) > 1 else None

    monkeypatch.setattr(pgroup.waitid, "child", lambda pid, options: fake(os.P_PID, pid, options))
    try:
        got = pgroup.Child(4242).event()
    except ChildProcessError as exc:
        got = f"raised {exc.errno}"
    print(f"{got} after {len(looks)} looks")
    assert got == ("exit" if exited else f"raised {errno.ECHILD}") and len(looks) == 3


@pytest.mark.parametrize(("pinned", "live", "groups", "want"), [
    (True, False, {21: 900, 22: 900, 23: 900}, {"pids": [], "group": 900}),
    (True, True, {21: 900, 31: 31}, {"pids": [31], "group": 900}),
    (True, False, {31: 31}, {"pids": [31]}),
    (False, False, {21: 900, 31: 31}, {"pids": [21, 31]})],
    ids=["found-in-it-none-seen-running", "running-and-one-outside", "none-in-it", "not-pinned"])
def test_the_kept_line_names_the_group_while_a_member_found_is_in_it(monkeypatch, pinned, live, groups, want):
    """HL-113, the systemd bed (2 runs in ~93): every pid the count found
    was in the command's pinned group, exiting, while `live` saw no running
    child of hlyn in it in 50 looks (the running link was below them); the
    line named those pids alone, and `kill -KILL` of them left the chain
    running. A member found in the pinned group names the group. The twins:
    none found in it and none seen running, or the group not pinned (it may
    be another's): pids only."""
    from hlyn import cli

    group = pgroup.Group(900, lambda: pinned)
    monkeypatch.setattr(group, "pinned", lambda: pinned)
    monkeypatch.setattr(group, "live", lambda: pinned and live)
    monkeypatch.setattr(cli.os, "getpgid", lambda pid: groups[pid])
    got = cli._stoppable(list(groups), group)
    print(got)
    assert got == want
