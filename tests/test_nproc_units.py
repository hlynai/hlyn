# SPDX-License-Identifier: Apache-2.0
"""nproc's answers as units, on any machine (HL-17.52: the survivors of its
mutation sweep on the systemd bed). `possible` forks a throwaway process to
try; here that try is made to fail, or to say a count, so each answer and its
words are checked without a namespace. The real tries are in test_nproc.py.
"""

from __future__ import annotations

import builtins
import os
import time

import pytest

from hlyn import nproc


def no_child_left() -> bool:
    """This process has no child, reaped or not, after the call."""
    time.sleep(0.2)  # long enough for an exiting child to be a zombie
    try:
        os.waitpid(-1, os.WNOHANG)
    except ChildProcessError:
        return True
    return False


def test_root_is_refused_before_trying(monkeypatch):
    monkeypatch.setattr(nproc.os, "geteuid", lambda: 0)
    monkeypatch.setattr(nproc, "_try", lambda: pytest.fail("root is refused before any try"))
    got = nproc.possible()
    print(got)
    assert got == "hlyn runs as root, which the kernel holds to no process count"


@pytest.mark.parametrize(("tried", "want"), [
    (lambda: nproc.TRIED - 1, None),
    (lambda: nproc.TRIED, f"the kernel doesn't count per user namespace ({nproc.TRIED} allowed {nproc.TRIED} "
                          f"forks, not {nproc.TRIED - 1})"),
    (lambda: (_ for _ in ()).throw(OSError(1, "Operation not permitted")),
     "no user namespace of the run's own here ([Errno 1] Operation not permitted)")],
    ids=["counted", "not-counted", "no-namespace"])
def test_the_try_s_answer_is_said_exactly_and_leaves_no_child(monkeypatch, tried, want):
    """What the throwaway process found, as possible() says it: None where the
    kernel allowed TRIED - 1 forks under a cap of TRIED, else why not, the
    error's own words included. The throwaway is reaped, quickly (a child
    that went the parent's way waited out its 5 s sleep)."""
    monkeypatch.setattr(nproc.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(nproc, "_try", tried)
    began = time.monotonic()
    got = nproc.possible()
    took = time.monotonic() - began
    print(f"{got!r} in {took:.3f} s")
    assert got == want
    # timed: a child that went the parent's way waits out its 5 s sleep
    assert took < 2.0
    assert no_child_left()


@pytest.mark.parametrize(("text", "own"), [
    ("         0          0 4294967295\n", False), ("      1000       1000          1\n", True),
    (None, False)],
    ids=["the-machines", "a-namespaces", "unreadable"])
def test_own_namespace_is_told_from_uid_map(monkeypatch, tmp_path, text, own):
    """A uid_map that can't be read is not the run's own namespace: the cap is
    then refused, never set where it would meet every process of the user."""
    real = builtins.open
    path = tmp_path / "uid_map"
    if text is not None:
        path.write_text(text, encoding="ascii")
    monkeypatch.setattr(builtins, "open", lambda name, *a, **k: real(
        path if name == "/proc/self/uid_map" else tmp_path / "nothing", *a, **k))
    got = nproc.own()
    print(f"{text!r}: own {got}")
    assert got is own


class _Exited(Exception):
    """os._exit, stood in: the child's side ends here instead."""


def test_a_try_s_child_only_sleeps_and_exits(monkeypatch):
    """On the child's side of the fork (0), it sleeps and exits and forks
    nothing more: a child that went on forking raced the try for the count,
    and only its parent's kill, usually first, kept the answer right (mutant
    57 of the systemd bed's sweep, 2026-11-29)."""
    calls: list = []
    monkeypatch.setattr(nproc.os, "fork", lambda: calls.append("fork") or 0)
    monkeypatch.setattr(nproc.time, "sleep", lambda seconds: calls.append("sleep"))
    monkeypatch.setattr(nproc.os, "_exit", lambda code: (_ for _ in ()).throw(_Exited(code)))
    with pytest.raises(_Exited):
        nproc._forks()
    print(calls)
    assert calls == ["fork", "sleep"]


def test_a_try_counts_its_forks_and_ends_and_reaps_each(monkeypatch):
    """The parent's side: two forks allowed, the third refused: 2, and both
    children ended and reaped before the answer."""
    pids = iter([101, 102])

    def fork():
        try:
            return next(pids)
        except StopIteration:
            raise OSError(11, "Resource temporarily unavailable") from None

    done: list = []
    monkeypatch.setattr(nproc.os, "fork", fork)
    # The child's side taken here would end pytest itself (os._exit): made to fail instead.
    monkeypatch.setattr(nproc.time, "sleep", lambda seconds: pytest.fail("the parent took the child's side"))
    monkeypatch.setattr(nproc.os, "_exit", lambda code: pytest.fail("the parent took the child's side"))
    monkeypatch.setattr(nproc.os, "kill", lambda pid, number: done.append(("kill", pid)))
    monkeypatch.setattr(nproc.os, "waitpid", lambda pid, flags: done.append(("reap", pid)) or (pid, 0))
    got = nproc._forks()
    print(got, done)
    assert got == 2 and done == [("kill", 101), ("reap", 101), ("kill", 102), ("reap", 102)]
