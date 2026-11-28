# SPDX-License-Identifier: Apache-2.0
"""The canary signals only the run's processes, asked again at the signal
(2026-11-28: one mutated condition in `sweep` killed every process of the
user, GitHub's runner agent among them). Units on any machine: os.kill and
the process table are stood in for, so nothing real is ever signalled."""

from __future__ import annotations

import os

import pytest

from hlyn import canary

WHO = canary.Ident(os.getuid(), 1, 2, "sleep")


class Kernel:
    """libSystem's sandbox_check: confined (1) for the pids given, else 0."""

    def __init__(self, confined: set[int]) -> None:
        self.confined = confined

    def sandbox_check(self, pid, operation, kind, *rest):
        return 1 if pid in self.confined else 0


@pytest.fixture
def signals(monkeypatch) -> list[tuple[int, int]]:
    """os.kill recorded, never made; every pid still who it was; the run's
    pids confined (111, 4242, 11), the user's others not."""
    sent: list[tuple[int, int]] = []
    monkeypatch.setattr(canary.os, "kill", lambda pid, number: sent.append((pid, number)))
    monkeypatch.setattr(canary, "same", lambda pid, was, api=None: True)
    monkeypatch.setattr(canary, "_api", lambda: Kernel({111, 4242, 11}))
    return sent


def test_a_process_the_canary_no_longer_tells_is_never_signalled(signals):
    got = canary.send(4242, WHO, 9, member=lambda pid: False)
    print(got, signals)
    assert got is False and signals == []


def test_a_process_it_tells_is_signalled(signals):
    """The twin: still the run's at the signal, so sent."""
    assert canary.send(4242, WHO, 9, member=lambda pid: True) is True and signals == [(4242, 9)]


def test_the_runs_stop_asks_its_canary_at_each_signal(signals, monkeypatch, tmp_path):
    asked: list[int] = []
    monkeypatch.setattr(canary.Canary, "member", lambda self, pid, api=None: asked.append(pid) or pid == 11)
    run = canary.Canary(str(tmp_path))
    assert run.send(11, WHO, 15) is True and run.send(22, WHO, 15) is False
    assert asked == [11, 22] and signals == [(11, 15)]
    assert run.send(33, "not an Ident", 15) is False and asked == [11, 22]


def test_sweep_kills_only_what_its_canary_still_tells_at_the_kill(signals, monkeypatch, tmp_path):
    """A run killed outright, its folder ownerless and stale: of the two
    processes chosen as its (told by the canary when looked for), the one
    the canary no longer tells at the kill is left alone."""
    base = tmp_path / "places"
    folder = base / "0a1b2c3d-run"
    folder.mkdir(parents=True)
    for name in ("canary", "twin"):
        (folder / name).write_text("")
    os.utime(folder, (0, 0))  # older than STALE
    monkeypatch.setattr(canary, "PLACES", ("x",))
    monkeypatch.setattr(canary, "_place", lambda name: str(base))
    monkeypatch.setattr(canary, "pids", lambda lib=None: [111, 222, os.getpid()])
    monkeypatch.setattr(canary, "ident", lambda pid, lib=None: canary.Ident(os.getuid(), pid, pid, f"p{pid}"))
    looks: dict[int, int] = {}

    def member(self, pid, api=None):
        looks[pid] = looks.get(pid, 0) + 1
        return pid == 111 or (pid == 222 and looks[pid] == 1)  # 222: the run's when chosen, not at the kill

    monkeypatch.setattr(canary.Canary, "member", member)
    got = canary.sweep(api=Kernel({111, 222}))
    print(got, signals, looks)
    assert signals == [(111, 9)] and looks == {111: 2, 222: 2}
    assert got == ["cleaned up after 1 run killed outright, ending 1 program left frozen: p111 (pid 111)"]
    assert not folder.exists()


def test_sweep_never_kills_a_process_its_canary_never_tells(signals, monkeypatch, tmp_path):
    """Two of the user's processes, one the run's (111), one not (222, say the
    user's terminal): only 111 is killed. With the choosing broken (any of
    the user's processes taken), the check at the kill still spares 222."""
    base = tmp_path / "places"
    folder = base / "0a1b2c3d-run"
    folder.mkdir(parents=True)
    for name in ("canary", "twin"):
        (folder / name).write_text("")
    os.utime(folder, (0, 0))
    monkeypatch.setattr(canary, "PLACES", ("x",))
    monkeypatch.setattr(canary, "_place", lambda name: str(base))
    monkeypatch.setattr(canary, "pids", lambda lib=None: [111, 222])
    monkeypatch.setattr(canary, "ident", lambda pid, lib=None: canary.Ident(os.getuid(), pid, pid, f"p{pid}"))
    monkeypatch.setattr(canary.Canary, "member", lambda self, pid, api=None: pid == 111)
    canary.sweep(api=Kernel({111}))
    print(signals)
    assert signals == [(111, 9)]


def test_an_unconfined_process_is_never_signalled_even_if_told(signals):
    """The third check, on its own: a process the canary would tell (its own
    check broken, say) but that isn't confined at all is not signalled; the
    twin, confined, is."""
    assert canary.send(5555, WHO, 9, member=lambda pid: True) is False and signals == []
    assert canary.send(4242, WHO, 9, member=lambda pid: True) is True and signals == [(4242, 9)]
