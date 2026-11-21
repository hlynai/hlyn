# SPDX-License-Identifier: Apache-2.0
"""Edges found by the review of 2026-11-18 (ares part 1, findings 16, 30, 34,
41): a home folder outside /Users, a probe whose confined test crashed, a
libSystem without `sandbox_init`, and port checks on the proxy's loop. Each
prints what it saw and has its allowed twin.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from hlyn import jail, proxy
from hlyn.core import mac
from hlyn.error import Unsupported


@pytest.mark.parametrize(("home", "added"), [("/Volumes/Data/k", True), ("/Users/k", False)])
def test_container_folders_are_refused_under_the_real_home(monkeypatch, home, added):
    """Finding 16: the Docker Desktop, Colima, OrbStack, Lima and Rancher
    folders were refused only under /Users. A home on another volume gets
    them too; one under /Users is already covered (the twin)."""
    import pwd

    monkeypatch.setenv("HOME", home)
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: type("E", (), {"pw_dir": home})())
    monkeypatch.setattr(mac.os.path, "realpath", lambda path: path)
    patterns = mac.refused()
    print(patterns[len(mac.REFUSED):])
    assert patterns[:len(mac.REFUSED)] == mac.REFUSED
    assert (r"^/Volumes/Data/k/\.(colima|orbstack|lima|rd)/" in patterns) is added
    assert (r"^/Volumes/Data/k/Library/Containers/com\.docker\.docker/" in patterns) is added


def test_a_probe_whose_confined_test_crashed_does_not_say_it_enforces(monkeypatch):
    """Finding 30: an unexpected error in the confined test was "not tried",
    and `hlyn probe` kept saying it enforces."""
    def crash(*args, **kwargs):
        raise RuntimeError("planted")

    monkeypatch.setattr(jail, "run", crash)
    tried = jail._tried({"enforce": True})
    print(tried)
    assert tried["ok"] is False and "RuntimeError: planted" in tried["why"]
    assert jail._tried({"enforce": False})["ok"] is None  # nothing to try: still "not tried"


def test_a_libsystem_without_sandbox_init_says_seatbelt_is_unavailable(monkeypatch):
    """Finding 34: `lib()` raised AttributeError, which `ready()` didn't
    catch. Now it is Unsupported, and `ready()` says False."""
    class Bare:
        def __init__(self, *args, **kwargs):
            pass

    monkeypatch.setattr(mac, "_lib", None)
    monkeypatch.setattr(mac.ctypes, "CDLL", Bare)
    monkeypatch.setattr(mac.sys, "platform", "darwin")
    with pytest.raises(Unsupported, match="no sandbox_init"):
        mac.lib()
    print("ready:", mac.ready())
    assert mac.ready() is False and mac._lib is None


def test_choosing_a_port_never_stops_the_proxys_loop(monkeypatch):
    """Finding 41: checking a port dials this machine's addresses with a 0.5 s
    timeout each, on the event loop, so every connection waited. It now runs
    beside the loop, which keeps ticking."""
    real = proxy.bind

    def slow(port, check):
        time.sleep(0.5)
        return real(port, check)

    monkeypatch.setattr(proxy, "bind", slow)

    async def scenario():
        served = proxy.Proxy(rules=(), mine=lambda: ())
        ticks = 0

        async def tick():
            nonlocal ticks
            while True:
                await asyncio.sleep(0.05)
                ticks += 1

        ticker = asyncio.ensure_future(tick())
        await served.listen(0, aside=True)
        ticker.cancel()
        await served.close()
        return ticks

    ticks = asyncio.run(scenario())
    print("loop ticks while choosing a port:", ticks)
    assert ticks >= 5
