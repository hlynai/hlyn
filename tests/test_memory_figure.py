# SPDX-License-Identifier: Apache-2.0
"""`memory.Use`: which figure it gives and what it calls it, on each platform,
with each process's numbers given (HL-17.52; mutation found the boundary and
the names unchecked). The cheap bound is the figure while it is at or under
the cap; past it, the dearer, truer one.
"""

from __future__ import annotations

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
