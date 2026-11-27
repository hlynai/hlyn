# SPDX-License-Identifier: Apache-2.0
"""Linux: --memory in the run's own cgroup (HL-17.31, DESIGN-resource-limits.md
P4).

Three of `run/`'s files, written before the command joins it:
- `memory.swap.max` 0 first: without it a run fits under `memory.max` by
  swapping (FINDINGS "Trap: swap": 32M cap, 100 MB allocated, exit 0);
- `memory.oom.group` 1: when the kernel kills for the cap, it kills every
  process of the run together, not the largest alone, so nothing is left
  half-working;
- `memory.max`: the cap.

hlyn is outside `run/` (`hlyn/`, T4), so it lives to say what happened:
after the run, `memory.events` says whether the kernel killed for the cap,
and `memory.peak` how much the run held at most (the whole tree).
"""

from __future__ import annotations

from typing import Any


def swapping() -> bool:
    """Whether the machine has swap in use (a device or file listed in
    /proc/swaps); unreadable is taken as yes."""
    try:
        with open("/proc/swaps", encoding="ascii") as fh:
            return len(fh.read().splitlines()) > 1
    except OSError:
        return True


def set_cap(group: Any, size: int) -> str | None:
    """Write the cap on `run/`: swap off, the whole run killed together, then
    the cap. Why it can't hold, or None. Swap that can't be turned off is
    refused only where there is swap to fit into."""
    try:
        group.limit("memory.swap.max", "0")
    except OSError as exc:
        if swapping():
            return (f"swap couldn't be turned off for the run ({exc.strerror or exc}), and it could stay "
                    f"under the cap by swapping")
    try:
        group.limit("memory.oom.group", "1")
        group.limit("memory.max", str(size))
    except OSError as exc:
        return f"the cap couldn't be written in {group.run}: {exc.strerror or exc}"
    return None


def ended(group: Any) -> tuple[bool, int | None]:
    """After the run: whether the kernel killed it for the cap
    (`memory.events` oom_kill or oom_group_kill), and the most it held at
    once (`memory.peak`, None if unreadable)."""
    events = {}
    for line in group.read("memory.events").splitlines():
        words = line.split()
        if len(words) == 2 and words[1].isdigit():
            events[words[0]] = int(words[1])
    killed = events.get("oom_kill", 0) > 0 or events.get("oom_group_kill", 0) > 0
    peak = group.read("memory.peak").strip()
    return killed, int(peak) if peak.isdigit() else None
