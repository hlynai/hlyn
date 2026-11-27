# SPDX-License-Identifier: Apache-2.0
"""--scratch SIZE: the agent's scratch folder, capped by the kernel
(HL-17.39, DESIGN-resource-limits.md P8).

Every run already gives the agent a private folder (the policy's `tmp`),
where hlyn itself writes before the command starts: the agent's list of
refusals (`report.Blocked`) and certificate copies. So the cap isn't laid
over that folder (a tmpfs mounted on it inside the run's namespace would
hide those files); it is a sub-folder of it, `scratch`, empty, on which the
run's own mount namespace (`procns`) mounts a tmpfs of `size=` SIZE and
`nr_inodes=` one per 4 KB page: a write past either fails with ENOSPC. The
command's TMPDIR points there; the `tmp` grant covers it. The cap is on
TMPDIR, not on the agent's other writes in `tmp`, and it counts as memory
(tmpfs pages are RAM or swap): both said in the limits row.

Refused where the run can't have a mount namespace of its own (Docker's
stock profile, Ubuntu's AppArmor rule), with --keep-running (the namespace
ends with the command), and where the policy gives no `tmp` folder; never
given an uncapped folder instead. macOS is HL-17.40.
"""

from __future__ import annotations

import contextlib
import os
import sys
import tempfile
from dataclasses import replace
from typing import Any

from .error import Invalid

PAGE = 4096  # bytes a file costs at least: the file cap is SIZE / PAGE


def prepare(plan: Any, chosen: Any, own: bool) -> tuple[Any, Any, bool, str | None]:
    """The policy, limits and `own` set up for --scratch, and the folder
    made for it (None without the flag). Refused where it can't hold."""
    if sys.platform == "linux":  # every run starts here: one without the flag mounts none, whatever
        # an earlier run in this process set (found 2026-11-28)
        from . import procns

        procns.scratch = None
    if chosen.scratch is None:
        return plan, chosen, own, None
    if sys.platform != "linux":
        raise Invalid("--scratch isn't available on macOS yet.\n      Run without --scratch")
    if plan.tmp is False:
        raise Invalid("--scratch is capped inside the agent's own scratch folder, and this policy turns "
                      "that off (tmp=False).\n      Run without --scratch, or with tmp on")
    if chosen.keep_running:
        raise Invalid("--scratch is mounted in the run's own namespace, which ends with the command: "
                      "programs kept running would lose it.\n      Run without --keep-running")
    from . import procns

    if not procns.possible():
        raise Invalid("--scratch needs a mount namespace of the run's own, and this machine can't give "
                      "one.\n      (Docker's stock profile and Ubuntu's AppArmor rule refuse them to "
                      "ordinary users.)\n      Run without --scratch")
    if plan.tmp is True:
        plan = plan.with_(tmp=tempfile.mkdtemp(prefix="hlyn-"))
    folder = os.path.join(str(plan.tmp), "scratch")
    os.mkdir(folder, 0o700)
    procns.scratch = (folder, chosen.scratch, max(1, chosen.scratch // PAGE))
    return plan, replace(chosen, scratch_at=folder), True, folder


def remove(folder: str | None) -> None:
    """Remove the folder after the run (empty outside the namespace)."""
    if folder is not None:
        with contextlib.suppress(OSError):
            os.rmdir(folder)
