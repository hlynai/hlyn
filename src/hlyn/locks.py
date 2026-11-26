# SPDX-License-Identifier: Apache-2.0
"""After hlyn stops a run: the lock files it may have left behind (T8).

A program stopped in the middle of a git command leaves `.git/index.lock`,
and every git command in that repository then fails ("Another git process
seems to be running") until someone removes it. hlyn names each lock newer
than the run in the folders the run could write, with the line that removes
it. It removes nothing itself: a git command of the user's own may be the
one holding it.

Bounded: each write-granted folder and its direct subfolders (a monorepo's
projects), never a walk of the whole tree.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Iterable

NAMES = ("index.lock", "HEAD.lock", "config.lock", "packed-refs.lock", "shallow.lock", "ORIG_HEAD.lock")
MOST = 200  # subfolders looked into per granted folder


def left(folders: Iterable[str], since: float) -> list[str]:
    """Lock files changed at or after `since` (seconds since the epoch) in
    the git repositories at or just under `folders`."""
    found: list[str] = []
    for folder in folders:
        places = [folder]
        with contextlib.suppress(OSError), os.scandir(folder) as entries:
            for n, entry in enumerate(entries):
                if n >= MOST:
                    break
                if entry.is_dir(follow_symlinks=False) and entry.name != ".git":
                    places.append(entry.path)
        for place in places:
            for name in NAMES:
                path = os.path.join(place, ".git", name)
                with contextlib.suppress(OSError):
                    if os.stat(path).st_mtime >= since and path not in found:
                        found.append(path)
    return found


def rows(found: list[str]) -> list[str]:
    """The report's rows for what `left` found."""
    if not found:
        return []
    out = [f"hlyn: the stop left {'a git lock' if len(found) == 1 else f'{len(found)} git locks'}: "
           + ", ".join(found[:3]) + ("" if len(found) <= 3 else f" and {len(found) - 3} more") + "."]
    out.append(f"      If no git command is running there, remove {'it' if len(found) == 1 else 'them'}: "
               f"rm {' '.join(found[:3])}")
    return out
