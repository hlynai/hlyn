# SPDX-License-Identifier: Apache-2.0
"""A small disk of the test's own, to fill to the byte.

A tmpfs on Linux (needs root), a disk image on macOS (no admin needed): a
real file system that really answers ENOSPC, where a limit on the process or
a mocked write would not (they fail differently, and only where planted).
Nothing else is on it, and it is detached on the way out.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import subprocess
import sys
import time
from collections.abc import Iterator

import pytest

BLOCK = 4096  # both file systems hand out space in these

# Each command takes a second or two. One once sat for 7 h 38 min in a full
# run overnight, then went on and passed (cause not found: FINDINGS); a stuck
# one fails in this time, named, instead of holding the suite.
WAIT = 60

# `hdiutil create` failing "Resource busy" on GitHub's macOS runner, 3 times in
# a week (HL-114), never here in 120 tries: XProtect's behaviour service holds
# a new image a moment (actions/runner-images#7522, the maintainers' reading;
# create-dmg and others try again). It is tried again this often, a second
# apart; any other failure fails at once.
TRIES = 5


def _run(command: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    """Run one hdiutil or mount step, bounded; a failure says the tool's own
    words (it said only the exit status once, hdiutil create on GitHub's
    macOS runner, 2026-11-29, and nothing showed why)."""
    try:
        done = subprocess.run(command, check=False, capture_output=True, text=True, timeout=WAIT)
    except subprocess.TimeoutExpired:
        pytest.fail(f"{' '.join(command[:2])} did not finish in {WAIT} s")
    if check and done.returncode != 0:
        pytest.fail(f"{' '.join(command[:2])} exited {done.returncode}: "
                    f"{(done.stderr or done.stdout).strip()[-500:] or '(said nothing)'}")
    return done


def _create(image: str) -> None:
    """`hdiutil create` the small image, tried again while it says only that
    the image is busy (the partial file removed first)."""
    command = ["hdiutil", "create", "-size", "2m", "-fs", "HFS+", "-volname", "hlyn-test", "-o", image]
    said = []
    for _ in range(TRIES):
        done = _run(command, check=False)
        if done.returncode == 0:
            return
        words = (done.stderr or done.stdout).strip()
        said.append(words[-200:] or "(said nothing)")
        if "Resource busy" not in words:
            break
        with contextlib.suppress(FileNotFoundError):
            os.unlink(image)
        time.sleep(1)
    pytest.fail(f"hdiutil create failed {len(said)} times: {said}")


class Disk:
    def __init__(self, path: str) -> None:
        self.path = path
        self.ballast = os.path.join(path, "ballast")

    def record(self, room: int, name: str = "r.jsonl") -> str:
        """A log file, with one record in it, to which `room` more bytes can
        be written and not one more: its size leaves `room` bytes of its last
        block, and everything else is taken."""
        log = os.path.join(self.path, name)
        row = json.dumps({"kind": "earlier", "pad": ""})
        with open(log, "x", encoding="ascii") as fh:
            # A block to itself first, so what is left of the next can be any length.
            size = BLOCK * 2 - room % BLOCK
            fh.write(row[:-2] + "x" * (size - len(row) - 1) + row[-2:] + "\n")
        os.chmod(log, 0o600)
        # The whole blocks of `room` are held while the rest is taken, then given back.
        spare = os.path.join(self.path, "spare")
        with open(spare, "wb") as fh:
            fh.write(b"x" * BLOCK * (room // BLOCK))
        self.fill()
        os.unlink(spare)
        return log

    def fill(self) -> None:
        fd = os.open(self.ballast, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
        try:
            for size in (BLOCK * 16, BLOCK, 1):
                while True:
                    try:
                        os.write(fd, b"x" * size)
                    except OSError as exc:
                        if exc.errno != errno.ENOSPC:
                            raise
                        break
        finally:
            os.close(fd)

    def free(self) -> None:
        os.unlink(self.ballast)


@contextlib.contextmanager
def disk(folder: str) -> Iterator[Disk]:
    """A new small disk mounted on a folder made in `folder`."""
    at = os.path.join(folder, "disk")
    os.mkdir(at)
    if sys.platform == "darwin":
        image = os.path.join(folder, "disk.dmg")
        _create(image)
        got = _run(["hdiutil", "attach", "-nobrowse", "-noautoopen", "-owners", "on",
                    "-mountpoint", at, image])
        device = got.stdout.split()[0]
        # The device, not the mount point: that leaves the disk attached (FINDINGS, sparse image).
        end = ["hdiutil", "detach", "-force", device]
    else:
        got = _run(["mount", "-t", "tmpfs", "-o", "size=256k", "tmpfs", at], check=False)
        if got.returncode:
            pytest.skip(f"can't mount a small disk here: {got.stderr.strip()}")
        end = ["umount", "-l", at]
    try:
        yield Disk(at)
    finally:
        # A disk image still busy a moment after the run (hdiutil exit 16, seen
        # once on GitHub's macOS runner) is tried again; still busy after 5 s,
        # the failure names what holds it.
        for _ in range(10):
            if _run(end, check=False).returncode == 0:
                break
            time.sleep(0.5)
        else:
            held = subprocess.run(["lsof", "+D", at], capture_output=True, text=True, check=False).stdout
            raise AssertionError(f"{' '.join(end)} still failed after 5 s; open there:\n{held}")
