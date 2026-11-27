# SPDX-License-Identifier: Apache-2.0
"""--disk-floor SIZE: the run stopped before free space on a filesystem it
writes to falls below SIZE; a filesystem that doesn't answer is said and
left out, never waited on (HL-17.38, T15).

The exact floor on a 300 MB tmpfs needs root to mount it (tools/linuxtest.sh);
the real disk, with a floor just under what is free, runs everywhere and
writes at most 400 MB. The hung filesystem is simulated (a statvfs that
sleeps): no FUSE or NFS mount on these test beds.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
import time

import pytest
from conftest import SRC, enforces

from hlyn import disk

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")

WRITER = textwrap.dedent("""
    import sys
    path, total = sys.argv[1], int(sys.argv[2]) << 20
    block, done = b"\\1" * (4 << 20), 0
    with open(path, "wb") as fh:
        while done < total:
            fh.write(block)
            done += len(block)
    print("wrote", done >> 20, "MB", flush=True)
""")
MARGIN = 16 << 20  # below the floor once stopped: measured 4-8 MB at 3.8 GB/s (tmpfs), 14 MB (APFS)


def free(path: str) -> int:
    got = os.statvfs(path)
    return got.f_bavail * got.f_frsize


def write(folder: str, mb: int, floor: int, log=None) -> tuple[subprocess.CompletedProcess, int]:
    """The run, and what was free once it ended."""
    target = os.path.join(folder, "filler")
    argv = [sys.executable, "-m", "hlyn.cli", "run", *(["--log", str(log)] if log else ["--no-log"]),
            "--write", folder, "--disk-floor", f"{floor >> 20}MB", "--",
            sys.executable, "-c", WRITER, target, str(mb)]
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False,
                              env={**os.environ, "PYTHONPATH": SRC})
        after = free(folder)
    finally:
        if os.path.exists(target):
            os.unlink(target)
    print(f"{mb} MB under --disk-floor {floor >> 20}MB: exit {done.returncode}; printed {done.stdout!r}; "
          f"{after / (1 << 20):.1f} MB free after; said {done.stderr[:200]!r}")
    return done, after


@pytest.fixture
def small():
    """A 300 MB tmpfs, mounted for the test (root, Linux)."""
    if sys.platform != "linux" or os.geteuid() != 0:
        pytest.skip("mounting a tmpfs needs root on Linux (tools/linuxtest.sh)")
    where = "/mnt/hlyn-floor-test"
    os.makedirs(where, exist_ok=True)
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=300m", "tmpfs", where], check=True)
    try:
        yield where
    finally:
        subprocess.run(["umount", where], check=False)


def test_a_fast_writer_is_stopped_at_the_floor(small, tmp_path):
    """260 MB at ~3.8 GB/s into 300 MB under a 100 MB floor: stopped at once
    (exit 124), within MARGIN below the floor, and recorded."""
    done, after = write(small, 260, 100 << 20, tmp_path / "run.jsonl")
    rows = [json.loads(line) for line in (tmp_path / "run.jsonl").read_text().splitlines()]
    stopped = [r for r in rows if r["kind"] == "stopped"]
    assert done.returncode == 124 and done.stdout == ""
    assert (100 << 20) - MARGIN <= after < 100 << 20
    assert len(stopped) == 1 and (stopped[0]["limit"], stopped[0]["value"]) == ("disk-floor", "100MB")
    assert done.stderr.startswith("hlyn: ✗ stopped: ") and f"on the filesystem of {small}, below " \
        "--disk-floor 100MB.\n      Make room there, or lower it with --disk-floor\n" in done.stderr


def test_a_writer_that_leaves_the_floor_finishes(small):
    """The allowed twin: 150 MB into the same 300 MB leaves 150 MB: done."""
    done, _ = write(small, 150, 100 << 20)
    assert done.returncode == 0 and done.stdout == "wrote 152 MB\n"


def test_on_the_real_disk_a_floor_just_under_what_is_free_stops_the_writer(tmp_path):
    """A floor 150 MB under what is free, a 400 MB writer: stopped before it
    is done. The twin: 40 MB under the same floor finishes."""
    room = tmp_path / "room"
    room.mkdir()
    floor = free(str(room)) - (150 << 20)
    over, after = write(str(room), 400, floor)
    under, _ = write(str(room), 40, free(str(room)) - (150 << 20))
    assert over.returncode == 124 and over.stdout == "" and after >= floor - 4 * MARGIN
    assert under.returncode == 0 and under.stdout == "wrote 40 MB\n"


def test_a_filesystem_that_doesnt_answer_is_left_out_not_waited_on(tmp_path, monkeypatch):
    """T15: one filesystem's statvfs hangs: the read comes back within the
    timeout with the other's free space, says which one hung, and the next
    read doesn't wait on it again."""
    slow, quick = tmp_path / "slow", tmp_path / "quick"
    slow.mkdir()
    quick.mkdir()
    real_stat, real_statvfs = os.stat, os.statvfs

    def fake_stat(path, *args, **kwargs):  # two filesystems, as two mounts would be
        got = real_stat(path, *args, **kwargs)
        if str(path) == str(slow):
            return os.stat_result((got.st_mode, got.st_ino, got.st_dev + 1, *tuple(got)[3:]))
        return got

    def fake_statvfs(path):
        if str(path) == str(slow):
            time.sleep(1.5)  # past the 0.5 s timeout
        return real_statvfs(path)

    monkeypatch.setattr(disk.os, "stat", fake_stat)
    monkeypatch.setattr(disk.os, "statvfs", fake_statvfs)
    floor = disk.Floor([str(slow), str(quick)])
    began = time.monotonic()
    first = floor()
    took = time.monotonic() - began
    began = time.monotonic()
    second = floor()
    again = time.monotonic() - began
    print({"first": first, "took": round(took, 3), "hung": floor.hung, "second": second,
           "again": round(again, 3)})
    threads = floor.close()
    for thread in threads:  # none left behind for the in-process tests after (hlyn.on refuses threads)
        thread.join(timeout=3)
    assert floor.hung == [str(slow)] and took < disk.TIMEOUT + 0.3 and again < 0.1
    assert first is not None and second is not None and -first > 0
    assert not any(thread.is_alive() for thread in threads)


def test_devices_and_dev_are_not_watched(tmp_path):
    """The default grants include /dev/null, whose devtmpfs is tiny: not
    storage the run can fill, so not watched. The twin: a real folder is."""
    floor = disk.Floor(["/dev/null", "/dev", str(tmp_path)])
    print(floor.named)
    for thread in floor.close():
        thread.join(timeout=3)
    assert list(floor.named.values()) == [str(tmp_path)]
