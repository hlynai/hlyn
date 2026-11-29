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
from conftest import SRC, enforces, has_cap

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


def write(folder: str, mb: int, floor: int, log=None) -> tuple[subprocess.CompletedProcess, int, int]:
    """The run, what was free once it ended, and how much it wrote (its file's
    size: on a shared disk, the run's own bytes, whatever else writes there)."""
    target = os.path.join(folder, "filler")
    argv = [sys.executable, "-m", "hlyn.cli", "run", *(["--log", str(log)] if log else ["--no-log"]),
            "--write", folder, "--disk-floor", f"{floor >> 20}MB", "--",
            sys.executable, "-c", WRITER, target, str(mb)]
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False,
                              env={**os.environ, "PYTHONPATH": SRC})
        after = free(folder)
        wrote = os.path.getsize(target) if os.path.exists(target) else 0
    finally:
        if os.path.exists(target):
            os.unlink(target)
    print(f"{mb} MB under --disk-floor {floor >> 20}MB: exit {done.returncode}; printed {done.stdout!r}; "
          f"{after / (1 << 20):.1f} MB free after; wrote {wrote / (1 << 20):.1f} MB; "
          f"said {done.stderr[:200]!r}")
    return done, after, wrote


@pytest.fixture
def small():
    """A 300 MB tmpfs, mounted for the test (root, Linux)."""
    if sys.platform != "linux" or os.geteuid() != 0:
        pytest.skip("mounting a tmpfs needs root on Linux (tools/linuxtest.sh)")
    if not has_cap(21):
        pytest.skip("this root can't mount: no CAP_SYS_ADMIN (Docker's stock capabilities; "
                    "tools/linuxtest.sh)")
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
    done, after, _ = write(small, 260, 100 << 20, tmp_path / "run.jsonl")
    rows = [json.loads(line) for line in (tmp_path / "run.jsonl").read_text().splitlines()]
    stopped = [r for r in rows if r["kind"] == "stopped"]
    assert done.returncode == 124 and done.stdout == ""
    assert (100 << 20) - MARGIN <= after < 100 << 20
    assert len(stopped) == 1 and (stopped[0]["limit"], stopped[0]["value"]) == ("disk-floor", "100MB")
    assert done.stderr.startswith("hlyn: ✗ stopped: ") and f"on the filesystem of {small}, below " \
        "--disk-floor 100MB.\n      Make room there, or lower it with --disk-floor\n" in done.stderr


def test_a_writer_that_leaves_the_floor_finishes(small):
    """The allowed twin: 150 MB into the same 300 MB leaves 150 MB: done."""
    done, _, _ = write(small, 150, 100 << 20)
    assert done.returncode == 0 and done.stdout == "wrote 152 MB\n"


def test_on_the_real_disk_a_floor_just_under_what_is_free_stops_the_writer(tmp_path):
    """A floor 150 MB under what is free, a 400 MB writer: stopped before it
    is done, having written no more than 4 MARGIN past its 150 MB of room. Its
    own bytes are measured, not what is free after: the disk is shared, and
    on GitHub's macOS runner free space fell 96 MB more after the stop while
    the writer was gone (2026-11-29; its file is the room plus 1-6 MB here).
    The twin: 40 MB under the same floor finishes."""
    room = tmp_path / "room"
    room.mkdir()
    floor = free(str(room)) - (150 << 20)
    over, _, wrote = write(str(room), 400, floor)
    under, _, _ = write(str(room), 40, free(str(room)) - (150 << 20))
    assert over.returncode == 124 and over.stdout == "" and 0 < wrote <= (150 << 20) + 4 * MARGIN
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
    # 0.5 s to answer (T15), as a number: TIMEOUT itself moving would move the
    # bound with it (a mutant at 1.5 s passed; mutation, 2026-11-28).
    # timed: the hung one is waited on for TIMEOUT (0.5 s) once: waiting for ever, or for a
    # TIMEOUT moved to 1.5 s, or again on the next read (0.5 s), is past these
    assert floor.hung == [str(slow)] and 0.45 <= took < 1.4 and again < 0.4
    assert first is not None and second is not None and -first > 0
    assert not any(thread.is_alive() for thread in threads)


def test_devices_and_dev_are_not_watched(tmp_path):
    """The default grants include /dev/null, whose devtmpfs is tiny: not
    storage the run can fill, so not watched. The twin: a real folder is."""
    floor = disk.Floor(["/dev/null", "/dev", "/dev/fd", str(tmp_path)])  # /dev/fd: a folder, still /dev
    print(floor.named)
    for thread in floor.close():
        thread.join(timeout=3)
    assert list(floor.named.values()) == [str(tmp_path)]


def test_every_filesystem_is_read_whatever_comes_first(tmp_path, monkeypatch):
    """Skipped paths first (/dev, a path that doesn't exist, a link to a
    device), then a filesystem whose statvfs fails, then two that answer:
    each is still looked at, and the least free one is the figure, named.
    (Mutation, 2026-11-28: no test had several filesystems, so a `continue`
    made `break` and a wrong index went unnoticed.)"""
    broken, roomy, tight = tmp_path / "broken", tmp_path / "roomy", tmp_path / "tight"
    for folder in (broken, roomy, tight):
        folder.mkdir()
    real_stat = os.stat
    devices = {str(broken): 1, str(roomy): 2, str(tight): 3}  # three mounts, as far as hlyn can tell
    free = {str(roomy): 900 << 20, str(tight): 300 << 20}

    def fake_stat(path, *args, **kwargs):
        got = real_stat(path, *args, **kwargs)
        if str(path) in devices:
            return os.stat_result((got.st_mode, got.st_ino, got.st_dev + devices[str(path)], *tuple(got)[3:]))
        return got

    def fake_statvfs(path):
        if str(path) == str(broken):
            raise OSError(5, "Input/output error")
        return os.statvfs_result((4096, 4096, 0, 0, free[str(path)] // 4096, 0, 0, 0, 0, 255, 0))

    monkeypatch.setattr(disk.os, "stat", fake_stat)
    monkeypatch.setattr(disk.os, "statvfs", fake_statvfs)
    device = tmp_path / "null"  # outside /dev, a device all the same
    os.symlink("/dev/null", device)
    floor = disk.Floor(["/dev/null", "/dev", str(tmp_path / "missing"), str(device), str(broken), str(roomy),
                        str(tight)])
    got = floor()
    print({"named": list(floor.named.values()), "figure": got, "where": floor.where})
    for thread in floor.close():
        thread.join(timeout=3)
    assert list(floor.named.values()) == [str(broken), str(roomy), str(tight)]
    assert got == -(300 << 20) and floor.where == str(tight)


# A Floor on a filesystem whose statvfs never answers, then the process ends:
# the hung asker's thread must not keep it alive.
HANGS = textwrap.dedent("""
    import os, sys, time
    from hlyn import disk
    real = os.statvfs
    disk.os.statvfs = lambda path: time.sleep(60) or real(path)
    floor = disk.Floor([sys.argv[1]])
    print("figure", floor(), "hung", floor.hung, flush=True)
""")


def test_a_hung_filesystem_never_keeps_the_process_from_ending(tmp_path):
    """Its asker is a daemon thread: the process ends with a statvfs still
    stuck in it (a dead network mount)."""
    began = time.monotonic()
    done = subprocess.run([sys.executable, "-c", HANGS, str(tmp_path)], capture_output=True, text=True,
                          timeout=30, check=False, env={**os.environ, "PYTHONPATH": SRC})
    took = time.monotonic() - began
    print(f"exit {done.returncode} after {took:.1f} s; printed {done.stdout!r}; said {done.stderr[-200:]!r}")
    # timed: the stuck statvfs never returns: a non-daemon asker holds the process for ever
    assert done.returncode == 0 and done.stdout == f"figure None hung [{str(tmp_path)!r}]\n" and took < 10
