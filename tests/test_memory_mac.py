# SPDX-License-Identifier: Apache-2.0
"""--memory on macOS: watched by hlyn, the run's processes' footprints added
up (HL-17.34, T10).

Sizes stay under the Mac host's test ceiling (1 GB at most,
DESIGN-resource-limits.md): a 512 MB cap, not the 1 GB of the design's
measurement; every run has a deadline.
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

pytestmark = [pytest.mark.skipif(sys.platform != "darwin", reason="macOS's (Linux: test_memory*.py)"),
              pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")]

# Allocates MB megabytes in 8 MB blocks (touched), then forks KIDS children
# that read it all (so each maps it: the footprint counts it in each) and
# sleep 3 s, then waits for them.
SHARED = textwrap.dedent("""
    import os, sys, time
    size, kids = int(sys.argv[1]), int(sys.argv[2])
    block = os.urandom(8 << 20)  # random: macOS compresses memory, and 1 GB of one byte fits in far less
    keep = [bytearray(block) for _ in range(size // 8)]
    pids = []
    for _ in range(kids):
        pid = os.fork()
        if pid == 0:
            seen = sum(sum(block[::4096]) for block in keep)
            time.sleep(3)
            os._exit(0)
        pids.append(pid)
    for pid in pids:
        os.waitpid(pid, 0)
    time.sleep(2)  # held, as a runaway holds it: a spike gone before the first count escapes (said)
    print("done", flush=True)
""")
# MB past the cap at the stop: the watcher's measured bound (96, test_watcher.py)
# plus the proportional read made at the pass (~5 ms a process: ~40 MB more at
# 8 GB/s; measured 608.5 MiB once under a full suite's load).
MARGIN = 144


def run(cap: str, mb: int, kids: int, log) -> tuple[subprocess.CompletedProcess, list[dict]]:
    argv = [sys.executable, "-m", "hlyn.cli", "run", "--log", str(log), "--memory", cap, "--",
            sys.executable, "-c", SHARED, str(mb), str(kids)]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False,
                          env={"PATH": "/usr/bin:/bin", "PYTHONPATH": SRC, "HOME": "/tmp"})
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    print(f"--memory {cap}, {mb} MB shared by {kids + 1}: exit {done.returncode}; printed {done.stdout!r}; "
          f"said {done.stderr[-300:]!r}")
    return done, rows


def test_nine_processes_sharing_200_mb_under_512_are_not_stopped(tmp_path):
    """T10, corrected: 9 processes reading 200 MB shared after a fork. Their
    footprints add up past the cap (each counts it: measured 1838 MB); their
    proportional shares don't (249 MB): not stopped, the peak under the cap."""
    done, rows = run("512MB", 200, 8, tmp_path / "run.jsonl")
    used = next(r for r in rows if r["kind"] == "usage")["memory_peak"]
    print(used)
    assert done.returncode == 0 and done.stdout == "done\n"
    assert not [r for r in rows if r["kind"] == "stopped"]
    # Under the cap the figure is the footprints' sum, an upper bound that grows
    # as the children read the block (431 MB once under a full suite's load):
    # bounded by the cap, which it never passed.
    assert used["method"] == ("watched by hlyn: the most read; under the cap the run's footprints added up "
                              "(an upper bound), past it their proportional shares")
    assert 200 << 20 <= used["value"] <= 512 << 20


def test_past_the_cap_it_is_stopped_near_it(tmp_path):
    """1 GB at about 8 GB/s under 512 MB: stopped within MARGIN of the cap,
    exit 124, the reason in the report and the record."""
    done, rows = run("512MB", 1024, 0, tmp_path / "run.jsonl")
    stopped = [r for r in rows if r["kind"] == "stopped"]
    said = next(r for r in rows if r["kind"] == "limits")["limits"]
    print({"stopped": stopped})
    assert done.returncode == 124 and "done" not in done.stdout
    assert len(stopped) == 1 and (stopped[0]["limit"], stopped[0]["value"], stopped[0]["by"]) == \
        ("memory", "512MB", "watched by hlyn (proportional)")
    assert 512 << 20 < stopped[0]["seen"] <= (512 + MARGIN) << 20
    assert done.stderr.startswith("hlyn: ✗ stopped: the run used ")
    assert {"limit": "memory", "value": "512MB",
            "by": "watched by hlyn (the run's footprints, confirmed by proportional shares past it), "
                  "then ended"} in said


class _Regions:
    """A stand-in for libproc's PROC_PIDREGIONINFO walk: the regions given,
    one per call, then nothing."""

    def __init__(self, regions: list[dict]) -> None:
        self.regions = regions

    def proc_pidinfo(self, pid, flavor, address, info, size):
        at = address.value // (1 << 30)
        if at >= len(self.regions):
            return 0
        region = info._obj
        for name, value in self.regions[at].items():
            setattr(region, name, value)
        region.address, region.size = at << 30, 1 << 30
        return size


def _region(private: int, shared: int, out: int, sharers: int) -> dict:
    return {"private_pages_resident": private, "shared_pages_resident": shared, "pages_swapped_out": out,
            "ref_count": sharers}


@pytest.mark.parametrize(("regions", "pages"), [
    # A runaway paged out: 3 pages resident, 1000 compressed or swapped (HL-101).
    ([_region(3, 0, 1000, 1)], 1003),
    # 900 pages paged out, shared by 9 after a fork: a ninth each.
    ([_region(0, 90, 900, 9)], 110),
    # Both kinds of region in one process.
    ([_region(50, 0, 0, 1),
      _region(0, 40, 40, 4)], 70),
    # Private pages are the process's own, whatever the object's sharers.
    ([_region(30, 0, 0, 3)], 30),
], ids=["paged-out", "paged-out-shared", "resident-and-shared", "private-not-divided"])
def test_the_proportional_share_counts_pages_paged_out(monkeypatch, regions, pages):
    """HL-101: a Mac short of memory pages a 1 GB runaway out within a second
    (resident 14 MB, paged out 1031 MB, measured); a share counting resident
    pages alone said 14 MB, and the run went on under a 512 MB cap. Paged-out
    pages count, divided by the sharers as resident shared ones are."""
    from hlyn import memory

    monkeypatch.setattr(memory, "_libproc", [_Regions(regions)])
    got = memory._proportional(1)
    print(f"regions {regions}: {got} bytes, {got // os.sysconf('SC_PAGE_SIZE')} pages")
    assert got == pages * os.sysconf("SC_PAGE_SIZE")


def _split(pid: int) -> tuple[int, int]:
    """A process's resident and paged-out bytes, from its regions."""
    import ctypes

    from hlyn import memory

    lib = ctypes.CDLL("/usr/lib/libproc.dylib")
    info, address, resident, out = memory._RegionInfo(), 0, 0, 0
    while lib.proc_pidinfo(pid, memory._PROC_PIDREGIONINFO, ctypes.c_uint64(address), ctypes.byref(info),
                           ctypes.sizeof(info)) == ctypes.sizeof(info):
        resident += info.private_pages_resident + info.shared_pages_resident
        out += info.pages_swapped_out
        address = info.address + info.size
    page = os.sysconf("SC_PAGE_SIZE")
    return resident * page, out * page


def test_one_process_share_matches_its_footprint_paged_out_or_not():
    """A real process holding 256 MB of its own: its proportional share is
    its footprint, within the shared libraries' few MB, however much of it
    the machine has paged out meanwhile (printed: resident and paged out)."""
    from hlyn import memory

    hog = subprocess.Popen([sys.executable, "-c", "import os, time\nblock = os.urandom(8 << 20)\n"
                            "keep = [bytearray(block) for _ in range(32)]\nprint('ready', flush=True)\n"
                            "time.sleep(20)"], stdout=subprocess.PIPE, text=True)
    try:
        assert hog.stdout.readline() == "ready\n"
        for _ in range(4):
            footprint, share = memory._footprint(hog.pid), memory._proportional(hog.pid)
            resident, out = _split(hog.pid)
            print(f"footprint {footprint >> 20} MB, proportional {share >> 20} MB "
                  f"(resident {resident >> 20} MB, paged out {out >> 20} MB)")
            assert footprint >= 256 << 20
            assert abs(share - footprint) <= 16 << 20
            time.sleep(0.5)
    finally:
        hog.kill()
        hog.wait()
        hog.stdout.close()
