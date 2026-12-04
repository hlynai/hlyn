# SPDX-License-Identifier: Apache-2.0
"""Plants for --disk-floor (HL-17.38, T15). Run on the Mac and as root on
Linux (the tmpfs cases):
    python3 tools/plant.py tools/plants/disk.py
    tools/linuxtest.sh --sh 'python3 tools/plant.py tools/plants/disk.py'"""

ARGS = ["tests/test_disk_floor.py"]

DISK, FULL, WATCHER = "src/hlyn/disk.py", "src/hlyn/full.py", "src/hlyn/watcher.py"
FAST = "test_a_fast_writer_is_stopped_at_the_floor"
REAL = "test_on_the_real_disk_a_floor_just_under_what_is_free_stops_the_writer"
HUNG = "test_a_filesystem_that_doesnt_answer_is_left_out_not_waited_on"
DEV = "test_devices_and_dev_are_not_watched"
EVERY = "test_every_filesystem_is_read_whatever_comes_first"

PLANTS = [
    # T15: asked in the watcher's own thread, a hung mount blocks it.
    {"name": "statvfs asked without a thread or a timeout", "file": DISK,
     "old": ("        self.asks.put(True)\n        try:\n"
             "            return self.answers.get(timeout=TIMEOUT)\n"),
     "new": ("        try:\n            got = os.statvfs(self.path)\n"
             "            return got.f_bavail * got.f_frsize\n"),
     "expect": [HUNG, EVERY, "test_a_hung_filesystem_never_keeps_the_process_from_ending"],
     # The real disk's floor: missed on GitHub's macOS runner only (plants.yml, 2026-12-04), as
     # the watcher asks every disk itself, in turn: timing there, unexplained.
     "may": [REAL]},
    {"name": "devices and /dev watched", "file": DISK,
     "old": "            if path == \"/dev\" or path.startswith(\"/dev/\"):", "new": "            if False:",
     # REAL as well once on GitHub's macOS runner (a /dev floor tripped first), not here.
     "expect": [DEV, EVERY], "may": [REAL]},
    {"name": "falling below never acted on", "file": FULL,
     "old": "        if self.stopped is None and low is not None:\n", "new": "        if False:\n",
     "expect": [FAST, REAL]},
    # Paced for 200 MB/s (reads at the 250 ms ceiling): a 3.8 GB/s writer is
    # done before a second read. (At 2 GB/s it went 4-60 MB below: some runs
    # inside the margin, so not a plant that fails every time.)
    {"name": "paced for a much slower disk", "file": WATCHER,
     "old": "DISK_RATE = 8e9", "new": "DISK_RATE = 2e8", "expect": [FAST, REAL], "on": "linux"},
]
