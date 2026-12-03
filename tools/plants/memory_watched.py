# SPDX-License-Identifier: Apache-2.0
"""Plants for --memory watched on Linux without a cgroup (HL-17.33, T9). Run
where there is no cgroup tier:
    tools/linuxtest.sh --sh 'python3 tools/plant.py tools/plants/memory_watched.py'"""

ON = "linux"  # its tests all run there only

ARGS = ["tests/test_memory_watched.py"]

MEMORY, CLI, FULL = "src/hlyn/memory.py", "src/hlyn/cli.py", "src/hlyn/full.py"
SHARED = "test_nine_processes_sharing_200_mb_under_512_are_not_stopped"
REAL = "test_a_real_600_mb_is_stopped"

PLANTS = [
    # T9 (AC1): RSS alone counts the shared 200 MB nine times.
    {"name": "RSS only, never confirmed by PSS", "file": MEMORY,
     "old": "        if resident <= self.cap:\n", "new": "        if True:\n", "expect": [SHARED, REAL]},
    {"name": "the watch never started", "file": CLI,
     "old": "            full.watch_memory(", "new": "            (lambda *_a, **_k: None)(",
     "expect": [SHARED, REAL], "on": "linux"},
    {"name": "passing the cap never acted on", "file": FULL,
     "old": "        if self.stopped is None and passed is not None:\n", "new": "        if False:\n",
     "expect": [REAL]},
    {"name": "the record's stopped row not written", "file": FULL,
     # the row is written where every emergency stop writes it (`_end_now`)
     "old": ("        print(said, file=sys.stderr)\n        usage.stopped(*row)\n"
             "        self.stopped, self.reason, self.killed"),
     "new": "        print(said, file=sys.stderr)\n        self.stopped, self.reason, self.killed",
     "expect": [REAL]},
]
