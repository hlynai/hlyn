# SPDX-License-Identifier: Apache-2.0
"""Plants for --memory watched on macOS (HL-17.34, T10). Run on the Mac:
    python3 tools/plant.py tools/plants/memory_mac.py"""

ARGS = ["tests/test_memory_mac.py"]

MEMORY, CLI = "src/hlyn/memory.py", "src/hlyn/cli.py"
SHARED = "test_nine_processes_sharing_200_mb_under_512_are_not_stopped"
PAST = "test_past_the_cap_it_is_stopped_near_it"

PLANTS = [
    # T10: the footprint alone counts the shared 200 MB in each process.
    {"name": "the footprint alone, never confirmed", "file": MEMORY,
     "old": "            if bound <= self.cap:\n", "new": "            if True:\n",
     "expect": [SHARED, PAST], "on": "darwin"},
    {"name": "the watch never started", "file": CLI,
     "old": "            full.watch_memory(", "new": "            (lambda *_a, **_k: None)(",
     "expect": [SHARED, PAST], "on": "darwin"},
    {"name": "the record says the wrong way", "file": MEMORY,
     "old": "            self.how = \"proportional\"\n", "new": "            self.how = \"pss\"\n",
     "expect": [PAST], "on": "darwin"},
]
