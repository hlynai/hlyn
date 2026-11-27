# SPDX-License-Identifier: Apache-2.0
"""Plants for the memory watcher's lock and its row (HL-17.36, T20). Run on
the Mac, as root (tools/linuxtest.sh) and as a user (tools/sdtest.sh):
    python3 tools/plant.py tools/plants/memory_lock.py"""

ARGS = ["tests/test_memory_lock.py"]

MEMORY, LIMITS, CLI = "src/hlyn/memory.py", "src/hlyn/limits.py", "src/hlyn/cli.py"
ROW = "test_the_row_says_whether_the_watcher_is_locked"
LOW = "test_under_a_desktops_8_mb_memlock_it_says_why_not"
NONE = "test_without_a_memory_watcher_there_is_no_row"

PLANTS = [
    {"name": "the lock never tried", "file": CLI,
     "old": "        chosen = replace(chosen, locked=memory.lock())\n", "new": "        pass\n",
     "expect": [ROW, LOW]},
    {"name": "a failed lock said to be locked", "file": MEMORY,
     "old": "    err = ctypes.get_errno()\n", "new": "    return \"\"\n    err = ctypes.get_errno()\n",
     "expect": [LOW]},
    {"name": "macOS said to be locked", "file": MEMORY,
     "old": "        return \"macOS has no mlockall\"\n", "new": "        return \"\"\n", "expect": [ROW],
     "on": "darwin"},
    {"name": "the row on every run", "file": LIMITS,
     "old": "        if self.locked is not None:  # the memory watcher in memory or not (T20)\n",
     "new": "        if True:\n", "expect": [NONE]},
]
