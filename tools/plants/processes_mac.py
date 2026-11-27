# SPDX-License-Identifier: Apache-2.0
"""Plants for --processes on macOS: watched, with a shared backstop (HL-17.29,
T22). Run on the Mac:
    python3 tools/plant.py tools/plants/processes_mac.py"""

ARGS = ["tests/test_processes_mac.py"]

FULL, LIMITS, CLI, REPORT = "src/hlyn/full.py", "src/hlyn/limits.py", "src/hlyn/cli.py", "src/hlyn/report.py"
BOMB = "test_a_small_fork_bomb_is_refused_by_the_backstop_and_stopped"
UNDER = "test_under_the_cap_every_process_starts_and_the_run_ends_itself"
TWO = "test_two_runs_at_once_each_is_held_to_its_own"

PLANTS = [
    {"name": "the count never stops the run", "file": FULL,
     "old": "            if crowd is not None and self.processes is not None:\n",
     "new": "            if False:\n", "expect": [BOMB], "on": "darwin"},
    {"name": "no backstop", "file": LIMITS,
     "old": "            processes.backstop(self.processes)\n", "new": "            pass\n",
     "expect": [BOMB, TWO], "on": "darwin"},
    {"name": "the most seen not recorded", "file": CLI,
     "old": "                spent.processes = {\"value\": peak, \"refused\": None,\n",
     "new": "                spent.processes = {\"value\": None, \"refused\": None,\n",
     "expect": [UNDER], "on": "darwin"},
    {"name": "the record doesn't say the backstop is shared", "file": LIMITS,
     "old": "                      \"shared with the user's other processes\")\n",
     "new": "                      \"its own\")\n", "expect": [BOMB], "on": "darwin"},
    {"name": "the cap hint repeated after hlyn's stop", "file": REPORT,
     "old": "        if not code or self.stopped or \"refused\" not in uncounted",
     "new": "        if not code or \"refused\" not in uncounted", "expect": [BOMB], "on": "darwin"},
]
