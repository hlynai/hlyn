# SPDX-License-Identifier: Apache-2.0
"""Plants for --processes on macOS: watched, with a shared backstop (HL-17.29,
T22). Run on the Mac:
    python3 tools/plant.py tools/plants/processes_mac.py"""

ARGS = ["tests/test_processes_mac.py"]

FULL, LIMITS, CLI, REPORT = "src/hlyn/full.py", "src/hlyn/limits.py", "src/hlyn/cli.py", "src/hlyn/report.py"
BOMB = "test_a_small_fork_bomb_is_refused_by_the_backstop_and_stopped"
ROW = "test_the_limits_row_claims_the_backstop_only_when_it_was_set"
UNDER = "test_under_the_cap_every_process_starts_and_the_run_ends_itself"
TWO = "test_two_runs_at_once_each_is_held_to_its_own"

PLANTS = [
    {"name": "the count never stops the run", "file": FULL,
     "old": "            if crowd is not None and self.processes is not None:\n",
     # Two runs at once: held by the shared backstop on this Mac, failed on GitHub's
     # runner (plants.yml, 2026-12-04): unexplained (perhaps its user's other processes; unverified).
     "new": "            if False:\n", "expect": [BOMB], "may": [TWO], "on": "darwin"},
    {"name": "no backstop", "file": LIMITS,
     "old": "            processes.backstop(self.backstop)\n", "new": "            pass\n",
     "expect": [BOMB, TWO], "on": "darwin"},
    {"name": "the most seen not recorded", "file": CLI,
     "old": "                spent.processes = {\"value\": peak, \"refused\": None,\n",
     "new": "                spent.processes = {\"value\": None, \"refused\": None,\n",
     "expect": [UNDER], "on": "darwin"},
    {"name": "the record doesn't say the backstop is shared", "file": LIMITS,
     "old": "(RLIMIT_NPROC), shared with the user's other processes\"\n",
     "new": "(RLIMIT_NPROC), its own\"\n",
     "expect": [BOMB, f"{ROW}[listed]"], "on": "darwin"},
    {"name": "the cap hint repeated after hlyn's stop", "file": REPORT,
     "old": "        if not code or self.stopped or \"refused\" not in uncounted",
     "new": "        if not code or \"refused\" not in uncounted", "expect": [BOMB], "on": "darwin"},
    # HL-17.55: the row claimed a backstop never set; a missed count never said.
    {"name": "the row claims the backstop whatever", "file": LIMITS,
     "old": "                    if self.backstop is not None else\n",
     "new": "                    if True else\n",
     "expect": [f"{ROW}[unlisted]"], "on": "darwin"},
    {"name": "a missed count not said", "file": "src/hlyn/cli.py",
     "old": "f\"; at times not counted: {missed}\" if missed else \"\")}",
     "new": "\"\")}",
     "expect": ["test_a_count_that_couldnt_be_made_is_said_in_the_record[untold]"], "on": "darwin"},
]
