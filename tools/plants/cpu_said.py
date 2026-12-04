# SPDX-License-Identifier: Apache-2.0
"""Plants for --cpu saying when it couldn't count (2026-11-28). Run on the Mac:
    python3 tools/plant.py tools/plants/cpu_said.py"""

ARGS = ["tests/test_cpu.py"]

CPU, CLI = "src/hlyn/cpu.py", "src/hlyn/cli.py"
SAID = "test_a_count_that_couldnt_be_made_is_said_in_the_record"

PLANTS = [
    {"name": "why a count failed not kept", "file": CPU, "old": "            self.why = found\n",
     "new": "            pass\n",
     "expect": [f"{SAID}[untold]", "test_a_scan_that_cant_tell_is_said_and_reaped_time_is_added"],
     # The count against what the run used: failed on GitHub's macOS runner only (plants.yml,
     # 2026-12-04), passed on this Mac: unexplained.
     "may": ["test_the_count_matches_what_the_run_used"], "on": "darwin"},
    {"name": "a run never counted takes the command's own figure", "file": CLI,
     "old": "            elif full.cpu.why:  # never counted: said, not left to the command's own figure\n",
     "new": "            elif False:\n", "expect": [f"{SAID}[untold]"], "on": "darwin"},
]
