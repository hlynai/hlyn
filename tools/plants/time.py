# SPDX-License-Identifier: Apache-2.0
"""Plants for --time and the graceful stop (HL-17.22, HL-17.21).
Run: python3 tools/plant.py tools/plants/time.py"""

ARGS = ["tests/test_time.py", "-k", "not record_says and not no_unit"]

FULL, CLI = "src/hlyn/full.py", "src/hlyn/cli.py"
PAST = "test_a_run_past_its_time_is_stopped_with_124_and_the_flag_named"
SAVES = "test_a_program_trapping_sigterm_saves_its_work"
DEAF = "test_one_that_ignores_being_asked_is_ended_after_the_grace"
TREE = "test_every_process_of_the_run_is_asked_not_only_the_command"
ASK = ("                full.tick(*log.stuck(), pid, command, end=ending, ask=lambda: ending(tree.ask), "
       "scan=members)\n")

PLANTS = [
    {"name": "the deadline never checked", "file": FULL,
     "old": "            if self.deadline is not None and now - self.began >= self.deadline:\n",
     "new": "            if False:\n", "expect": [PAST, SAVES, DEAF, TREE]},
    {"name": "only the command asked", "file": CLI, "old": ASK,
     "new": "                full.tick(*log.stuck(), pid, command, end=ending, scan=members)\n",
     "expect": [TREE]},
    {"name": "killed at once, no grace", "file": FULL,
     "old": "        elif not self.killed and now - self.stopped >= GRACE:\n",
     "new": "        elif not self.killed:\n", "expect": [SAVES, DEAF, TREE]},
]
