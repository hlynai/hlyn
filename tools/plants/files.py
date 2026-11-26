# SPDX-License-Identifier: Apache-2.0
"""Plants for --files (HL-17.18). Run: python3 tools/plant.py tools/plants/files.py"""

ARGS = ["tests/test_files.py"]

LIMITS, CLI = "src/hlyn/limits.py", "src/hlyn/cli.py"
MINE = "                    mine = _own(grants) if own else grants\n"
SETS = "            resource.setrlimit(resource.RLIMIT_NOFILE, (self.files, self.files))\n"
PAST = "test_opening_past_n_fails_with_emfile_at_exactly_n"
RAISE = "test_the_command_cant_raise_it_back"
SMALL = ["test_a_small_n_still_starts_the_command[4]", "test_a_small_n_still_starts_the_command[5]"]

PLANTS = [
    {"name": "not set", "file": LIMITS, "old": SETS, "new": "            pass\n", "expect": [PAST, RAISE]},
    {"name": "soft only", "file": LIMITS, "old": SETS,
     "new": SETS.replace("(self.files, self.files)",
                         "(self.files, resource.getrlimit(resource.RLIMIT_NOFILE)[1])"),
     "expect": [PAST, RAISE]},
    {"name": "set before the seal", "file": CLI, "old": MINE,
     "new": MINE + "                    chosen.apply()\n",
     "expect": SMALL, "on": "linux"},
]
