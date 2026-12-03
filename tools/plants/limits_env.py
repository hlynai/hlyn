# SPDX-License-Identifier: Apache-2.0
"""Plants for $HLYN_LIMITS (HL-17.24).
Run: python3 tools/plant.py tools/plants/limits_env.py"""

ARGS = ["tests/test_limits_env.py"]

LIMITS, JAIL = "src/hlyn/limits.py", "src/hlyn/jail.py"
SEES = "test_the_command_sees_its_deadline_and_caps"
NONE = "test_with_no_limit_given_there_is_no_deadline_and_the_defaults_are_said"
VALUES = "test_it_says_values_only_never_a_path_or_a_variable"
PARENT = "test_a_parents_own_hlyn_limits_does_not_reach_the_command"

PLANTS = [
    {"name": "the variable never set", "file": "src/hlyn/cli.py",
     "old": "    where = jail._both(where, lambda _keep: {limits.ENV: limited,\n",
     "new": "    where = jail._both(where, lambda _keep: {\n", "expect": [SEES, NONE, VALUES, PARENT]},
    {"name": "the deadline as a length, not a time", "file": LIMITS,
     "old": "        deadline = None if self.time is None else round(now + self.time, 3)\n",
     "new": "        deadline = None if self.time is None else self.time\n", "expect": [SEES]},
    {"name": "a kept variable wins over hlyn's", "file": JAIL,
     "old": "        keep.update(extra(keep))\n",
     "new": "        keep = {**extra(keep), **keep}\n", "expect": [PARENT]},
    {"name": "the whole environment said", "file": LIMITS,
     "old": "        values = {row[\"limit\"]: row[\"value\"] for row in self.rows()}\n",
     "new": "        import os\n        values = dict(os.environ)\n", "expect": [SEES, NONE, VALUES, PARENT]},
]
