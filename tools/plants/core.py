# SPDX-License-Identifier: Apache-2.0
"""Plants for no crash dumps by default (HL-17.19). Run: python3 tools/plant.py tools/plants/core.py"""

ARGS = ["tests/test_core.py"]

LIMITS = "src/hlyn/limits.py"
SETS = "            resource.setrlimit(resource.RLIMIT_CORE, (least, least))\n"
LIMIT = "test_the_commands_core_limit_is_1_and_it_cant_raise_it"
NONE = "test_a_crash_writes_no_core_file"
ALLOWED = "test_with_core_dumps_allowed_the_same_crash_writes_one"

PLANTS = [
    {"name": "not limited", "file": LIMITS, "old": SETS, "new": "            pass\n",
     "expect": [LIMIT, NONE]},
    {"name": "soft only", "file": LIMITS, "old": SETS,
     "new": "            resource.setrlimit(resource.RLIMIT_CORE, (least, hard))\n", "expect": [LIMIT, NONE]},
    {"name": "0, not 1", "file": LIMITS, "old": "            least = 1 if hard",
     "new": "            least = 0 if hard", "expect": [LIMIT]},
    {"name": "--core-dumps ignored", "file": LIMITS, "old": "        if not self.core_dumps:\n",
     "new": "        if True:\n", "expect": [ALLOWED]},
]
