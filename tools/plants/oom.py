# SPDX-License-Identifier: Apache-2.0
"""Plants for the agent going first out of memory (HL-17.20), Linux.
Run: python3 tools/plant.py tools/plants/oom.py"""

ON = "linux"  # its tests all run there only

ARGS = ["tests/test_oom.py"]

CLI, LIMITS = "src/hlyn/cli.py", "src/hlyn/limits.py"
FIRST = "                    chosen.first()  # out of memory, the agent goes first (not procns's pid 1)\n"
GOES = "test_out_of_memory_the_agent_goes_and_the_editor_stays"
READ = "test_the_agent_cant_lower_it[read /proc]"

PLANTS = [
    {"name": "not set", "file": CLI, "old": FIRST, "new": "", "expect": [GOES, READ], "on": "linux"},
    {"name": "500, not 1000", "file": LIMITS, "old": '                fh.write("1000")',
     "new": '                fh.write("500")', "expect": [READ], "on": "linux"},
]
