# SPDX-License-Identifier: Apache-2.0
"""Plants for --memory in the run's cgroup (HL-17.31). Run where the cgroup
tier is (as an ordinary user):
    tools/sdtest.sh --sh 'python3 tools/plant.py tools/plants/memory.py'"""

ARGS = ["tests/test_memory.py"]

MEMORY, CLI = "src/hlyn/memory.py", "src/hlyn/cli.py"
OVER = "test_past_the_cap_the_whole_run_is_ended_and_hlyn_says_so"
BOTH = "test_without_a_cgroup_it_is_refused_with_the_reason[also1]"

PLANTS = [
    # AC2: with swap on, 160 MB fits under 64 MB (FINDINGS "Trap: swap").
    {"name": "swap left on", "file": MEMORY,
     "old": "        group.limit(\"memory.swap.max\", \"0\")\n", "new": "        pass\n", "expect": [OVER]},
    {"name": "only the largest killed (no oom.group)", "file": MEMORY,
     "old": "        group.limit(\"memory.oom.group\", \"1\")\n", "new": "", "expect": [OVER]},
    {"name": "the cap never written", "file": MEMORY,
     "old": "        group.limit(\"memory.max\", str(size))\n", "new": "", "expect": [OVER]},
    {"name": "the kernel's kill not read", "file": MEMORY,
     "old": "    killed = events.get(\"oom_kill\", 0) > 0 or events.get(\"oom_group_kill\", 0) > 0\n",
     "new": "    killed = False\n", "expect": [OVER]},
    {"name": "the peak of one process, not the run's", "file": CLI,
     "old": "        if spent is not None and held is not None:\n", "new": "        if False:\n",
     "expect": [OVER]},
    {"name": "--memory falls back with --processes where it can't hold", "file": CLI,
     "old": "        if chosen.memory is not None or chosen.processes is None:\n",
     "new": "        if chosen.processes is None:\n", "expect": [BOTH]},
]
