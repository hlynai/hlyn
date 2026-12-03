# SPDX-License-Identifier: Apache-2.0
"""Plants for --cpu (HL-17.37). Run on the Mac, on tools/linuxtest.sh and on
tools/sdtest.sh (the cgroup's count):
    python3 tools/plant.py tools/plants/cpu.py"""

ARGS = ["tests/test_cpu.py"]

CPU, FULL = "src/hlyn/cpu.py", "src/hlyn/full.py"
COUNT = "test_the_count_matches_what_the_run_used"
STOP = "test_past_the_limit_it_is_stopped"
KERNEL = "test_with_a_cgroup_the_kernels_count_is_used"
# Since 4efd46c the record takes the larger of the running count and what
# hlyn reaped, so COUNT holds with a process's reaped children left out; the
# per-process unit catches it (found by plants.yml's first run, 2026-12-04).
REAPED = "test_a_process_s_reaped_children_s_time_is_read"
BYNAME = "test_the_cgroups_count_is_read_by_name"

PLANTS = [
    {"name": "Linux: the reaped children's time left out", "file": CPU,
     "old": "for i in (11, 12, 13, 14))", "new": "for i in (11, 12))",
     "expect": [REAPED, "test_linux_stat_is_read_after_the_last_parenthesis"], "on": "linux"},
    {"name": "macOS: the reaped children's time left out", "file": CPU,
     "old": "info.user + info.system + info.child_user + info.child_system",
     "new": "info.user + info.system", "expect": [REAPED], "on": "darwin"},
    {"name": "macOS: mach time taken for nanoseconds", "file": CPU,
     "old": "        _mac.extend([lib, base.numer / base.denom / 1e9])\n",
     # The stop still comes, late: 41.7x too low, four 30 s workers pass 2 s at ~21 s.
     "new": "        _mac.extend([lib, 1e-9])\n",
     "expect": [REAPED, "test_a_process_s_count_is_its_user_and_system_time_added"], "on": "darwin"},
    {"name": "passing the limit never acted on", "file": FULL,
     "old": "            if used is not None and used >= self.cpu_limit:\n", "new": "            if False:\n",
     "expect": [STOP]},
    {"name": "the cgroup's count not used", "file": CPU,
     "old": "        if self.group is not None:\n            for line",
     "new": "        if False:\n            for line",
     "expect": [KERNEL, f"{BYNAME}[first]", f"{BYNAME}[not-first]", f"{BYNAME}[unreadable]"],
     "on": "linux"},
]
