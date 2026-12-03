# SPDX-License-Identifier: Apache-2.0
"""Plants for --processes and the run's cgroup (HL-17.26, HL-17.27). Run
where the cgroup tier is (as an ordinary user):
    tools/sdtest.sh --sh 'python3 tools/plant.py tools/plants/processes.py'"""

import os

NEEDS = ("cgroup",)  # a user manager to make the run's cgroup (tools/sdtest.sh, GitHub's runner)

ARGS = ["tests/test_processes.py"]

CLI, CGROUP = "src/hlyn/cli.py", "src/hlyn/cgroup.py"
CAPPED = "test_past_the_cap_new_processes_fail_and_the_report_says_how_many"
UNDER = "test_under_the_cap_every_process_starts"
WHERE = "test_the_command_is_in_run_and_hlyn_and_its_gate_are_not"
OWN = "test_the_command_cant_raise_its_cap_or_leave_run_and_hlyn_can"
OOM = "test_out_of_memory_in_run_leaves_hlyn_alive_and_reporting"
FROZEN = "test_a_frozen_run_leaves_the_gate_working"
GRANT = "test_a_write_grant_over_the_cgroup_files_is_refused"
NS = "test_the_command_joins_run_from_inside_its_own_namespaces"
RECORD = "test_the_record_says_the_peak_and_how_many_were_refused"
TIER = [CAPPED, UNDER, WHERE, OWN, OOM, FROZEN, NS, RECORD]
# The namespace count the broken tier falls back to (HL-17.28), where the bed has one.
NAMESPACES = "namespaces" in os.environ.get("HLYN_BED_HAS", "").split(",")

PLANTS = [
    {"name": "the command never joins run/", "file": CLI,
     "old": ("                        joined.join()  # the command alone, before its seal: "
             "hlyn's own stay out (T4)\n"),
     "new": "                        pass\n", "expect": [CAPPED, WHERE, OWN, OOM, FROZEN, RECORD]},
    {"name": "hlyn joins run/, its gate and proxy with it", "file": CLI,
     "old": "            made.limit(\"pids.max\", str(chosen.processes))\n",
     "new": "            made.limit(\"pids.max\", str(chosen.processes))\n            made.join()\n",
     # UNDER and OWN as well since it compiled again (2026-12-04): hlyn's own count against the cap.
     "expect": [CAPPED, UNDER, WHERE, OWN, OOM, FROZEN, RECORD]},
    {"name": "controllers enabled before hlyn leaves the scope's own group", "file": CGROUP,
     "old": "            os.mkdir(group.hlyn)\n",
     # Since HL-17.28 a broken cgroup tier falls back to the namespace count,
     # where 30 under 50 still start: the twin passes, the others catch it.
     "new": "            group._enable()\n            os.mkdir(group.hlyn)\n",
     # GitHub's runner has no namespaces: there 30 under 50 fail too, and NS skips.
     "expect": [test for test in TIER if test != UNDER or not NAMESPACES]},
    {"name": "a write grant over the cgroup files let through", "file": CLI,
     "old": "    if covering:\n", "new": "    if False:\n", "expect": [GRANT]},
    {"name": "the record not told", "file": CLI,
     "old": "        spent.processes = {\"value\": peak, \"refused\": refused}\n", "new": "        pass\n",
     "expect": [RECORD]},
    {"name": "the refused forks not counted", "file": CLI,
     "old": "    refused = int(events.get(\"max\", \"0\") or 0)\n", "new": "    refused = 0\n",
     "expect": [CAPPED, RECORD]},
]
