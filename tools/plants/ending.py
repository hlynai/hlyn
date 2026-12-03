# SPDX-License-Identifier: Apache-2.0
"""Plants for every run's cgroup, only to end it (HL-116.2, 2026-12-02).
The run tests need a user manager: tools/sdtest.sh, then
    python3 tools/plant.py tools/plants/ending.py"""

NEEDS = ("cgroup",)  # a user manager to make the run's cgroup (tools/sdtest.sh, GitHub's runner)

ARGS = ["tests/test_cgroup_units.py", "tests/test_leftovers.py", "tests/test_tree.py",
        "-k", "end_the_run or claim_too_much or ended_by_the_runs_cgroup or which_tier or refused_subreaper"]

CLI, CGROUP = "src/hlyn/cli.py", "src/hlyn/cgroup.py"
CHAIN = "test_a_chain_that_leaves_the_group_is_ended_by_the_runs_cgroup[by-default]"
LEADERLESS = "test_a_process_whose_main_thread_exited_is_ended_by_the_runs_cgroup[by-default]"
TIER = "test_the_record_says_which_tier_ends_the_runs_programs"
QUICK = "test_a_group_only_to_end_the_run_asks_for_no_controller_and_waits_2_seconds"
CLAIM = "test_no_group_to_end_the_run_where_it_would_claim_too_much"
# HL-118: no subreaper, but a user manager: the run's cgroup ends what it left.
REFUSED_MANAGED = "test_a_refused_subreaper_is_said_not_counted_as_none[user-manager]"

PLANTS = [
    {"name": "no run has a cgroup only to end it", "file": CLI,
     "old": "    got = cgroup.ending(plan.writes(), chosen.keep_running)\n", "new": "    got = \"planted\"\n",
     # every record's reason is the plant's then, not the tier's
     "expect": [CHAIN, LEADERLESS, f"{TIER}[by-default]", f"{TIER}[keep-running]",
                f"{TIER}[no-user-manager]", REFUSED_MANAGED],
     "on": "linux"},
    {"name": "the command never joins it", "file": CLI,
     "old": "    joined = group if group is not None else ends", "new": "    joined = group",
     "expect": [CHAIN, LEADERLESS, f"{TIER}[by-default]", REFUSED_MANAGED], "on": "linux"},
    {"name": "--keep-running gets one too", "file": CGROUP, "old": "    if kept:\n        return \"--keep",
     "new": "    if False:\n        return \"--keep", "expect": [f"{CLAIM}[kept]", f"{TIER}[keep-running]"]},
    {"name": "a grant over /sys/fs/cgroup gets one too", "file": CGROUP,
     "old": "    if covering:\n        return f\"--write", "new": "    if False:\n        return f\"--write",
     "expect": [f"{CLAIM}[the-tree]", f"{CLAIM}[a-parent]", f"{CLAIM}[root]", f"{CLAIM}[everything]"]},
    {"name": "it asks for the limits' controllers", "file": CGROUP,
     "old": "    return Group.make(wanted=(), wait=QUICK)\n", "new": "    return Group.make(wait=QUICK)\n",
     "expect": [QUICK]},
    {"name": "systemd given the limits' 15 s", "file": CGROUP,
     "old": "    return Group.make(wanted=(), wait=QUICK)\n", "new": "    return Group.make(wanted=())\n",
     "expect": [QUICK]},
    {"name": "no controller wanted still hands down the limits'", "file": CGROUP,
     "old": "            if wanted:\n                group._enable(wanted)\n",
     "new": "            group._enable()\n", "expect": [QUICK]},
    {"name": "a tier named where nothing ends them", "file": CLI,
     "old": "    if sys.platform != \"linux\" or (adopting is not None and joined is None):\n",
     "new": "    if sys.platform != \"linux\":\n",
     "expect": ["test_a_refused_subreaper_is_said_not_counted_as_none[no-user-manager]"], "on": "linux"},
]
