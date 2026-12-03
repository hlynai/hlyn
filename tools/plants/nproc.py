# SPDX-License-Identifier: Apache-2.0
"""Plants for --processes counted in the run's own user namespace (HL-17.28,
T1-T3). Run where an ordinary user can make one (the tests hide the user's
systemd, so the cgroup isn't chosen):
    tools/sdtest.sh --sh 'python3 tools/plant.py tools/plants/nproc.py'
and as root for the refusal:
    tools/linuxtest.sh --sh 'python3 tools/plant.py tools/plants/nproc.py --only "root counted"'"""

NEEDS = ("namespaces",)  # a user namespace of the run's own: GitHub's runner refuses them (AppArmor)

ON = "linux"  # its tests all run there only

ARGS = ["tests/test_nproc.py"]

CLI, LIMITS, NPROC = "src/hlyn/cli.py", "src/hlyn/limits.py", "src/hlyn/nproc.py"
CAPPED = "test_past_the_cap_new_processes_fail_the_same_as_with_the_cgroup"
RECORD = "test_the_record_names_the_namespace_count"
TRIED = "test_the_kernels_count_is_tried_not_read_from_its_version"
ROOT = "test_root_without_a_cgroup_is_refused"
ADVICE = ["test_a_failed_command_is_told_the_cap_it_may_have_reached[False]",
          "test_a_failed_command_is_told_the_cap_it_may_have_reached[True]"]
WHY = "test_where_neither_tier_exists_the_refusal_says_why_and_what_would_allow_it[root]"
KEEP = "test_keep_running_with_the_namespace_count_is_refused"
CHOSEN = ("            return None, replace(chosen, nproc=nproc.cap(chosen.processes), "
          "nproc_why=made), True\n")
OWN = "test_a_user_namespace_of_the_runs_own_is_told_from_the_machines[the-machines]"

PLANTS = [
    # HL-17.30: every reason gets what would allow it, not one answer for all.
    {"name": "one answer for every reason", "file": NPROC,
     "old": "        return \"running hlyn as an ordinary user\"\n",
     "new": "        return \"Linux 5.17 or later\"\n", "expect": [WHY, ROOT]},
    {"name": "the record silent on what the namespace count can't say", "file": CLI,
     "old": "        elif chosen.nproc is not None:  # no count",
     "new": "        elif False:  # no count", "expect": [RECORD, *ADVICE], "on": "linux"},
    # T40: the namespace's pid 1 ends what --keep-running would keep.
    {"name": "--keep-running let through with the namespace", "file": CLI,
     "old": "    if own and chosen.keep_running and sys.platform == \"linux\":\n",
     "new": "    if False:\n", "expect": [KEEP], "on": "linux"},
    # T1: the cap set in hlyn, before the namespace is made, meets the user's
    # every process. It must fail closed: fewer processes, never more (measured
    # on the systemd bed: "started 1 refused 29" under 10, the user's other 6
    # processes counted). The twin under 50 still passes there: 6 + 32 < 52;
    # on a desktop with hundreds of the user's processes it would fail too.
    {"name": "the cap set before the namespace (wrong order)", "file": CLI,
     "old": CHOSEN,
     "new": ("            import resource\n"
             "            resource.setrlimit(resource.RLIMIT_NPROC, (nproc.cap(chosen.processes),) * 2)\n"
             + CHOSEN),
     "expect": [CAPPED, RECORD, *ADVICE], "on": "linux"},
    {"name": "the cap never set", "file": LIMITS,
     "old": "            resource.setrlimit(resource.RLIMIT_NPROC, (self.nproc, self.nproc))\n",
     "new": "            pass\n", "expect": [CAPPED, RECORD, *ADVICE], "on": "linux"},
    # T2: hlyn's two processes in the namespace count; without them N is N-2.
    {"name": "hlyn's helpers not added to the cap", "file": NPROC,
     "old": "HELPERS = 2  # procns's processes", "new": "HELPERS = 0  # procns's processes",
     "expect": [CAPPED, RECORD], "on": "linux"},
    # T3: a kernel that counts the user's whole count would refuse every fork.
    {"name": "the kernel's count trusted, not tried", "file": NPROC,
     "old": "    if got == str(TRIED - 1):\n", "new": "    if True:\n", "expect": [TRIED]},
    {"name": "the machine's namespace taken for the run's", "file": NPROC,
     "old": "    return rows != [[\"0\", \"0\", \"4294967295\"]]\n", "new": "    return True\n",
     "expect": [OWN]},
    {"name": "root counted", "file": NPROC,
     "old": "    if os.geteuid() == 0:  # root: the kernel exempts uid 0 itself, capabilities or not\n"
            "        return \"hlyn runs as root",
     "new": "    if False:\n        return \"hlyn runs as root", "expect": [ROOT], "on": "linux"},
]
