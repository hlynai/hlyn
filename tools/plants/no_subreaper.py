# SPDX-License-Identifier: Apache-2.0
"""Plants for ending a run through its cgroup where the launcher can't be a
subreaper (HL-118, 2026-12-03). The units run anywhere; the run test needs a
user manager: tools/sdtest.sh --sh 'python3 tools/plant.py tools/plants/no_subreaper.py'"""

NEEDS = ("cgroup",)  # a user manager to make the run's cgroup (tools/sdtest.sh, GitHub's runner)

ARGS = ["tests/test_cgroup_units.py", "tests/test_tree.py", "-k",
        "send_reaches or members_are or refused_subreaper"]

CGROUP, CLI = "src/hlyn/cgroup.py", "src/hlyn/cli.py"
SEND = "test_send_reaches_a_process_only_while_it_is_the_same_and_still_in_run"
REFUSED = "test_a_refused_subreaper_is_said_not_counted_as_none[user-manager]"

PLANTS = [
    {"name": "no cgroup asked with no subreaper", "file": CLI,
     "old": "                if joined is None:\n                    return tree.Ended(why=adopting)\n",
     "new": "                if True:\n                    return tree.Ended(why=adopting)\n",
     "expect": [REFUSED], "on": "linux"},
    {"name": "a process that left run/ still signalled", "file": CGROUP,
     "old": "            if not tree.still(pid, start) or not self._holds(pid):\n",
     "new": "            if not tree.still(pid, start):\n", "expect": [f"{SEND}[left-run]"]},
    {"name": "a reused pid signalled", "file": CGROUP,
     "old": "            if not tree.still(pid, start) or not self._holds(pid):\n",
     "new": "            if not self._holds(pid):\n", "expect": [f"{SEND}[pid-reused]"]},
    {"name": "the held command counted among the run's", "file": CGROUP,
     "old": '            if got is None or (got[1] in ("Z", "X") and not tree._threads(pid)):\n',
     "new": "            if got is None:\n", "expect": ["test_members_are_the_live_processes_in_run"]},
]
