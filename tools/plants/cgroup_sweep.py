# SPDX-License-Identifier: Apache-2.0
"""Plants for the cgroup tier's sweep of runs killed outright (HL-17.15, T26).
Run on the systemd bed:
    tools/sdtest.sh --sh 'python3 tools/plant.py tools/plants/cgroup_sweep.py'"""

NEEDS = ("cgroup",)  # a user manager to make the run's cgroup (tools/sdtest.sh, GitHub's runner)

ARGS = ["tests/test_cgroup_sweep.py"]

CGROUP, CLI = "src/hlyn/cgroup.py", "src/hlyn/cli.py"
KILLED = "test_a_killed_runs_frozen_programs_are_ended_and_its_scope_swept"
RUNNING = "test_a_running_runs_scope_and_programs_are_left_alone"
KEPT = "test_programs_kept_running_are_left_alone"
SKIP = ("            if os.path.isdir(os.path.join(scope, KEPT)) or _procs(scope) != [] "
        "or _procs(hlyn) != []:\n")

PLANTS = [
    {"name": "kept programs swept", "file": CGROUP, "old": SKIP,
     "new": "            if _procs(scope) != [] or _procs(hlyn) != []:\n", "expect": [KEPT], "on": "linux"},
    {"name": "a live run's scope swept", "file": CGROUP, "old": SKIP,
     "new": "            if os.path.isdir(os.path.join(scope, KEPT)) or _procs(scope) != []:\n",
     "expect": [RUNNING, KILLED, KEPT], "on": "linux"},
    {"name": "no kill", "file": CGROUP, "old": "                        fh.write(\"1\")\n",
     "new": "                        fh.write(\"0\")\n", "expect": [KILLED], "on": "linux"},
    {"name": "no sweep before a run", "file": CLI,
     "old": "        for row in cgroup.sweep():", "new": "        for row in []:",
     "expect": [KILLED], "on": "linux"},
    {"name": "the scope not marked kept", "file": CGROUP,
     "old": "                os.mkdir(os.path.join(self.folder, KEPT))\n", "new": "                pass\n",
     "expect": [KEPT], "on": "linux"},
]
