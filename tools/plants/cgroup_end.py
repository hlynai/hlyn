# SPDX-License-Identifier: Apache-2.0
"""Plants for ending a run through its cgroup, cgroup.Group.end (HL-116.1,
DESIGN §5 step 3). Units only: run anywhere,
    python3 tools/plant.py tools/plants/cgroup_end.py
The run tests (the chain that left the group, the leader-exited process)
are in tools/plants/leftovers.py, on a cgroup bed."""

ARGS = ["tests/test_cgroup_units.py", "-k", "end_kills_run_at_once"]

CGROUP = "src/hlyn/cgroup.py"
END = "test_end_kills_run_at_once_waits_for_it_to_empty_then_each_thread"
RAISED = '        except OSError as exc:\n            return [f"cgroup.kill'

PLANTS = [
    {"name": "no pids.max 0 before the kill", "file": CGROUP,
     "old": '        with contextlib.suppress(OSError):\n            self.limit("pids.max", "0")\n',
     "new": "", "expect": [f"{END}[emptied]", f"{END}[a-thread-left]", f"{END}[still-there]",
                          f"{END}[kill-refused]"]},
    {"name": "no cgroup.kill", "file": CGROUP,
     "old": '            with open(os.path.join(self.run, "cgroup.kill"), "w", encoding="ascii") as fh:\n'
            '                fh.write("1")\n' + RAISED,
     "new": "            pass\n" + RAISED,
     "expect": [f"{END}[emptied]", f"{END}[a-thread-left]", f"{END}[still-there]", f"{END}[kill-refused]"]},
    {"name": "no wait for populated 0", "file": CGROUP,
     "old": "        if self._emptied(wait):\n            return []\n        for tid",
     "new": "        if True:\n            return []\n        for tid",
     "expect": [f"{END}[a-thread-left]", f"{END}[still-there]"]},
    {"name": "no pass over each thread", "file": CGROUP,
     "old": "                os.kill(int(tid), 9)  # SIGKILL to one thread ends its whole process\n",
     "new": "                pass\n", "expect": [f"{END}[a-thread-left]", f"{END}[still-there]"]},
]
