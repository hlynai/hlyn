# SPDX-License-Identifier: Apache-2.0
"""Plants for the agent undoing its limits (DESIGN-resource-limits.md §9,
HL-17.49). Run on the Mac, and on the systemd bed for the namespace count:
    python3 tools/plant.py tools/plants/limits_escape.py
    tools/sdtest.sh --sh 'python3 tools/plant.py tools/plants/limits_escape.py'"""

ARGS = ["tests/test_limits_escape.py"]

PROCESSES, LIMITS, NPROC = "src/hlyn/processes.py", "src/hlyn/limits.py", "src/hlyn/nproc.py"

PLANTS = [
    # Found 2026-11-28: the soft limit alone, raised back by the command (282 to 1333).
    {"name": "the macOS backstop as the soft limit only", "file": PROCESSES,
     "old": "    resource.setrlimit(resource.RLIMIT_NPROC, (cap, cap))\n",
     "new": ("    resource.setrlimit(resource.RLIMIT_NPROC,"
             " (cap, resource.getrlimit(resource.RLIMIT_NPROC)[1]))\n"),
     "expect": ["test_on_macos_the_command_cant_raise_its_process_backstop"], "on": "darwin"},
    {"name": "the file size as the soft limit only", "file": LIMITS,
     "old": "            resource.setrlimit(resource.RLIMIT_FSIZE, (self.file_size, self.file_size))\n",
     "new": ("            resource.setrlimit(resource.RLIMIT_FSIZE,"
             " (self.file_size, resource.RLIM_INFINITY))\n"),
     "expect": ["test_the_command_cant_raise_its_file_size_back"]},
    {"name": "the namespace count as the soft limit only", "file": LIMITS,
     "old": "            resource.setrlimit(resource.RLIMIT_NPROC, (self.nproc, self.nproc))\n",
     "new": "            resource.setrlimit(resource.RLIMIT_NPROC, (self.nproc, resource.RLIM_INFINITY))\n",
     "expect": ["test_in_its_own_user_namespace_the_command_cant_raise_its_process_count"], "on": "linux"},
]
