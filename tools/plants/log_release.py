# SPDX-License-Identifier: Apache-2.0
"""Plants for a run's log descriptor being let go once it is sealed. Run on both:
    python3 tools/plant.py tools/plants/log_release.py
    tools/linuxtest.sh --sh 'python3 tools/plant.py tools/plants/log_release.py'"""

ARGS = ["tests/test_cli_edges.py::test_runs_in_one_process_each_with_its_own_log_dont_keep_a_descriptor_each"]

CLI, LOG = "src/hlyn/cli.py", "src/hlyn/log.py"
TEST = "test_runs_in_one_process_each_with_its_own_log_dont_keep_a_descriptor_each"

PLANTS = [
    {"name": "the run never lets its log go", "file": CLI, "old": "            log.release(plan.log)\n",
     "new": "            pass\n", "expect": [TEST]},
    {"name": "released but not closed", "file": LOG,
     "old": "    if fd is not None:\n        with contextlib.suppress(OSError):\n            os.close(fd)\n",
     "new": "", "expect": [TEST]},
]
