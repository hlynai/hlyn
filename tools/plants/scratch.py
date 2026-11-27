# SPDX-License-Identifier: Apache-2.0
"""Plants for --scratch (HL-17.39). Run where the run can have a mount
namespace of its own:
    tools/linuxtest.sh --sh 'python3 tools/plant.py tools/plants/scratch.py'"""

ARGS = ["tests/test_scratch.py"]

PROCNS, CLI, TMPFS = "src/hlyn/procns.py", "src/hlyn/cli.py", "src/hlyn/tmpfs.py"
PAST = "test_past_the_cap_writes_fail_by_bytes_and_by_files"
UNDER = "test_under_the_cap_it_all_goes"
AGAIN = "test_a_run_without_it_after_one_with_it_in_the_same_process_gets_no_tmpfs"
NONS = ("test_where_it_cant_hold_it_is_refused_never_given_uncapped[flags0-False---scratch needs a mount "
        "namespace of the run's own, and this machine can't give one.\\n      (Docker's stock profile and "
        "Ubuntu's AppArmor rule refuse them to ordinary users.)\\n      Run without --scratch]")

PLANTS = [
    {"name": "the tmpfs never mounted (an uncapped folder)", "file": PROCNS,
     "old": "    if scratch is not None:  # the cap is the kernel's",
     "new": "    if False:  # the cap is the kernel's",
     "expect": [PAST, AGAIN], "on": "linux"},
    {"name": "TMPDIR not pointed at it", "file": CLI,
     "old": "**({\"TMPDIR\": chosen.scratch_at} if chosen.scratch_at else {})", "new": "**{}",
     "expect": [PAST, UNDER, AGAIN], "on": "linux"},
    {"name": "given a folder without a namespace", "file": TMPFS,
     "old": "    if not procns.possible():\n", "new": "    if False:\n", "expect": [NONS]},
    {"name": "the file cap left out", "file": PROCNS,
     "old": "options = f\"size={size},nr_inodes={files},mode=0700\"",
     "new": "options = f\"size={size},mode=0700\"", "expect": [PAST], "on": "linux"},
    # Found 2026-11-28: the last run's folder mounted again by the next run.
    {"name": "an earlier run's scratch kept for the next", "file": TMPFS,
     "old": "        procns.scratch = None\n", "new": "        pass\n", "expect": [AGAIN], "on": "linux"},
]
