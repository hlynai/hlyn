# SPDX-License-Identifier: Apache-2.0
"""Plants for hlyn's waitid where Python has none (HL-117, 2026-12-02). Run
on macOS with a Python before 3.13, where the C library's is the only one:
    python3.12 tools/plant.py tools/plants/waitid.py"""

import os

# With its own os.waitid (Linux; macOS from 3.13) Python never takes the C
# library's, and these expects were measured without it: on 3.14 four of
# five read missed (plants.yml's first run, 2026-12-04). plants.yml runs
# this file on macOS with 3.11, as test.yml's macos-oldest.
OWN = hasattr(os, "waitid")
UNLESS = "this Python has its own os.waitid: run with one before 3.13, on macOS" if OWN else ""

ARGS = ["tests/test_waitid.py", "tests/test_pgroup.py", "tests/test_waits.py"]

WAITID, PGROUP = "src/hlyn/waitid.py", "src/hlyn/pgroup.py"
ANSWERS = "test_each_way_answers_as_the_child_is"
HELD = "test_a_group_is_signalled_while_its_leader_is_held_and_not_once_it_is_reaped"
STOPS = "test_a_stop_is_a_stop_and_an_exit_is_seen_without_reaping_it"
ONE = "test_only_one_child_by_its_pid"
MID = '\n                ("si_pid", ctypes.c_int), ("si_uid", ctypes.c_uint), '

PLANTS = [
    {"name": "siginfo_t read with code and status swapped", "file": WAITID,
     "old": f'("si_code", ctypes.c_int),{MID}("si_status", ctypes.c_int),',
     "new": f'("si_status", ctypes.c_int),{MID}("si_code", ctypes.c_int),',
     "expect": [f"{ANSWERS}[exit3]", f"{ANSWERS}[kill]", f"{ANSWERS}[stop]", f"{ANSWERS}[cont]",
                "test_an_exit_is_seen_without_reaping_it_and_is_gone_once_reaped", HELD, STOPS],
     "on": "darwin"},
    {"name": "nothing to report read as a child", "file": WAITID,
     "old": "    if info.si_pid == 0:\n        return None\n", "new": "",
     "expect": [f"{ANSWERS}[run]", f"{ONE}[0]", f"{ONE}[-1]", f"{ONE}[-4242]",
                "test_the_c_librarys_call_is_tried_again_after_eintr_and_says_other_errors", STOPS],
     "on": "darwin"},
    {"name": "any child or a group's asked for", "file": WAITID, "old": "    if pid <= 0:\n",
     "new": "    if False:\n", "expect": [f"{ONE}[0]", f"{ONE}[-1]", f"{ONE}[-4242]"]},
    {"name": "EINTR taken as an error", "file": WAITID, "old": "        if err != errno.EINTR:\n",
     "new": "        if True:\n",
     "expect": ["test_the_c_librarys_call_is_tried_again_after_eintr_and_says_other_errors"], "on": "darwin"},
    {"name": "the C library's never used (macOS before 3.13 reaps at exit again)", "file": WAITID,
     "old": "AVAILABLE = _OWN is not None or _C is not None", "new": "AVAILABLE = _OWN is not None",
     "expect": [HELD, STOPS, "test_an_exit_between_the_two_looks_is_an_exit[exited-between]",
                "test_an_exit_between_the_two_looks_is_an_exit[no-exit-to-see]"], "on": "darwin"},
]
