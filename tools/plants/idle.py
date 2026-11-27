# SPDX-License-Identifier: Apache-2.0
"""Plants for --idle (HL-17.23).
Run: python3 tools/plant.py tools/plants/idle.py

Not planted: leaving process starts and ends out of the picture. Starting or
waiting for a process costs its parent CPU time, which the picture holds, so
no run could tell that plant apart."""

ARGS = ["tests/test_idle.py", "-k", "not record_says and not no_unit"]

IDLE, FULL, CANARY = "src/hlyn/idle.py", "src/hlyn/full.py", "src/hlyn/canary.py"
STUCK = "test_a_stuck_script_is_stopped_with_124_and_the_flag_named"
WORKS = "test_a_script_that_keeps_working_runs_to_its_end"
PIPE = "test_a_script_blocked_on_a_pipe_nobody_writes_is_stopped"
KEYS = "test_a_session_receiving_keystrokes_is_not_stopped"
WAITING = "test_the_same_session_left_waiting_is_stopped"
CONFINED = "test_a_process_seen_before_it_is_confined_is_counted_once_it_is"
FAILS = "test_a_scan_that_fails_is_taken_as_activity"

PLANTS = [
    {"name": "idle never checked", "file": FULL,
     "old": ("            quiet = self.idle.check(scan) if self.idle is not None and scan is not None"
             " else None\n"),
     "new": "            quiet = None\n", "expect": [STUCK, PIPE, WAITING]},
    {"name": "CPU time left out of the picture", "file": IDLE,
     "old": "        picture = frozenset((key, self.read(key[0])) for key in found)\n",
     "new": "        picture = frozenset(found)\n", "expect": [WORKS, KEYS]},
    {"name": "CPU time in clock ticks", "file": IDLE, "on": "linux",
     "old": "    if not threads:\n", "new": "    if True:\n", "expect": [WORKS, KEYS]},
    {"name": "a failed scan taken as an empty run", "file": IDLE,
     "old": "        if isinstance(found, str):  # can't tell: taken as active\n",
     "new": "        if isinstance(found, str):\n            found = []\n        if False:\n",
     "expect": [FAILS]},
    {"name": "a process not yet confined decided on at once", "file": CANARY, "on": "darwin",
     "old": "                if ours and lib.sandbox_check(pid, None, _CHECK_NONE) != 1:\n",
     "new": "                if False:\n", "expect": [CONFINED, WORKS, KEYS]},
]
