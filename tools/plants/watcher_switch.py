# SPDX-License-Identifier: Apache-2.0
"""Plants for the GIL switch interval while a watcher runs (HL-17.32, T19),
apart from watcher.py's: without it the overshoot test fails only some of
the time (measured: 6 of 15 runs past its margin on macOS, 5 of 15 on
Linux), and a plant must fail exactly its tests every time. So these run
the deterministic test alone:
    python3 tools/plant.py tools/plants/watcher_switch.py"""

SWITCHED = "test_the_switch_interval_is_lowered_while_watching_and_put_back"
ARGS = [f"tests/test_watcher.py::{SWITCHED}"]

WATCHER = "src/hlyn/watcher.py"

PLANTS = [
    {"name": "the switch interval left at 5 ms", "file": WATCHER,
     "old": "            if _running == 0 and sys.getswitchinterval() > SWITCH:",
     "new": "            if False:", "expect": [SWITCHED]},
    {"name": "the switch interval not put back", "file": WATCHER,
     "old": "                sys.setswitchinterval(_was.pop())\n", "new": "                _was.pop()\n",
     "expect": [SWITCHED]},
]
