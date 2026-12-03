# SPDX-License-Identifier: Apache-2.0
"""Plants for the small disk's busy `hdiutil create`, tried again (HL-114).
Run: python3 tools/plant.py tools/plants/smalldisk.py"""

ARGS = ["tests/test_smalldisk.py"]

DISK = "tests/smalldisk.py"
MADE = "test_a_busy_create_is_tried_again_and_makes_the_image"
EVERY = "test_busy_every_time_fails_naming_each_try"
OTHER = "test_another_failure_is_not_tried_again"

PLANTS = [
    {"name": "busy is never tried again", "file": DISK,
     "old": '        if "Resource busy" not in words:\n', "new": "        if True:\n",
     "expect": [f"{MADE}[busy-twice]", f"{MADE}[busy-till-last]", EVERY], "on": "darwin"},
    {"name": "every failure tried again", "file": DISK,
     "old": '        if "Resource busy" not in words:\n', "new": "        if False:\n",
     "expect": [OTHER], "on": "darwin"},
    {"name": "the partial image left in the way", "file": DISK,
     "old": "            os.unlink(image)\n", "new": "            pass\n",
     "expect": [f"{MADE}[busy-twice]", f"{MADE}[busy-till-last]"], "on": "darwin"},
    {"name": "tried one time fewer", "file": DISK,
     "old": "    for _ in range(TRIES):\n", "new": "    for _ in range(TRIES - 1):\n",
     "expect": [f"{MADE}[busy-till-last]", EVERY], "on": "darwin"},
    {"name": "a success taken for a failure", "file": DISK,
     "old": "        if done.returncode == 0:\n            return\n",
     "new": "        if done.returncode == 0 and False:\n            return\n",
     "expect": [f"{MADE}[at-once]", f"{MADE}[busy-twice]", f"{MADE}[busy-till-last]"], "on": "darwin"},
]
