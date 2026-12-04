# SPDX-License-Identifier: Apache-2.0
"""Plants for a start that fails, told as one message (the launcher's word on
`r`, read even when the exit is seen first). Run:
python3 tools/plant.py tools/plants/start.py"""

ARGS = ["tests/test_cli.py", "-k", "cannot_start or start_that_fails"]

CLI = "src/hlyn/cli.py"
SEEN_FIRST = "test_a_start_that_fails_is_told_even_when_its_exit_is_seen_first"

PLANTS = [
    {"name": "the word left unread when the exit is seen first", "file": CLI,
     "old": ("            with contextlib.suppress(BlockingIOError):\n"
             "                failed = bool(os.read(r, 1))\n"),
     # The older test sees the race only sometimes (13 in 20 on 3.11, 1 in 20 on 3.14): may.
     "new": "            pass\n", "expect": [SEEN_FIRST],
     "may": ["test_a_command_that_cannot_start_gets_one_message_not_a_hint"]},
    {"name": "a failed start never says so", "file": CLI,
     "old": "                os.write(w, b\"x\")\n", "new": "                pass\n",
     "expect": [SEEN_FIRST, "test_a_command_that_cannot_start_gets_one_message_not_a_hint"]},
]
