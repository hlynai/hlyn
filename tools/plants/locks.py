# SPDX-License-Identifier: Apache-2.0
"""Plants for naming the git locks a stop left (HL-17.21, T8).
Run: python3 tools/plant.py tools/plants/locks.py"""

ARGS = ["tests/test_locks.py"]

LOCKS, CLI = "src/hlyn/locks.py", "src/hlyn/cli.py"
WHEN = "        if stopped and book is not None:\n            from . import locks\n"
NAMED = "test_a_lock_left_by_a_stopped_run_is_named_with_how_to_remove_it"
OLDER = "test_a_lock_older_than_the_run_is_not_named"
ITSELF = "test_a_run_that_ends_by_itself_names_no_lock"
BOUND = "test_locks_are_looked_for_in_the_folder_and_just_under_it"

PLANTS = [
    {"name": "any age named", "file": LOCKS, "old": "os.stat(path).st_mtime >= since and ",
     "new": "os.stat(path).st_mtime >= 0 and ", "expect": [OLDER]},
    {"name": "never looked for", "file": CLI, "old": WHEN,
     "new": "        if False:\n            from . import locks\n", "expect": [NAMED]},
    {"name": "looked for after every run", "file": CLI,
     "old": WHEN,
     "new": "        if book is not None:\n            from . import locks\n", "expect": [ITSELF]},
    {"name": "subfolders not looked into", "file": LOCKS,
     "old": "                    places.append(entry.path)\n",
     "new": "                    pass\n", "expect": [BOUND, NAMED]},
]
