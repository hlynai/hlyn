# SPDX-License-Identifier: Apache-2.0
"""Plants for the record's full disk stopping the run (HL-85), as touched by
--time (HL-17.22): the bug of 2026-11-27, when hlyn's own records were never
pointed at the --log file (FINDINGS).
Run: python3 tools/plant.py tools/plants/log_full.py"""

ARGS = ["tests/test_record_full.py", "-k", "json_says_what_became_of_the_record"]

CLI = "src/hlyn/cli.py"
STOPPED = "test_json_says_what_became_of_the_record[stopped]"
CONTINUED = "test_json_says_what_became_of_the_record[continued]"

PLANTS = [
    {"name": "the record unhooked when --log is given", "file": CLI,
     "old": ("        _log(plan)\n        usage.limits(chosen.rows())\n"
             "    elif chosen.time is not None:\n"),
     "new": "    elif chosen.time is not None:\n", "expect": [STOPPED, CONTINUED]},
]
