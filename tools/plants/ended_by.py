# SPDX-License-Identifier: Apache-2.0
"""Plants for the report saying which tier ended what the command left
(HL-116): the scans, with why there was no cgroup, or nothing more for the
cgroup. The end-to-end cases need both beds:
    python3 tools/plant.py tools/plants/ended_by.py
    tools/linuxtest.sh --sh 'python3 tools/plant.py tools/plants/ended_by.py'
    tools/sdtest.sh --sh 'python3 tools/plant.py tools/plants/ended_by.py'"""

import os

# Where the bed has the run's cgroup (HLYN_BED_HAS, tests/conftest.py, which
# fails a bed that says so and hasn't), the user-manager case is ended by it
# and says nothing more; elsewhere (Docker) it is the scans, as the other case.
CGROUP = "cgroup" in os.environ.get("HLYN_BED_HAS", "").split(",")

CLI, REPORT = "src/hlyn/cli.py", "src/hlyn/report.py"
SAID = "test_programs_ended_by_scans_say_a_chain_could_outrun_them"
E2E = "test_programs_ended_by_scans_are_said_so_and_by_the_cgroup_not"
RECORD = "test_the_record_says_which_tier_ends_the_runs_programs"
ARGS = ["tests/test_report.py", f"tests/test_leftovers.py::{E2E}", f"tests/test_leftovers.py::{RECORD}"]
MANAGED = [] if CGROUP else [f"{E2E}[user-manager]"]  # the note there only where the scans ended it

PLANTS = [
    {"name": "the scans never said", "file": REPORT, "old": 'if got.get("ended_by") == "scans":',
     "new": "if False:", "expect": [f"{SAID}[by-scans]", f"{SAID}[by-scans-no-reason]",
                                    f"{E2E}[no-user-manager]", *MANAGED]},
    # Only where the cgroup ended them does the twin tell this apart: the systemd bed.
    {"name": "said for the cgroup too", "file": REPORT, "old": 'if got.get("ended_by") == "scans":',
     "new": 'if got.get("ended_by"):',
     "expect": [f"{SAID}[by-the-cgroup]", *([f"{E2E}[user-manager]"] if CGROUP else [])]},
    {"name": "said where none were ended", "file": REPORT,
     "old": '            if got.get("ended_by") == "scans":',
     "new": '        if got.get("ended_by") == "scans":', "expect": [f"{SAID}[none-ended]"]},
    {"name": "no reason given", "file": REPORT, "old": 'why = got.get("cgroup_why") or "none here"',
     "new": 'why = "none here"', "expect": [f"{SAID}[by-scans]", f"{E2E}[no-user-manager]", *MANAGED]},
    {"name": "the report never told the tier", "file": CLI,
     "old": "**_ended(ending(leftovers)), **_tier_said(adopting, joined, unended)}",
     "new": "**_ended(ending(leftovers))}", "expect": [f"{E2E}[no-user-manager]", *MANAGED]},
    {"name": "the tier told backwards", "file": CLI,
     "old": '    if joined is not None:\n        return {"ended_by": "cgroup"}',
     "new": '    if joined is None:\n        return {"ended_by": "cgroup"}',
     "expect": [f"{RECORD}[by-default]", f"{RECORD}[keep-running]", f"{RECORD}[no-user-manager]",
                f"{E2E}[no-user-manager]", f"{E2E}[user-manager]"]},
]
