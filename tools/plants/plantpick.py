# SPDX-License-Identifier: Apache-2.0
"""Plants for CI's plants run: the picker (tools/plantpick.py), the bed
check (tools/plant.py --ci) and the coverage (tools/plantcover.py). Units
only, anywhere:
    python3 tools/plant.py tools/plants/plantpick.py"""

ARGS = ["tests/test_plantpick.py"]

PICK, PLANT, COVER = "tools/plantpick.py", "tools/plant.py", "tools/plantcover.py"
T = "tests/test_plantpick.py"
REACH = "test_a_push_picks_the_plants_files_it_reaches"
HARNESS = "test_a_change_to_the_harness_or_the_beds_picks_every_plants_file"
SINCE = "test_what_changed_since_a_known_commit_or_why_it_cant_be_told"
UNFIT = "test_ci_refuses_a_bed_that_would_pass_every_plant_by_skipping"
FAILS = "test_cover_fails_on_any_plant_not_caught_or_a_summary_unread"

PLANTS = [
    {"name": "the planted files reach nothing", "file": PICK,
     "old": '    touched |= {plant["file"] for plant in spec.get("PLANTS", [])}\n', "new": "",
     "expect": [f"{REACH}[planted-file]"]},
    {"name": "the tests reach nothing", "file": PICK,
     "old": '    touched |= {arg.split("::")[0] for arg in spec.get("ARGS", [])',
     "new": '    touched |= set() and {arg.split("::")[0] for arg in spec.get("ARGS", [])',
     "expect": [f"{REACH}[its-tests]"]},
    {"name": "the harness picks only what it reaches", "file": PICK,
     "old": "    if hit:\n        return every,", "new": "    if False:\n        return every,",
     "expect": [f"{HARNESS}[tools/plant.py]", f"{HARNESS}[tests/conftest.py]"]},
    {"name": "a new branch compared with nothing", "file": PICK,
     "old": 'if not since or set(since) == {"0"}:', "new": "if not since:", "expect": [SINCE]},
    {"name": "a commit this clone lacks taken as no change", "file": PICK,
     "old": "    if known.returncode != 0:\n", "new": "    if known.returncode != 0 and False:\n",
     "expect": [SINCE]},
    {"name": "any bed trusted", "file": PLANT, "old": '    if "seal" not in bed():', "new": "    if False:",
     "expect": [f"{UNFIT}[says-nothing]", f"{UNFIT}[no-seal]", "test_ci_refused_runs_nothing_and_exits_2"]},
    {"name": "Linux trusted unbuilt", "file": PLANT, "old": "        if gone:\n",
     "new": "        if False:\n", "expect": [f"{UNFIT}[linux-unbuilt]"]},
    {"name": "a missed plant passes the cover", "file": COVER,
     "old": 'bad += result["verdict"] in ("missed", "broken", "refused")',
     "new": 'bad += result["verdict"] in ("broken", "refused")', "expect": [f"{FAILS}[missed]"]},
    {"name": "an unread summary passes the cover", "file": COVER, "old": "            bad += 1\n", "new": "",
     "expect": [f"{FAILS}[unreadable]"]},
]
