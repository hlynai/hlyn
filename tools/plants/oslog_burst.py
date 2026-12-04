# SPDX-License-Identifier: Apache-2.0
"""Plants for a burst of refusals said to be incomplete (HL-91). Run:
python3 tools/plant.py tools/plants/oslog_burst.py"""

ARGS = ["tests/test_oslog_burst.py"]

OSLOG, USAGE, CLI = "src/hlyn/core/oslog.py", "src/hlyn/usage.py", "src/hlyn/cli.py"
COUNTED = "test_the_most_within_ten_ms_is_counted_exactly"
SAID = "test_a_burst_says_why_and_a_spaced_run_says_nothing"
RECORD = "test_the_record_says_why_its_refusals_may_be_short"
BURST = "test_a_burst_of_refusals_is_said_to_be_incomplete_in_the_report_and_the_record"
TWIN = "test_the_same_refusals_spaced_out_are_listed_without_a_note"

PLANTS = [
    {"name": "the listener never asks whether it was a burst", "file": OSLOG,
     "old": "            self.why = burst(self._times)\n", "new": "            pass\n",
     "expect": [BURST], "on": "darwin"},
    {"name": "the time of each refusal not kept", "file": OSLOG,
     "old": "                self._times.append(at)\n", "new": "                pass\n",
     "expect": [BURST], "on": "darwin"},
    {"name": "10 ms apart taken as together", "file": OSLOG,
     "old": "        while at - ordered[first] >= WINDOW:\n",
     "new": "        while at - ordered[first] > WINDOW:\n",
     "expect": [COUNTED]},
    {"name": "every run called a burst", "file": OSLOG,
     "old": "    if most < BURST:\n", "new": "    if most < 1:\n",
     # The burst test failed too on GitHub's macOS runner (plants.yml, 2026-12-04), not here:
     # unexplained (HL-119: does a burst there trip "fell behind" first?).
     "expect": [SAID, TWIN], "may": [BURST], "on": "darwin"},
    {"name": "the record not told", "file": USAGE,
     "old": "            row[\"refusals_incomplete\"] = self.unlisted\n", "new": "            pass\n",
     "expect": [RECORD, BURST], "on": "darwin"},
    {"name": "the launcher never hands the record the why", "file": CLI,
     "old": ("            spent.unlisted = ear.why or _deaf(ear, cmd)"
             "  # the record says it too, as the report does (HL-91)\n"),
     "new": "            pass\n",
     "expect": [BURST], "on": "darwin"},
]
