# SPDX-License-Identifier: Apache-2.0
"""Plants for a command macOS reported nothing from (HL-109). Run:
python3 tools/plant.py tools/plants/oslog_unheard.py"""

ARGS = ["tests/test_oslog_unheard.py"]

OSLOG, CLI = "src/hlyn/core/oslog.py", "src/hlyn/cli.py"
UNHEARD = "test_a_command_heard_from_not_at_all_is_said_to_be_unheard"
FINISHED = "test_a_command_that_finished_unheard_says_so_in_one_line"

PLANTS = [
    {"name": "the processes heard from not kept", "file": OSLOG,
     "old": "            self.heard.add(found.pid)\n", "new": "            pass\n",
     # Every command then unheard: the twin fails; the unheard ones say so as before.
     "expect": ["test_a_command_heard_from_says_nothing_more"], "on": "darwin"},
    {"name": "never asked whether the command was heard", "file": CLI,
     "old": "                and command not in ear.heard:\n", "new": "                and False:\n",
     "expect": [UNHEARD, FINISHED], "on": "darwin"},
    {"name": "a start that failed called unheard", "file": CLI,
     "old": " and not failed and command is not None \\\n", "new": " and command is not None \\\n",
     "expect": ["test_a_command_that_never_started_is_not_called_unheard"], "on": "darwin"},
    {"name": "a run that finished unheard says nothing", "file": "src/hlyn/report.py",
     "old": "        elif not code and self.unheard and self.why:\n", "new": "        elif False:\n",
     "expect": [FINISHED], "on": "darwin"},
]
