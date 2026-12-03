# SPDX-License-Identifier: Apache-2.0
"""Plants for what a run killed outright leaves (HL-17.15, HL-86, HL-99), macOS.
Run: python3 tools/plant.py tools/plants/sweep.py"""

ON = "darwin"  # its tests all run there only

ARGS = ["tests/test_sweep.py", "tests/test_oslog_lifeline.py"]

CANARY, CLI, OSLOG = "src/hlyn/canary.py", "src/hlyn/cli.py", "src/hlyn/core/oslog.py"
ALIVE = "            if owner is not None and same(owner[0], owner[1], lib):\n"
ENDS = ("            ended = [f\"{who.name} (pid {pid})\" for pid, who in told\n"
        "                     if send(pid, who, 9, lib, member=functools.partial(left.member, api=lib))]\n")
WAITS = "            if owner is None:\n"
STALE = "                    if time.time() - os.stat(folder).st_mtime < STALE:\n"
NAMES = "        said += f\", ending {programs} left frozen: {', '.join(done[:5])}\"\n"
CALLS = "        for said in canary.sweep():  # what runs killed outright left (T26)\n"
STREAM = "                [\"/bin/sh\", \"-c\", LIFELINE, LOG, \"stream\","

FROZEN = "test_a_killed_runs_frozen_program_and_folder_are_swept"
RUNNING = "test_a_running_runs_folder_and_programs_are_left_alone"
OLDER = "test_a_folder_without_an_owner_file_is_left_until_it_is_a_day_old"
SAYS = "test_a_run_says_what_it_swept"
KILLED = "test_a_run_killed_with_9_leaves_no_log_stream"


def plant(name, file, old, new, *expect):
    return {"name": name, "file": file, "old": old, "new": new, "expect": list(expect), "on": "darwin"}


PLANTS = [
    plant("a live run's folder swept", CANARY, ALIVE, "            if False:\n", RUNNING),
    plant("frozen programs not ended", CANARY, ENDS, "            ended = []\n", FROZEN, SAYS),
    plant("an older hlyn's folder swept at once", CANARY, WAITS, "            if False:\n", OLDER),
    # HL-99: a fresh ownerless folder (a run starting now) removed when it told nothing.
    plant("an ownerless folder waits only while it tells a program", CANARY, WAITS,
          "            if owner is None and told:\n", OLDER),
    plant("an ownerless folder never swept", CANARY, STALE, "                    if True:\n", OLDER),
    plant("no sweep before a run", CLI, CALLS, "        for said in []:\n", SAYS),
    plant("the row doesn't name what was ended", CANARY, NAMES, "        said += f\", ending {programs}\"\n",
          SAYS, FROZEN),
    plant("no lifeline for log stream", OSLOG, STREAM, "                [LOG, \"stream\",", KILLED),
]
