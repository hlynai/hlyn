# SPDX-License-Identifier: Apache-2.0
"""Plants for putting the terminal back (HL-17.13). Run:
python3 tools/plant.py tools/plants/putback.py"""

ARGS = ["tests/test_putback.py"]

CLI, TERM, REPORT = "src/hlyn/cli.py", "src/hlyn/terminal.py", "src/hlyn/report.py"
WHEN = "        if held is not None and ended:\n"
ENDED = "        ended = not finished or (not failed and os.WIFSIGNALED(status)) or ("
LEAVE = "        leave = b\"\".join(b\"\\x1b[?%dl\" % n for n in SCREENS if on.get(n))\n"
RESTORE = "        termios.tcsetattr(saved.fd, termios.TCSADRAIN, saved.settings)\n"

STOPPED = "test_a_stopped_tui_leaves_the_terminal_as_it_was[plain]"
INSIDE = "test_a_stopped_tui_leaves_the_terminal_as_it_was[namespace]"
UNANSWERED = "test_a_terminal_that_doesnt_answer_keeps_its_screen_and_is_told_what_to_do"
BY_ITSELF = "test_a_command_that_ends_by_itself_is_not_touched"
KILLED = "test_a_command_killed_by_a_signal_gets_its_terminal_back"


def plant(name, file, old, new, *expect, on=None):
    found = {"name": name, "file": file, "old": old, "new": new, "expect": list(expect)}
    return {**found, "on": on} if on else found


PLANTS = [
    plant("never put back", CLI, WHEN, "        if False:\n", STOPPED, INSIDE, UNANSWERED, KILLED),
    plant("put back after every run", CLI, WHEN, "        if held is not None:\n", BY_ITSELF),
    plant("not after a signal", CLI, ENDED, "        ended = not finished or (", KILLED),
    plant("leave the screen unasked", TERM, LEAVE, LEAVE.replace(" if on.get(n)", ""), UNANSWERED),
    plant("settings not put back", TERM, RESTORE, "", STOPPED, INSIDE, UNANSWERED, KILLED),
    plant("harmless modes not reset", TERM, "        os.write(saved.fd, leave + SAFE)\n",
          "        os.write(saved.fd, leave)\n", STOPPED, INSIDE, UNANSWERED, KILLED),
    plant("no word when unsure", REPORT, "        if not unsure:\n            return []\n",
          "        if True:\n            return []\n", UNANSWERED),
]
