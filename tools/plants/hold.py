# SPDX-License-Identifier: Apache-2.0
"""Plants for the gate holding the command's exit on macOS (HL-117.1,
2026-12-02). Run on macOS: python3 tools/plant.py tools/plants/hold.py"""

ARGS = ["tests/test_leftovers.py", "tests/test_terminal.py", "tests/test_stops.py", "-k",
        "kill_lines or no_scan_finds or behind_a_gate or hosts or alone_stops or time_stop"]

GATE, CLI = "src/hlyn/gate.py", "src/hlyn/cli.py"
KILLS = "test_the_kill_lines_stop_a_kept_chain[behind-a-gate]"
BLIND = "test_a_chain_no_scan_finds_is_ended_by_its_process_group[behind-a-gate]"
DEAD = "test_behind_a_gate_a_group_no_longer_held_is_never_signalled"
TIME = "test_a_time_stop_ends_a_chain_in_the_commands_group[behind-a-gate]"
ALONE = "test_ctrl_z_sent_to_hlyn_alone_stops_the_whole_run[behind-a-gate]"

PLANTS = [
    {"name": "the gate reaps at once", "file": GATE, "old": "    elif hold is not None:\n",
     "new": "    elif False:\n", "expect": [KILLS, BLIND, TIME, f"{DEAD}[gate-left]", f"{DEAD}[gate-killed]",
                                         "test_behind_a_gate_hlyn_killed_while_the_gate_holds_lets_it_go"],
     "on": "darwin"},
    {"name": "the group never counted as held", "file": CLI,
     "old": "                return gate_child.held() and not gate_child.exited()\n",
     "new": "                return False\n", "expect": [KILLS, BLIND, TIME, f"{DEAD}[gate-left]"],
     "on": "darwin"},
    {"name": "a dead gate still counted as holding", "file": CLI,
     "old": "                return gate_child.held() and not gate_child.exited()\n",
     "new": "                return gate_child.held()\n", "expect": [f"{DEAD}[gate-killed]"], "on": "darwin"},
    {"name": "the gate never says the command's pid", "file": GATE,
     "old": "        os.write(hold, f\"{child}\\n\".encode())\n", "new": "        pass\n",
     "expect": [KILLS, BLIND, TIME, f"{DEAD}[gate-left]"], "on": "darwin"},
    {"name": "the gate doesn't stop with a stopped command", "file": GATE,
     "old": "        if taken is not None and forward:\n", "new": "        if False:\n",
     "expect": ["test_ctrl_z_fg_and_ctrl_c_at_an_interactive_shell[hosts]", ALONE], "on": "darwin"},
]
