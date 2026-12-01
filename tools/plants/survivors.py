# SPDX-License-Identifier: Apache-2.0
"""Plants for what the run's cgroup still held after its kill being said
(HL-116.1, 2026-12-02). Run: python3 tools/plant.py tools/plants/survivors.py"""

ARGS = ["tests/test_tree_units.py", "tests/test_full_units.py",
        "-k", "survivor or grace_is or finish_ends or emergency"]

TREE, CLI, FULL = "src/hlyn/tree.py", "src/hlyn/cli.py", "src/hlyn/full.py"
HELD = "test_what_the_runs_cgroup_still_held_is_a_survivor"
LEFT, ERR = f"{HELD}[a-pid-left]", f"{HELD}[the-kill-refused]"
GRACE = "test_the_grace_is_10_seconds_then_the_run_is_ended"
FINISH = "test_finish_ends_what_the_command_left_once_after_a_stop"
EMERGENCY = "test_what_an_emergency_stop_could_not_end_is_named"


def said(indent: str, name: str) -> str:
    """full.py's 'could not be ended' line, naming `name` (survivors, or left)."""
    return (f"{indent}if ended is not None and ended.{name}:\n"
            f"{indent}    print(f\"hlyn: these could not be ended: {{', '.join(ended.{name})}}.\", "
            "file=sys.stderr)\n")


def finished(name: str) -> str:
    return (f"        if ended.{name}:\n"
            f"            print(f\"hlyn: these could not be ended: {{', '.join(ended.{name})}}.\", "
            "file=sys.stderr)\n")


NEXT = "            if ended is None or ended.why:\n"  # after the grace's line, not the emergency's

PLANTS = [
    {"name": "the cgroup's survivors never said", "file": TREE, "old": "        return [*self.left, *held]\n",
     "new": "        return list(self.left)\n", "expect": [LEFT, ERR, GRACE, FINISH, EMERGENCY]},
    {"name": "a refused kill read as a pid", "file": TREE,
     "old": "        held = [f\"pid {item}, still in the run's cgroup after its kill\" if item.isdigit()\n",
     "new": "        held = [f\"pid {item}, still in the run's cgroup after its kill\" if True\n",
     "expect": [ERR, FINISH]},
    {"name": "done ignores the cgroup", "file": TREE,
     "old": "        return not self.why and not self.survivors\n",
     "new": "        return not self.why and not self.left\n", "expect": [LEFT, ERR]},
    {"name": "the record keeps only the scan's", "file": CLI,
     "old": "        out[\"survivors\"] = done.survivors\n",
     "new": "        out[\"survivors\"] = done.left\n", "expect": [LEFT, ERR]},
    {"name": "the stop after the grace names only the scan's", "file": FULL,
     "old": said("            ", "survivors") + NEXT, "new": said("            ", "left") + NEXT,
     "expect": [GRACE]},
    {"name": "finish names only the scan's", "file": FULL,
     "old": finished("survivors"), "new": finished("left"), "expect": [FINISH]},
    {"name": "an emergency stop names only the scan's", "file": FULL,
     "old": said("        ", "survivors") + "\n    def hear",
     "new": said("        ", "left") + "\n    def hear",
     "expect": [EMERGENCY]},
]
