# SPDX-License-Identifier: Apache-2.0
"""Plants for not trusting one empty scan of what the command left (HL-89).
Run: python3 tools/plant.py tools/plants/chains.py

The end-to-end tests (test_leftovers' chain and its --keep-running twin) see
a single scan miss a chain only about 1 run in 10, on Linux: a plant there
would be caught only sometimes. These plants are caught by the units, every
time."""

ARGS = ["tests/test_tree_units.py", "-k", "looks_again or own_check or adopted or test_end"]

TREE = "src/hlyn/tree.py"
LOOKS = "test_end_looks_again_before_believing_nothing_is_left"
UNSURE = "test_end_stops_the_run_when_its_own_check_is_unsure"
ADOPTED = "test_adopted_is_any_child_but_a_helper"


def plant(name, file, old, new, *expect):
    return {"name": name, "file": file, "old": old, "new": new, "expect": list(expect)}


PLANTS = [
    plant("one empty scan is believed", TREE, "    for _ in range(looks):\n", "    for _ in range(0):\n",
          LOOKS + "[three]", LOOKS + "[four]"),
    plant("its own check is never asked", TREE, "        if unsure is None or not unsure():\n",
          "        if True:\n", UNSURE + "[an-orphan-is-there]"),
    plant("an exited orphan, or one gone since listed, isn't counted", TREE,
          "        if got is None or not helpers.mine(kid, got[2], None):",
          "        if got is not None and got[1] != \"Z\" and not helpers.mine(kid, got[2], None):",
          ADOPTED + "[an-exited-orphan]", ADOPTED + "[gone-since-listed]",
          # HL-118's test of the launcher's held child, an exited one too.
          "test_adopted_leaves_out_the_launchers_held_child[only-the-held-child]"),
]
