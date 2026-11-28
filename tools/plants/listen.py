# SPDX-License-Identifier: Apache-2.0
"""Plants for the proxy's port choice holding the ports it rejects (2026-11-28):
    python3 tools/plant.py tools/plants/listen.py"""

ARGS = ["tests/test_proxy.py::test_a_port_judged_taken_is_held_until_one_is_chosen"]

LISTEN = "src/hlyn/listen.py"
TEST = "test_a_port_judged_taken_is_held_until_one_is_chosen"

PLANTS = [
    {"name": "a rejected port closed at once (it can come straight back)", "file": LISTEN,
     "old": "            rejected.extend(bound)\n", "new": "            [sock.close() for sock in bound]\n",
     "expect": [TEST]},
    {"name": "the rejected ports never let go", "file": LISTEN,
     "old": "        for sock in rejected:\n            sock.close()\n", "new": "        pass\n",
     "expect": [TEST]},
]
