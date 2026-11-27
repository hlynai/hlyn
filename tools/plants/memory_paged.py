# SPDX-License-Identifier: Apache-2.0
"""Plants for macOS's proportional share counting pages paged out (HL-101).
Run on the Mac:
    python3 tools/plant.py tools/plants/memory_paged.py

Only the unit test runs: the end-to-end tests catch it only when the Mac
happens to page the run out (1 run in 15, measured), so they'd make the
verdict depend on memory pressure."""

ARGS = ["tests/test_memory_mac.py::test_the_proportional_share_counts_pages_paged_out"]

MEMORY = "src/hlyn/memory.py"
TEST = "test_the_proportional_share_counts_pages_paged_out"
SUM = ("        pages += info.private_pages_resident"
       " + (info.shared_pages_resident + info.pages_swapped_out) / sharers\n")

PLANTS = [
    {"name": "resident pages only (the HL-101 bug)", "file": MEMORY, "old": SUM,
     "new": "        pages += info.private_pages_resident + info.shared_pages_resident / sharers\n",
     "expect": [f"{TEST}[paged-out]", f"{TEST}[paged-out-shared]", f"{TEST}[resident-and-shared]"],
     "on": "darwin"},
    {"name": "paged-out pages not divided by the sharers", "file": MEMORY, "old": SUM,
     "new": "        pages += info.private_pages_resident + info.shared_pages_resident / sharers"
            " + info.pages_swapped_out\n",
     "expect": [f"{TEST}[paged-out-shared]", f"{TEST}[resident-and-shared]"], "on": "darwin"},
    {"name": "private pages divided by the sharers", "file": MEMORY, "old": SUM,
     "new": "        pages += (info.private_pages_resident + info.shared_pages_resident"
            " + info.pages_swapped_out) / sharers\n",
     "expect": [f"{TEST}[private-not-divided]"],
     "on": "darwin"},
]
