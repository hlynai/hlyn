# SPDX-License-Identifier: Apache-2.0
"""Check the mutants.log tools/mutant.sh writes: every kill must name the test
that failed, every survivor must have run its tests to pytest's summary, and
every run must have ended as pytest ends (0, 1 or 2).

    python tools/mutant_log.py mutants.log

Prints one row per exit code, then each entry that proves nothing, and exits
1 if there is any: a kill counted for a missing interpreter or a crash is a
survivor hidden (2026-11-28: a macOS job's kills passed the same tests on a
Mac).
"""

from __future__ import annotations

import re
import sys
from collections import Counter


def entries(text: str) -> list[tuple[int, str]]:
    """(exit code, the entry's text) for each run in the log."""
    out = []
    for chunk in text.split("=== exit ")[1:]:
        code, _, rest = chunk.partition("\n")
        out.append((int(code), rest))
    return out


def unproven(code: int, rest: str) -> str | None:
    """Why this entry proves nothing, or None when it is sound."""
    if code not in (0, 1, 2):
        return f"exit {code} is not how pytest ends"
    if code == 0:
        # A survivor ran every test: pytest's summary says so. Without it the
        # run was cut short (a mutant calling os._exit(0) in the test process:
        # nproc, 2026-11-28) and survived nothing.
        # pytest frames it in "=" only on a terminal: "59 passed, 9 skipped in 9.85s".
        ran = re.search(r"^=* ?[0-9]+ passed[^\n]* in [0-9.]+s", rest, re.MULTILINE)
        return None if ran and not re.search(r"[0-9]+ (failed|error)", ran.group(0)) else \
            "exit 0 without pytest's summary of tests passed: the run ended early"
    named = [line for line in rest.splitlines() if line.startswith(("FAILED ", "ERROR "))]
    return None if named else "counted killed, but no test is named as failing"


def main(argv: list[str]) -> int:
    with open(argv[1], encoding="utf-8", errors="replace") as fh:
        found = entries(fh.read())
    counts = Counter(code for code, _ in found)
    print(f"{len(found)} runs: " + ", ".join(f"exit {code} x{n}" for code, n in sorted(counts.items())))
    bad = [(why, rest) for code, rest in found if (why := unproven(code, rest))]
    for why, rest in bad:
        print(f"✗ {why}:\n{rest.rstrip()}\n")
    return 1 if bad or not found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
