# SPDX-License-Identifier: Apache-2.0
"""Check that a mutation job's unmutated run (baseline.log, pytest -vv) ran
the tests that decide its module: a mutant "survives" only against tests
that ran, so a module whose deciding tests were skipped on this runner would
score every mutant they decide as a survivor, and one they would kill as
nothing at all.

    python tools/baseline_ran.py baseline.log ENTRY...

An ENTRY is a test file (every test in it must have passed), a test id or
its prefix, `tests/x.py::name` (each test it names, parameters and all, must
have passed), or `-tests/x.py::name`, left out of the file entries (a test
that runs on another bed, said in the workflow). Each entry must match at
least one test. Read from the per-test lines of -vv, not the summary: a
skip's summary line names where the skip was called (tests/smalldisk.py),
not the test it skipped. Prints one row per entry; exits 1 if any falls
short.
"""

from __future__ import annotations

import re
import sys

LINE = re.compile(r"^(tests/\S+?::\S+) (PASSED|FAILED|ERROR|SKIPPED|XFAIL|XPASS)\b", re.MULTILINE)


def outcomes(text: str) -> dict[str, str]:
    """Each test id the log ran and how it ended (its last outcome)."""
    return {node: how for node, how in LINE.findall(text)}


def check(text: str, entries: list[str]) -> list[str]:
    """One row per entry: what it matched and whether every match passed."""
    ran = outcomes(text)
    left = {entry[1:] for entry in entries if entry.startswith("-")}
    rows = []
    for entry in entries:
        if entry.startswith("-"):
            rows.append(f"left out  {entry[1:]} (runs on another bed)")
            continue
        if entry.endswith(".py"):
            matched = [n for n in ran if n.split("::", 1)[0] == entry and not any(
                n == out or n.startswith(out + "[") for out in left)]
        else:
            matched = [n for n in ran if n == entry or n.startswith(entry + "[")]
        short = sorted(f"{n} {ran[n]}" for n in matched if ran[n] != "PASSED")
        if not matched:
            rows.append(f"MISSING   {entry}: no test of it ran")
        elif short:
            rows.append(f"SHORT     {entry}: {len(matched) - len(short)} of {len(matched)} passed; "
                        + "; ".join(short))
        else:
            rows.append(f"ran       {entry}: {len(matched)} of {len(matched)} passed")
    return rows


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[0], encoding="utf-8", errors="replace") as fh:
        rows = check(fh.read(), argv[1:])
    print("\n".join(rows))
    bad = [row for row in rows if row.startswith(("MISSING", "SHORT"))]
    if bad:
        print(f"{len(bad)} of {len(rows)} entries short: this module isn't scored on this runner")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
