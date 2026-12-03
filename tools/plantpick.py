# SPDX-License-Identifier: Apache-2.0
"""Which plants files a change reaches, for CI's plants run (.github/workflows/plants.yml).

    python3 tools/plantpick.py [--since REF]     a JSON list of plants files' names

A plants file is picked when the change touches the plants file itself, a
file one of its plants edits, a test file in its ARGS, tests/conftest.py, or
tools/plant.py. That is not all that can make a plant stale: on 2026-12-03
three were, by new tests elsewhere catching the bug too and by a case added
to a test file another plants file runs (FINDINGS, "Plants"). So this is an
early warning on a push; the whole set runs every week and by hand.

With no REF, a REF that is all zeros (a new branch) or one this clone lacks
(a force push, a shallow clone), every plants file is picked, and the
reason is said on stderr: never fewer than the change might reach.
"""

from __future__ import annotations

import argparse
import json
import os
import runpy
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLANTS = os.path.join("tools", "plants")
EVERYTHING = ("tools/plant.py", "tests/conftest.py")  # a change to either can move every verdict


def names(root: str = ROOT) -> list[str]:
    """Every plants file, by name."""
    return sorted(name[:-3] for name in os.listdir(os.path.join(root, PLANTS)) if name.endswith(".py"))


def reaches(spec: dict, name: str) -> set[str]:
    """The files whose change can change this plants file's verdicts."""
    touched = {f"{PLANTS}/{name}.py"}
    touched |= {plant["file"] for plant in spec.get("PLANTS", [])}
    touched |= {arg.split("::")[0] for arg in spec.get("ARGS", []) if arg.split("::")[0].endswith(".py")}
    return touched


def changed(since: str, root: str = ROOT) -> list[str] | str:
    """The files changed since `since`, or why they can't be told."""
    if not since or set(since) == {"0"}:
        return "no earlier commit to compare with (a new branch, or a run by hand)"
    known = subprocess.run(["git", "cat-file", "-e", f"{since}^{{commit}}"], cwd=root, capture_output=True,
                           check=False)
    if known.returncode != 0:
        return f"{since} isn't in this clone (a force push, or a shallow clone)"
    done = subprocess.run(["git", "diff", "--name-only", since, "HEAD"], cwd=root, capture_output=True,
                          text=True, check=False)
    if done.returncode != 0:
        return f"git diff failed: {done.stderr.strip()}"
    return [line for line in done.stdout.splitlines() if line]


def pick(files: list[str] | str, root: str = ROOT) -> tuple[list[str], str]:
    """The plants files `files` reach, and why all if all."""
    every = names(root)
    if isinstance(files, str):
        return every, files
    hit = [path for path in files if path in EVERYTHING]
    if hit:
        return every, f"{hit[0]} changed"
    return [name for name in every
            if reaches(runpy.run_path(os.path.join(root, PLANTS, f"{name}.py")), name) & set(files)], ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="The plants files a change reaches, as JSON.")
    parser.add_argument("--since", default="", help="the commit to compare HEAD with (default: none, so all)")
    given = parser.parse_args(argv)
    picked, why = pick(changed(given.since))
    print(f"plants files picked: {len(picked)} of {len(names())}" + (f", all: {why}" if why else ""),
          file=sys.stderr)
    print(json.dumps(picked))
    return 0


if __name__ == "__main__":
    sys.exit(main())
