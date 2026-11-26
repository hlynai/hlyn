# SPDX-License-Identifier: Apache-2.0
"""Check that tests can fail: plant each known bug in a copy, and confirm the
tests named for it, and only those, fail.

A test that passes with the bug planted can't fail for that bug. Planting by
hand went wrong three ways (HL-17.12): an anchor that matched twice, a plant
with a syntax error read as "caught", and a plant that hung the run. So here:

- each plant's anchor must match exactly once, or nothing is run;
- the run with no plant must pass, or nothing else counts;
- a plant is **caught** only when exactly the tests it names fail (a test
  failing, read from pytest's own JUnit XML, not from its text);
- a test that errors, a collection error, nothing run, or a run past its
  deadline is **broken**: the plant, not the test, is wrong.

    python3 tools/plant.py tools/plants/stops.py [--root DIR] [--only NAME]

A plants file defines ARGS (pytest arguments: the tests to run) and PLANTS:
dicts of name, file (relative to the root), old, new, expect (the test
names that must fail, as JUnit names them: `test_x[case]`; one skipped on
this system is not expected to, one that doesn't exist is an error) and, for a plant
whose tests only one system runs, on ("linux" or "darwin"). Each plant
runs in a fresh copy of src/, tests/, pyproject.toml and the built native
libraries. Exit 0 when every plant is caught.
"""

from __future__ import annotations

import argparse
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COPIED = ("src", "tests", "pyproject.toml")
# The native libraries, built in the tree (tools/linuxtest.sh builds them):
# without them the copy can't confine, and every test that needs it skips.
BUILT = ("native/target/release/libhlyn.so", "native/report/target/release/libhlyn_report.so")


@dataclass
class Result:
    name: str
    verdict: str  # "passes" (no plant), "caught", "missed", "broken", "refused", "elsewhere"
    failed: list[str] = field(default_factory=list)
    why: str = ""


def outcomes(report: str) -> tuple[list[str], list[str], list[str], list[str]]:
    """The failed tests, the errored ones, those that ran and those skipped,
    from pytest's JUnit XML."""
    failed, errored, ran, skipped = [], [], [], []
    for case in ET.parse(report).iter("testcase"):  # noqa: S314 - written by pytest in this run, not input
        name = case.get("name", "?")
        if case.find("skipped") is not None:
            skipped.append(name)
            continue
        ran.append(name)
        if case.find("failure") is not None:
            failed.append(name)
        elif case.find("error") is not None:
            errored.append(name)
    return failed, errored, ran, skipped


def run_one(root: str, args: list[str], name: str, edit: dict | None, deadline: float) -> Result:
    """One run in a fresh copy, with `edit` (file, old, new) applied if given."""
    work = tempfile.mkdtemp(prefix="hlyn-plant-")
    try:
        for part in COPIED:
            source = os.path.join(root, part)
            if os.path.isdir(source):
                skip = shutil.ignore_patterns("__pycache__")
                shutil.copytree(source, os.path.join(work, part), ignore=skip)
            elif os.path.exists(source):
                shutil.copy(source, work)
        for part in BUILT:
            if os.path.exists(os.path.join(root, part)):
                os.makedirs(os.path.dirname(os.path.join(work, part)), exist_ok=True)
                shutil.copy(os.path.join(root, part), os.path.join(work, part))
        if edit is not None:
            path = os.path.join(work, edit["file"])
            with open(path) as fh:
                text = fh.read()
            count = text.count(edit["old"])
            if count != 1:
                why = f"its anchor matches {count} times in {edit['file']}, not once"
                return Result(name, "refused", why=why)
            with open(path, "w") as fh:
                fh.write(text.replace(edit["old"], edit["new"]))
        report = os.path.join(work, "report.xml")
        try:
            done = subprocess.run([sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q",
                                   f"--junitxml={report}", *args], cwd=work, capture_output=True, text=True,
                                  timeout=deadline, check=False,
                                  env={**os.environ, "PYTHONPATH": work + "/src"})
        except subprocess.TimeoutExpired:
            return Result(name, "broken", why=f"the run passed its deadline ({deadline:.0f} s)")
        if not os.path.exists(report):
            return Result(name, "broken", why=f"pytest wrote no report (exit {done.returncode}): "
                                              + (done.stdout + done.stderr)[-200:])
        failed, errored, ran, skipped = outcomes(report)
        if errored:
            return Result(name, "broken", failed, f"tests errored: {errored}")
        if done.returncode not in (0, 1) or not ran:
            return Result(name, "broken", failed, f"exit {done.returncode}, {len(ran)} tests ran")
        if edit is None:
            return Result(name, "passes" if not failed else "broken", failed,
                          "" if not failed else "the run with no plant fails")
        unknown = [test for test in edit.get("expect", []) if test not in ran + skipped]
        if unknown:
            return Result(name, "broken", failed, f"named tests that don't exist: {unknown}")
        # A named test skipped here (another system's) is not expected to fail here.
        expect = sorted(test for test in edit.get("expect", []) if test in ran)
        if not expect and edit.get("expect"):  # every named test skipped here: nothing could catch it
            return Result(name, "elsewhere", failed, "its tests were all skipped here")
        if sorted(failed) == expect:
            return Result(name, "caught", failed)
        return Result(name, "missed", failed, f"expected to fail: {expect}")
    finally:
        shutil.rmtree(work, ignore_errors=True)


def run(root: str, args: list[str], plants: list[dict], deadline: float = 300) -> list[Result]:
    """The run with no plant, then each plant; the plants only if it passes."""
    first = run_one(root, args, "no plant", None, deadline)
    if first.verdict != "passes":
        return [first]
    return [first, *(run_one(root, args, plant["name"], plant, deadline)
                     if plant.get("on", sys.platform) == sys.platform
                     else Result(plant["name"], "elsewhere", why=f"its tests run on {plant['on']}")
                     for plant in plants)]


def shown(result: Result) -> str:
    mark = {"passes": "ok", "caught": "ok", "missed": "MISSED", "broken": "BROKEN", "refused": "REFUSED",
            "elsewhere": "-"}
    row = f"{mark[result.verdict]:8} {result.name}: {result.verdict}"
    if result.failed:
        row += f"; failed {result.failed}"
    return row + (f"; {result.why}" if result.why else "")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Plant known bugs in a copy; the named tests must fail.")
    parser.add_argument("plants", help="a plants file defining ARGS and PLANTS")
    parser.add_argument("--root", default=ROOT, help="the tree to copy (default: this checkout)")
    parser.add_argument("--only", help="run only the plant with this name")
    parser.add_argument("--deadline", type=float, default=300, help="seconds each run may take")
    given = parser.parse_args(argv)
    spec = runpy.run_path(given.plants)
    plants = [p for p in spec["PLANTS"] if given.only in (None, p["name"])]
    if given.only and not plants:
        print(f"no plant named {given.only!r}", file=sys.stderr)
        return 2
    results = run(given.root, list(spec["ARGS"]), plants, given.deadline)
    for result in results:
        print(shown(result), flush=True)
    good = all(r.verdict in ("passes", "caught", "elsewhere") for r in results)
    good = good and len(results) == len(plants) + 1
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
