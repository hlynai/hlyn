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
this system is not expected to, one that doesn't exist is an error), may (tests
the bug fails only in some runs, a race: allowed to fail, never counted as the
catch) and, for a plant whose tests only one system runs, on ("linux" or
"darwin"). Each plant
runs in a fresh copy of src/, tests/, tools/, pyproject.toml and the built native
libraries. Exit 0 when every plant is caught.

`UNMANAGED = True` in a plants file runs its tests with no user manager to
ask (no XDG_RUNTIME_DIR or DBUS_SESSION_BUS_ADDRESS): where one runs, every
run has a cgroup that ends it whole (HL-116.2), and a plant in a layer below
it (the command's process group, the scans) is then caught by nothing and
reads as missed, or worse, a test of it passes for the cgroup's sake. A
lower layer's plants say so; the systemd bed then runs them as the root bed
does (found 2026-12-02: pgroup's plants were masked there).

`NEEDS = ("cgroup", ...)`: what the bed must have for the expects to hold,
as it says in HLYN_BED_HAS (tests/conftest.py fails a bed that says so and
hasn't). Elsewhere nothing is run and each plant is `elsewhere`: on another
bed its tests pass or fail for another reason, and a plant read there as
missed is the bed, not the test (found 2026-12-04: ending.py, written for
the systemd bed, "missed" on Docker's, which has no user manager).

`ON = "linux"` or `"darwin"`: every plant's `on`, for a file whose tests
all run on one system (a plant's own `on` wins). Where none applies, nothing
runs; a run whose every test skips stays broken, never inferred `elsewhere`.

`UNLESS = "why"`: computed in the plants file, a reason its plants can't be
read here that no bed word says (waitid.py: a Python with its own
os.waitid); non-empty, nothing runs and each plant is `elsewhere`, saying it.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COPIED = ("src", "tests", "tools", "pyproject.toml")  # tools: tests of the tools load them from the tree
# The native libraries, built in the tree (tools/linuxtest.sh builds them):
# without them the copy can't confine, and every test that needs it skips.
BUILT = ("native/target/release/libhlyn.so", "native/report/target/release/libhlyn_report.so")
# What a bed may say it has (HLYN_BED_HAS), as tests/conftest.py's own.
FEATURES = frozenset({"seal", "cgroup", "nproc", "namespaces", "quiet"})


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


def audit(root: str, spec: dict) -> list[str]:
    """What is wrong with a plants file against the tree as it is now,
    without running a test: a test file in ARGS that isn't there; a plant
    whose file isn't there, whose anchor doesn't match exactly once, whose
    edit changes nothing, or whose `on` is no system; an expected test no
    test file defines. Stale plants were found only by running them, three
    times in a day (2026-12-02): tests/test_plants.py runs this on every
    plants file, in CI and before a commit that touches src or the plants."""
    problems: list[str] = []
    tests_dir = os.path.join(root, "tests")
    defined: set[str] = set()
    cased: set[str] = set()  # parametrized: JUnit names only its cases, `test_x[case]`
    whole: set[str] = set()  # defined somewhere unparametrized (two files may share a name)
    for folder, _, names in os.walk(tests_dir):
        for name in names:
            if name.endswith(".py"):
                with open(os.path.join(folder, name)) as fh:
                    text = fh.read()
                here = set(re.findall(r"^\s*(?:async\s+)?def (test_\w+)\(", text, re.MULTILINE))
                decorated = r"^@pytest\.mark\.parametrize\((?:[^@]|@(?!pytest))*?^def (test_\w+)\("
                split = set(re.findall(decorated, text, re.MULTILINE | re.DOTALL))
                defined |= here
                cased |= split
                whole |= here - split
    for word in spec.get("NEEDS", ()):
        if word not in FEATURES:
            problems.append(f"NEEDS names {word!r}, which no bed says (HLYN_BED_HAS: {sorted(FEATURES)})")
    for arg in spec.get("ARGS", []):
        if arg.endswith(".py") and not os.path.exists(os.path.join(root, arg)):
            problems.append(f"ARGS names {arg}, which isn't there")
    for plant in spec.get("PLANTS", []):
        name, path = plant.get("name", "?"), os.path.join(root, plant.get("file", ""))
        if not os.path.isfile(path):
            problems.append(f"{name}: its file {plant.get('file')} isn't there")
            continue
        with open(path) as fh:
            text = fh.read()
        count = text.count(plant["old"])
        if count != 1:
            problems.append(f"{name}: its anchor matches {count} times in {plant['file']}, not once")
        elif path.endswith(".py"):
            try:  # planted, the module must still load: else every test of it errors, and that is the plant
                compile(text.replace(plant["old"], plant["new"]), path, "exec")
            except SyntaxError as exc:
                problems.append(f"{name}: planted, {plant['file']} doesn't compile: "
                                f"{exc.msg}, line {exc.lineno}")
        if plant["old"] == plant["new"]:
            problems.append(f"{name}: its edit changes nothing")
        if plant.get("on", spec.get("ON", "linux")) not in ("linux", "darwin"):
            problems.append(f"{name}: on {plant.get('on')!r} is no system it knows")
        for test in [*plant.get("expect", []), *plant.get("may", [])]:
            if test.split("[")[0] not in defined:
                problems.append(f"{name}: expects {test}, which no test file defines")
            elif "[" not in test and test in cased and test not in whole:
                problems.append(f"{name}: expects {test} whole, but it is parametrized: name each case")
            elif "[" in test and ("\\n" in test or len(test.split("[", 1)[1]) > 80):
                # pytest names such a case by its text in one version and `said0` in another (8.3 and
                # GitHub's, 2026-12-04): the expect then names a test that isn't there.
                problems.append(f"{name}: expects a case named by its text, {test[:60]}...: "
                                "give the cases ids")
    return problems


def judged(name: str, edit: dict, failed: list[str], ran: list[str], skipped: list[str]) -> Result:
    """A planted run's verdict from what failed, ran and was skipped: caught
    only when the expected tests that ran, and none but those and the `may`
    ones, failed."""
    named = [*edit.get("expect", []), *edit.get("may", [])]
    unknown = [test for test in named if test not in ran + skipped]
    if unknown:
        return Result(name, "broken", failed, f"named tests that don't exist: {unknown}")
    # A named test skipped here (another system's) is not expected to fail here.
    expect = sorted(test for test in edit.get("expect", []) if test in ran)
    if not expect and edit.get("expect"):  # every named test skipped here: nothing could catch it
        return Result(name, "elsewhere", failed, "its tests were all skipped here")
    if sorted(test for test in failed if test not in edit.get("may", [])) == expect:
        return Result(name, "caught", failed)
    return Result(name, "missed", failed, f"expected to fail: {expect}")


UNMANAGING = ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")  # no user manager can be asked without them


def _environ(work: str, unmanaged: bool) -> dict[str, str]:
    """The tests' environment: this one, the copy's source first; with
    `unmanaged`, no user manager to ask, and the bed no longer saying it has
    the cgroup tier (HLYN_BED_HAS, tests/conftest.py), which it then hasn't:
    said, it failed the collection (found on the systemd bed, 2026-12-03)."""
    env = {k: v for k, v in os.environ.items() if not (unmanaged and k in UNMANAGING)}
    if unmanaged and "HLYN_BED_HAS" in env:
        env["HLYN_BED_HAS"] = ",".join(w for w in env["HLYN_BED_HAS"].split(",") if w and w != "cgroup")
    return {**env, "PYTHONPATH": work + "/src"}


def run_one(root: str, args: list[str], name: str, edit: dict | None, deadline: float,
            unmanaged: bool = False) -> Result:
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
                                  env=_environ(work, unmanaged))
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
        return judged(name, edit, failed, ran, skipped)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def bed() -> frozenset[str]:
    """What this bed says it has (HLYN_BED_HAS, as tests/conftest.py reads it)."""
    return frozenset(word for word in os.environ.get("HLYN_BED_HAS", "").split(",") if word)


def run(root: str, args: list[str], plants: list[dict], deadline: float = 300,
        unmanaged: bool = False, needs: tuple[str, ...] = (), unless: str = "") -> list[Result]:
    """The run with no plant, then each plant; the plants only if it passes.
    Nothing where the bed lacks what the plants file `needs`, or `unless`."""
    lacking = sorted(set(needs) - bed())
    why = f"this bed hasn't {', '.join(lacking)} (HLYN_BED_HAS)" if lacking else unless
    if why:
        return [Result(plant["name"], "elsewhere", why=why) for plant in plants]
    if plants and all(plant.get("on", sys.platform) != sys.platform for plant in plants):
        # Said, not inferred from skips: a run whose every test skips is
        # broken (a Linux copy without the native library read as passing).
        return [Result(plant["name"], "elsewhere", why=f"its tests run on {plant['on']}") for plant in plants]
    first = run_one(root, args, "no plant", None, deadline, unmanaged)
    if first.verdict != "passes":
        return [first]
    return [first, *(run_one(root, args, plant["name"], plant, deadline, unmanaged)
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


def unfit(root: str, system: str = sys.platform) -> str:
    """Why this bed can't be trusted to show a plant caught, or "": with
    nothing said in HLYN_BED_HAS, a missing feature skips its tests instead
    of failing them; on Linux without the native libraries, every confined
    test skips. Either way plants read `elsewhere` and the run passes."""
    if "seal" not in bed():
        return "HLYN_BED_HAS doesn't say seal: a bed that can't confine skips the tests that would catch"
    if system == "linux":
        gone = [part for part in BUILT if not os.path.exists(os.path.join(root, part))]
        if gone:
            return f"not built: {', '.join(gone)} (cargo build --release in native/ and native/report/)"
    return ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Plant known bugs in a copy; the named tests must fail.")
    parser.add_argument("plants", help="a plants file defining ARGS and PLANTS")
    parser.add_argument("--root", default=ROOT, help="the tree to copy (default: this checkout)")
    parser.add_argument("--only", help="run only the plant with this name")
    parser.add_argument("--deadline", type=float, default=300, help="seconds each run may take")
    parser.add_argument("--ci", action="store_true",
                        help="refuse a bed that would pass by skipping: one that says nothing it has, or "
                             "Linux without the native libraries")
    parser.add_argument("--summary", help="write each plant's verdict here, as JSON")
    given = parser.parse_args(argv)
    if given.ci:
        missing = unfit(given.root)
        if missing:
            print(f"REFUSED  {missing}", file=sys.stderr)
            return 2
    spec = runpy.run_path(given.plants)
    problems = audit(given.root, spec)
    if problems:  # stale: nothing run, every problem said
        for problem in problems:
            print(f"STALE    {problem}", file=sys.stderr)
        return 2
    plants = [{"on": spec["ON"], **p} if "ON" in spec else p
              for p in spec["PLANTS"] if given.only in (None, p["name"])]
    if given.only and not plants:
        print(f"no plant named {given.only!r}", file=sys.stderr)
        return 2
    needs = tuple(spec.get("NEEDS", ()))
    results = run(given.root, list(spec["ARGS"]), plants, given.deadline, bool(spec.get("UNMANAGED")), needs,
                  str(spec.get("UNLESS", "")))
    for result in results:
        print(shown(result), flush=True)
    if given.summary:
        verdicts = [{"name": r.name, "verdict": r.verdict, "why": r.why} for r in results]
        with open(given.summary, "w") as fh:
            system = f"{sys.platform} {sys.version_info.major}.{sys.version_info.minor}"
            json.dump({"file": os.path.basename(given.plants), "system": system, "bed": sorted(bed()),
                       "results": verdicts}, fh)
    good = all(r.verdict in ("passes", "caught", "elsewhere") for r in results)
    good = good and len([r for r in results if r.name != "no plant"]) == len(plants)  # each plant said
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
