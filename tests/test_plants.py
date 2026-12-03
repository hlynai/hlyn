# SPDX-License-Identifier: Apache-2.0
"""Every plants file still fits the code (tools/plant.py `audit`).

A plant whose anchor no longer matches, or matches twice, or that expects a
test since renamed, is found only when someone runs it, often on another
machine much later: three times on 2026-12-02 (an anchor matching twice
after 1e77e1c; HOLD's anchor after the waitid change; expect lists missing
tests added since). This reads each one against the tree as it is, without
running any test, so CI and the pre-commit hook catch it in the change
that breaks it."""

from __future__ import annotations

import os
import pathlib
import runpy

import pytest
from conftest import SRC

ROOT = os.path.dirname(SRC)
TOOL = runpy.run_path(os.path.join(ROOT, "tools", "plant.py"))
FILES = sorted(pathlib.Path(ROOT, "tools", "plants").glob("*.py"))


@pytest.mark.parametrize("path", FILES, ids=[f.stem for f in FILES])
def test_each_plants_file_fits_the_code_as_it_is(path):
    problems = TOOL["audit"](ROOT, runpy.run_path(str(path)))
    print(f"{path.name}: {problems or 'fits'}")
    assert problems == []


def test_the_audit_finds_each_kind_of_staleness_and_passes_a_good_plant(tmp_path):
    """The twin: a good plant passes; each kind of stale one is named."""
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text(
        "def test_here():\n    pass\n\n\n"
        "@pytest.mark.parametrize('a', [1, 2])\ndef test_cases(a):\n    pass\n")
    (tmp_path / "m.py").write_text("a = 1\nb = 1\nb = 1\n")
    good = {"name": "good", "file": "m.py", "old": "a = 1\n", "new": "a = 2\n", "expect": ["test_here[case]"]}
    spec = {"ARGS": ["tests/test_x.py", "tests/test_gone.py"], "PLANTS": [
        good,
        {**good, "name": "twice", "old": "b = 1\n"},
        {**good, "name": "none", "old": "c = 1\n"},
        {**good, "name": "same", "new": "a = 1\n"},
        {**good, "name": "nowhere", "file": "gone.py"},
        {**good, "name": "renamed", "expect": ["test_gone"]},
        {**good, "name": "system", "on": "windows"},
        {**good, "name": "whole", "expect": ["test_cases"]},
        {**good, "name": "by-case", "expect": ["test_cases[1]"]},
        {**good, "name": "may-renamed", "may": ["test_gone_too"]},
        {**good, "name": "no-compile", "file": "m.py", "new": "a = (\n"},
    ]}
    got = TOOL["audit"](str(tmp_path), spec)
    print("\n".join(got))
    assert got == ["ARGS names tests/test_gone.py, which isn't there",
                   "twice: its anchor matches 2 times in m.py, not once",
                   "none: its anchor matches 0 times in m.py, not once",
                   "same: its edit changes nothing",
                   "nowhere: its file gone.py isn't there",
                   "renamed: expects test_gone, which no test file defines",
                   "system: on 'windows' is no system it knows",
                   "whole: expects test_cases whole, but it is parametrized: name each case",
                   "may-renamed: expects test_gone_too, which no test file defines",
                   "no-compile: planted, m.py doesn't compile: '(' was never closed, line 1"]
    assert TOOL["audit"](str(tmp_path), {"ARGS": [], "PLANTS": [good]}) == []


@pytest.mark.parametrize(("failed", "verdict"), [
    (["test_a"], "caught"),
    (["test_a", "test_racy"], "caught"),  # the racy one failed this time: still caught
    (["test_racy"], "missed"),  # only the racy one: the catch is the expected one
    (["test_a", "test_other"], "missed"),  # one neither expected nor may
    ([], "missed"),
], ids=["expected", "with-racy", "racy-alone", "another", "none"])
def test_a_may_test_can_fail_or_not_but_never_counts_as_the_catch(failed, verdict):
    edit = {"expect": ["test_a"], "may": ["test_racy"]}
    got = TOOL["judged"]("p", edit, failed, ["test_a", "test_racy", "test_other"], [])
    print(f"failed {failed}: {got.verdict} {got.why}")
    assert got.verdict == verdict


@pytest.mark.parametrize(("has", "ran"), [("seal", False), ("seal,cgroup", True)], ids=["lacking", "has-it"])
def test_a_bed_lacking_what_a_plants_file_needs_runs_nothing_and_says_why(monkeypatch, tmp_path, has, ran):
    """NEEDS: on a bed without it, the expects can't hold, so no plant is
    run and each is `elsewhere`, naming what the bed lacks. The twin: with
    it, the runs start (here in an empty tree, so the plant-free run breaks:
    proof that it ran)."""
    monkeypatch.setenv("HLYN_BED_HAS", has)
    plants = [{"name": "p", "file": "m.py", "old": "a", "new": "b", "expect": ["test_a"]}]
    got = TOOL["run"](str(tmp_path), ["tests"], plants, 60, False, ("cgroup",))
    print([TOOL["shown"](result) for result in got])
    if ran:
        assert [r.name for r in got] == ["no plant"] and got[0].verdict == "broken"
    else:
        said = [(r.name, r.verdict, r.why) for r in got]
        assert said == [("p", "elsewhere", "this bed hasn't cgroup (HLYN_BED_HAS)")]


def test_needs_names_only_what_a_bed_can_say():
    """A word tests/conftest.py doesn't know would never be said, so the
    plants file would never run anywhere: the audit names it. The features
    are conftest's own."""
    import conftest

    assert TOOL["FEATURES"] == conftest.FEATURES
    got = TOOL["audit"](ROOT, {"NEEDS": ("cgroups",), "ARGS": [], "PLANTS": []})
    print(got)
    assert got == ["NEEDS names 'cgroups', which no bed says (HLYN_BED_HAS: "
                   "['cgroup', 'namespaces', 'nproc', 'quiet', 'seal'])"]
    assert TOOL["audit"](ROOT, {"NEEDS": ("cgroup",), "ARGS": [], "PLANTS": []}) == []


@pytest.mark.parametrize("skips", [True, False], ids=["every-test-skips", "a-test-runs"])
def test_a_plants_file_whose_tests_all_skip_here_is_elsewhere_not_broken(tmp_path, skips):
    """Another system's plants file (macOS's memory watcher on Linux): its
    tests all skip, so its plants are `elsewhere`, said why, not one broken
    run (the first CI plants run read 7 files so). The twin: with a test that
    runs, the plants run."""
    (tmp_path / "tests").mkdir()
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "m.py").write_text("a = 1\n")
    mark = "@pytest.mark.skip(reason='another system')\n" if skips else ""
    (tmp_path / "tests" / "test_x.py").write_text(f"import pytest\n\n\n{mark}def test_a():\n    pass\n")
    plants = [{"name": "p", "file": "src/m.py", "old": "a = 1", "new": "a = 2", "expect": ["test_a"]}]
    got = TOOL["run"](str(tmp_path), ["tests/test_x.py"], plants, 60)
    print([TOOL["shown"](result) for result in got])
    if skips:
        said = [(r.name, r.verdict, r.why) for r in got]
        assert said == [("p", "elsewhere", "all 1 of its tests skip here")]
    else:
        assert [(r.name, r.verdict) for r in got] == [("no plant", "passes"), ("p", "missed")]


def test_a_plants_file_that_says_why_not_here_runs_nothing():
    """UNLESS: a reason no bed word says (a Python with its own os.waitid):
    nothing runs, each plant `elsewhere` with it. The twin, empty: the
    lacking-bed test above shows the runs starting."""
    plants = [{"name": "p", "file": "m.py", "old": "a", "new": "b", "expect": ["test_a"]}]
    got = TOOL["run"]("/nonexistent", ["tests"], plants, 60, False, (), "a Python with its own os.waitid")
    print([TOOL["shown"](result) for result in got])
    said = [(r.name, r.verdict, r.why) for r in got]
    assert said == [("p", "elsewhere", "a Python with its own os.waitid")]
