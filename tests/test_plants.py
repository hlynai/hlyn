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
                   "may-renamed: expects test_gone_too, which no test file defines"]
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
