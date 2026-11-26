# SPDX-License-Identifier: Apache-2.0
"""tools/plant.py: a plant counts as caught only when exactly its named tests
fail; an anchor that doesn't match once, a plant that breaks the run, or a
run past its deadline is never read as caught."""

from __future__ import annotations

import importlib.util
import os
import sys
import textwrap

import pytest

_spec = importlib.util.spec_from_file_location(
    "plant", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "plant.py"))
assert _spec is not None and _spec.loader is not None
plant = importlib.util.module_from_spec(_spec)
sys.modules["plant"] = plant  # its dataclass looks itself up there
_spec.loader.exec_module(plant)

CODE = "def double(n):\n    return n * 2\n\n\ndef half(n):\n    return n // 2\n"
TESTS = textwrap.dedent("""
    from tiny import double, half

    def test_double():
        assert double(3) == 6

    def test_half():
        assert half(6) == 3
""")


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "tiny.py").write_text(CODE)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_tiny.py").write_text(TESTS)
    (tmp_path / "pyproject.toml").write_text("[tool.pytest.ini_options]\npythonpath = ['src']\n")
    return str(tmp_path)


def one(tree, old, new, expect, deadline=60.0):
    edit = {"name": "p", "file": "src/tiny.py", "old": old, "new": new, "expect": expect}
    results = plant.run(tree, ["tests"], [edit], deadline)
    print([plant.shown(r) for r in results])
    assert results[0].verdict == "passes"
    return results[1]


def test_a_plant_its_test_fails_for_is_caught(tree):
    got = one(tree, "n * 2", "n * 3", ["test_double"])
    assert (got.verdict, got.failed) == ("caught", ["test_double"])


def test_a_plant_no_test_fails_for_is_missed(tree):
    got = one(tree, "n * 2", "n + n", ["test_double"])
    assert got.verdict == "missed" and got.failed == []


def test_a_plant_that_fails_more_than_it_names_is_missed(tree):
    got = one(tree, CODE, CODE.replace("n * 2", "0").replace("n // 2", "0"), ["test_double"])
    assert got.verdict == "missed" and sorted(got.failed) == ["test_double", "test_half"]


@pytest.mark.parametrize(("old", "count"), [("n * 7", 0), ("return n", 2)])
def test_an_anchor_that_does_not_match_once_runs_nothing(tree, old, count):
    got = one(tree, old, "x", ["test_double"])
    assert got.verdict == "refused" and f"matches {count} times" in got.why


def test_a_plant_that_breaks_the_code_is_broken_not_caught(tree):
    got = one(tree, "n * 2", "n *", ["test_double", "test_half"])
    assert got.verdict == "broken"


def test_a_plant_that_hangs_is_broken_by_the_deadline(tree):
    sleeps = "import time\n    time.sleep(60)\n    return n * 2"
    got = one(tree, "return n * 2", sleeps, ["test_double"], deadline=5)
    assert got.verdict == "broken" and "deadline" in got.why


def test_with_the_run_failing_unplanted_no_plant_is_tried(tree):
    with open(os.path.join(tree, "src", "tiny.py"), "a") as fh:
        fh.write("\ndouble = half\n")
    results = plant.run(tree, ["tests"], [{"name": "p", "file": "src/tiny.py", "old": "n * 2", "new": "n * 3",
                                           "expect": ["test_double"]}])
    print([plant.shown(r) for r in results])
    assert len(results) == 1 and results[0].verdict == "broken"


def test_a_run_where_every_test_skips_is_broken_not_passing(tree):
    """As on Linux when the copy lacked the native library: nothing ran, so
    nothing was shown."""
    path = os.path.join(tree, "tests", "test_tiny.py")
    with open(path, "a") as fh:
        fh.write("\nimport pytest\npytestmark = pytest.mark.skip('nothing here can run')\n")
    results = plant.run(tree, ["tests"], [])
    print([plant.shown(r) for r in results])
    assert len(results) == 1 and results[0].verdict == "broken" and "0 tests ran" in results[0].why


def test_a_named_test_that_does_not_exist_is_an_error_not_a_pass(tree):
    got = one(tree, "n * 2", "n * 3", ["test_double", "test_tripple"])
    assert got.verdict == "broken" and "test_tripple" in got.why


def test_a_named_test_skipped_here_is_not_expected_to_fail(tree):
    """As a Linux-only test named in a plant run on macOS."""
    with open(os.path.join(tree, "tests", "test_tiny.py"), "a") as fh:
        fh.write("\nimport pytest\n\n@pytest.mark.skip('another system')\ndef test_elsewhere():\n    pass\n")
    got = one(tree, "n * 2", "n * 3", ["test_double", "test_elsewhere"])
    assert (got.verdict, got.failed) == ("caught", ["test_double"])


def test_a_plant_whose_tests_all_skip_here_is_not_called_caught(tree):
    """Nothing that ran could catch it: "elsewhere", never "caught"."""
    with open(os.path.join(tree, "tests", "test_tiny.py"), "a") as fh:
        fh.write("\nimport pytest\n\n@pytest.mark.skip('another system')\ndef test_elsewhere():\n    pass\n")
    got = one(tree, "n // 2", "n // 3", ["test_elsewhere"])
    assert got.verdict == "elsewhere"
