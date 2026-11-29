# SPDX-License-Identifier: Apache-2.0
"""Every timed assertion in the suite says why it holds on a busy machine.

Four timing bounds broke on GitHub's shared runners in one day (2026-11-29):
the CPU count, a read count, the watched-memory margin twice. Each was right
on a quiet machine and wrong on a loaded one. So an assertion that compares
a time it measured (`took < N`, `time.monotonic() - began < N`) must sit in
a test that either carries a `# timed:` line saying why the bound holds
under load (what the broken behaviour takes, against the bound), or runs
only where the bed says it is quiet (`@quiet`, HLYN_BED_HAS=quiet)."""

from __future__ import annotations

import ast
import glob
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
TIMED = re.compile(r"\b(took|elapsed|waited|spent|duration|again|bounded)\b\s*<|monotonic\(\)\s*-\s*\w+\s*<")


def _functions(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name.startswith("test_"):
            yield node


def unexplained(path: str) -> tuple[list[str], int]:
    """(timed assertions with no reason in their test, how many timed ones there are)."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    lines = text.splitlines()
    bad, seen = [], 0
    for fn in _functions(ast.parse(text)):
        body = lines[fn.lineno - 1:fn.end_lineno]
        quiet = any(isinstance(d, ast.Name) and d.id == "quiet" for d in fn.decorator_list)
        reasoned = quiet or any(line.strip().startswith("# timed:") for line in body)
        for number, line in enumerate(body, fn.lineno):
            if line.strip().startswith("assert") and TIMED.search(line):
                seen += 1
                if not reasoned:
                    bad.append(f"{os.path.basename(path)}:{number}: {line.strip()[:90]}")
    return bad, seen


def test_every_timed_assertion_says_why_it_holds_under_load():
    bad, seen = [], 0
    for path in sorted(glob.glob(os.path.join(HERE, "test_*.py"))):
        more, count = unexplained(path)
        bad += more
        seen += count
    print(f"{seen} timed assertions; unexplained: {bad}")
    assert seen >= 25  # the scan finds them, so it can't pass by finding none
    assert not bad, ("a timed assertion needs a '# timed:' line in its test (why the bound holds on a busy "
                     "machine), or @quiet:\n  " + "\n  ".join(bad))


def test_the_scan_catches_one_without_a_reason(tmp_path):
    """The twin: a planted timed assertion with no reason is found; with one,
    or under @quiet, it isn't."""
    bare = "def test_x():\n    took = 1\n    assert took < 2\n"
    reasoned = "def test_x():\n    took = 1\n    # timed: the bug takes for ever\n    assert took < 2\n"
    quiet = "@quiet\ndef test_x():\n    took = 1\n    assert took < 2\n"
    for name, text, want in (("bare", bare, 1), ("reasoned", reasoned, 0), ("quiet", quiet, 0)):
        path = tmp_path / f"test_{name}.py"
        path.write_text(text)
        bad, seen = unexplained(str(path))
        print(name, bad, seen)
        assert seen == 1 and len(bad) == want
