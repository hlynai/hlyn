# SPDX-License-Identifier: Apache-2.0
"""No wait in hlyn's code takes a child it didn't name.

The launcher holds its own child (the command, or its gate) exited but
unreaped while it ends what the run left (`pgroup`, HL-89): held, that child's
process group can't become another's. A wildcard wait takes it, and the run's
last wait fails with ECHILD: `hlyn` exited 1 with a traceback (`tree.reap(0)`
in the --keep-running count, 1 of 4 runs on the root bed, 2026-12-01), and an
orphan check counted it as a leftover. Reaping the run's orphans as they exit
(HL-115) is where the next one would be written.

Two checks stop it. The type: `tree.reap` and `tree.adopted` take a
`tree.Held`, so `reap(0)` fails mypy. This file: every `wait`, `wait3`,
`waitpid`, `wait4` and `waitid` call (`os.`) in `src/hlyn` names one child, never all
(-1), a group (0 or below, `P_PGID`) or any (`P_ALL`), no `waitid.child` (the
C library's waitid where Python has none, HL-117) is asked for 0 or below, and
no `Held` is made from 0 or below; but where `ALLOWED` says why.
"""

from __future__ import annotations

import ast
import pathlib

from conftest import SRC

# (file, function): why a wildcard wait is right there.
ALLOWED = {
    ("procns.py", "_be_init"): "pid 1 of the run's own pid namespace: every process there is its own to reap",
    ("procns.py", "_last"): "pid 1 again, waiting for what the namespace left as it ends",
}

_ANY = {"wait", "wait3"}  # these take any child, always
_BY_PID = {"waitpid", "wait4"}  # the first argument: -1 any child, 0 or below a group
_IDTYPES = {"P_ALL", "P_PGID"}  # waitid: any child, or a group


def _number(node: ast.expr) -> int | None:
    """A literal int, signed, or None if not one."""
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _number(node.operand)
        return None if inner is None else -inner
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    return None


def _name(func: ast.expr) -> str:
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ""


def _os(func: ast.expr) -> str:
    """The name of an `os.` function called, else "" (a `Popen.wait` isn't one)."""
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "os":
        return func.attr
    return ""


def _waitid(func: ast.expr) -> bool:
    """A call of `waitid.child`, hlyn's own waitid for one child."""
    return (isinstance(func, ast.Attribute) and func.attr == "child" and isinstance(func.value, ast.Name)
            and func.value.id == "waitid")


def wildcards(source: str, filename: str) -> list[tuple[str, int, str, str]]:
    """Every wait that takes a child it didn't name, and every Held made from
    no pid: (file, line, function, the call's text)."""
    tree = ast.parse(source, filename)
    found: list[tuple[str, int, str, str]] = []

    def visit(node: ast.AST, where: str) -> None:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            where = node.name
        if isinstance(node, ast.Call):
            call, args = _os(node.func), node.args
            first = _number(args[0]) if args else None
            bad = (call in _ANY
                   or (call in _BY_PID and first is not None and first <= 0)
                   or (call == "waitid" and bool(args) and _name(args[0]) in _IDTYPES)
                   or (_name(node.func) == "Held" and first is not None and first <= 0)
                   or (_waitid(node.func) and first is not None and first <= 0))
            if bad:
                found.append((filename, node.lineno, where, ast.unparse(node)))
        for child in ast.iter_child_nodes(node):
            visit(child, where)

    visit(tree, "<module>")
    return found


def test_no_wait_in_hlyn_takes_a_child_it_didnt_name():
    found = []
    for path in sorted(pathlib.Path(SRC, "hlyn").rglob("*.py")):
        found += wildcards(path.read_text(), path.name)
    allowed = [f for f in found if (f[0], f[2]) in ALLOWED]
    wrong = [f for f in found if (f[0], f[2]) not in ALLOWED]
    for f in found:
        print(f"{'allowed' if f in allowed else 'WRONG  '} {f[0]}:{f[1]} in {f[2]}: {f[3]}")
    # Each allowed place still has its wildcard: one that no longer does is
    # a stale entry that would let a new one in unseen.
    assert sorted({(f[0], f[2]) for f in allowed}) == sorted(ALLOWED)
    assert wrong == []


PLANTED = [
    ("os.wait()", 1),
    ("os.wait3(0)", 1),
    ("os.waitpid(-1, os.WNOHANG)", 1),
    ("os.waitpid(0, 0)", 1),
    ("os.wait4(-1, 0)", 1),
    ("os.waitid(os.P_ALL, 0, os.WEXITED)", 1),
    ("os.waitid(os.P_PGID, 4, os.WEXITED)", 1),
    ("tree.reap(tree.Held(0))", 1),
    ("tree.adopted(helpers, Held(-1))", 1),
    ("waitid.child(0, os.WEXITED)", 1),
    ("waitid.child(-1, os.WEXITED | os.WNOHANG)", 1),
    # The twins: a named child, or a Held from a pid, is fine.
    ("os.waitpid(kid, os.WNOHANG)", 0),
    ("os.waitpid(4242, 0)", 0),
    ("os.wait4(self.pid, 0)", 0),
    ("waitid.child(self.pid, os.WEXITED | os.WNOWAIT)", 0),
    ("other.child(0)", 0),  # not hlyn's waitid
    ("os.waitid(os.P_PID, child, os.WEXITED)", 0),
    ("tree.reap(tree.Held(pid))", 0),
    ("process.wait()", 0),  # a Popen's, a thread's: not the os call
]


def test_the_check_finds_each_wildcard_and_passes_each_named_wait():
    got = []
    for code, _ in PLANTED:
        n = len(wildcards(f"def f():\n    {code}\n", "planted.py"))
        print(f"{n} found: {code}")
        got.append(n)
    assert got == [want for _, want in PLANTED]
