# SPDX-License-Identifier: Apache-2.0
"""`hlyn.on()` and `hlyn.run(fn)` seal their log file too (HL-78).

`hlyn run` seals the record its run wrote; the library calls wrote records
and left them unsealed. `hlyn.on()` now seals when its process exits
normally, through the descriptor it opened before the seal (the process
can't open the file again); a process killed hard leaves it unsealed (the
twin). A child forked from it doesn't seal on its way out: the parent does.
`hlyn.run(fn)`'s parent, never confined, seals after the child ends.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap

import pytest
from conftest import SRC, enforces

from hlyn import seal


def _python(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-c", textwrap.dedent(code)],
                          env={**os.environ, "PYTHONPATH": SRC}, capture_output=True, text=True,
                          timeout=120, check=False)


def _seals(path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if '"log-seal"' in line]


@pytest.fixture(autouse=True)
def _enforcing():
    if not enforces():
        pytest.skip("this machine can't enforce")


def test_hlyn_on_seals_its_log_when_the_process_exits(tmp_path):
    record = tmp_path / "logs" / "r.jsonl"
    record.parent.mkdir()
    done = _python(f"""
        import hlyn
        hlyn.on(log={str(record)!r})
        try:
            open({str(tmp_path / 'outside.txt')!r}, "w")
        except OSError as exc:
            print("refused:", exc.strerror)
    """)
    result = seal.verify(str(record))
    print(done.returncode, done.stdout, done.stderr[-400:], result)
    assert done.returncode == 0 and "refused" in done.stdout
    assert result["ok"] and result["state"] == "sealed" and result["seals"] == 1


def test_a_process_killed_hard_after_hlyn_on_leaves_its_log_unsealed(tmp_path):
    record = tmp_path / "logs" / "r.jsonl"
    record.parent.mkdir()
    done = _python(f"""
        import hlyn, os, signal
        hlyn.on(log={str(record)!r})
        os.kill(os.getpid(), signal.SIGKILL)
    """)
    result = seal.verify(str(record))
    print(done.returncode, result)
    assert done.returncode == -9
    assert result["state"] == "unsealed" and result["seals"] == 0 and result["after_last_seal"] > 0


def test_a_child_forked_after_hlyn_on_leaves_the_sealing_to_its_parent(tmp_path):
    record = tmp_path / "logs" / "r.jsonl"
    record.parent.mkdir()
    done = _python(f"""
        import hlyn, os, sys
        hlyn.on(log={str(record)!r})
        child = os.fork()
        if child == 0:
            sys.exit(0)  # runs the exit handlers, as a parent would
        os.waitpid(child, 0)
    """)
    rows = _seals(record)
    print(done.returncode, done.stderr[-400:], [(row["pid"], row["from"]) for row in rows])
    assert done.returncode == 0
    assert len(rows) == 1 and seal.verify(str(record))["ok"]


def test_hlyn_run_fn_is_sealed_by_its_parent(tmp_path):
    record = tmp_path / "logs" / "r.jsonl"
    record.parent.mkdir()
    done = _python(f"""
        import hlyn, os
        def work():
            return os.getpid()
        child = hlyn.run(work, log={str(record)!r})
        print("child", child, "parent", os.getpid())
        import json
        print([json.loads(line)["pid"] for line in open({str(record)!r}) if "log-seal" in line])
    """)
    result = seal.verify(str(record))
    print(done.returncode, done.stdout, done.stderr[-400:], result)
    assert done.returncode == 0
    assert result["ok"] and result["seals"] == 1
    child, parent = (int(word) for word in done.stdout.split()[1:4:2])
    assert _seals(record)[0]["pid"] == parent != child
