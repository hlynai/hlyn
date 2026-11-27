# SPDX-License-Identifier: Apache-2.0
"""Edges of the command line found by the review of 2026-11-18 (ares part 1,
findings 4, 11, 26, 31, 40). Each runs the real `hlyn` command and prints
what it said, with its allowed twin.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest
from conftest import SRC, enforces

from hlyn import seal


def hlyn(*args, env=None, **kwargs):
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", *args], capture_output=True, text=True,
                          check=False, env={**os.environ, "PYTHONPATH": SRC, **(env or {})}, **kwargs)
    print("$ hlyn", *args, f"-> {done.returncode}\n", done.stdout, done.stderr)
    return done


def sealed_log(path) -> str:
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, b'{"t": 1, "kind": "deny", "what": "read", "target": "/a"}\n')
        return seal.seal(fd)
    finally:
        os.close(fd)


@pytest.mark.parametrize("anchor", ["", "abc", "zz" * 8, " " * 16])
def test_an_anchor_that_cant_be_a_kept_hash_is_refused_not_ignored(tmp_path, anchor):
    """Finding 4: `--anchor ""` (an unset `$KEPT`) matched every hash, so the
    check passed without anything being checked."""
    path = tmp_path / "log.jsonl"
    sealed_log(path)
    done = hlyn("log", "verify", str(path), "--anchor", anchor)
    assert done.returncode == 2 and "needs 16 to 64 hex digits" in done.stderr
    with pytest.raises(ValueError):
        seal.verify(str(path), anchor)


def test_the_hash_you_kept_still_checks_the_log(tmp_path):
    """The allowed twin: 16 digits of the real hash pass; 16 of another fail."""
    path = tmp_path / "log.jsonl"
    last = sealed_log(path)
    assert hlyn("log", "verify", str(path), "--anchor", last[:16]).returncode == 0
    other = "0" * 16 if not last.startswith("0" * 16) else "1" * 16
    assert hlyn("log", "verify", str(path), "--anchor", other).returncode == 1


@pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
def test_hlyn_run_puts_back_every_signal_handler_it_set(tmp_path):
    """Finding 11: after the command was reaped, SIGTERM and SIGHUP still
    went to its pid, which may be another process's by then, and SIGINT
    stayed ignored. Called as a library would call it, in a process of its
    own: the handlers after are the ones before."""
    script = (
        "import signal, sys\n"
        "from hlyn import cli\n"
        "names = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)\n"
        "before = [signal.getsignal(s) for s in names]\n"
        "code = cli.main(['run', '--no-report', '--', '/bin/sh', '-c', 'exit 0'])\n"
        "after = [signal.getsignal(s) for s in names]\n"
        "print(code, before == after, [getattr(h, '__name__', h) for h in after])\n"
    )
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False,
                          env={**os.environ, "PYTHONPATH": SRC}, cwd=tmp_path)
    print(done.stdout, done.stderr)
    assert done.stdout.split(" ", 2)[:2] == ["0", "True"]


@pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
def test_runs_in_one_process_each_with_its_own_log_dont_keep_a_descriptor_each(tmp_path):
    """Found 2026-11-28: `log.record` held each log's descriptor for the life
    of the process, so a library running hlyn per task with a log per task
    kept one more open every run (6, 7, ... 11 after five), and macOS gives
    a process 256. Five runs with five logs: as many descriptors open after
    the fifth as after the first, and every log sealed intact. The same log
    three times more (reopened and checked each time) is the twin."""
    script = (
        "import json, os, sys\n"
        "from hlyn import cli\n"
        "def opened():\n"
        "    return len(os.listdir('/dev/fd' if sys.platform == 'darwin' else '/proc/self/fd'))\n"
        "counts = []\n"
        "for name in ['a', 'b', 'c', 'd', 'e', 'same', 'same', 'same']:\n"
        "    argv = ['run', '--no-report', '--log', name + '.jsonl', '--', '/bin/sh', '-c', 'exit 0']\n"
        "    code = cli.main(argv)\n"
        "    counts.append((code, opened()))\n"
        "checks = [cli.main(['log', 'verify', name + '.jsonl']) for name in ['a', 'e', 'same']]\n"
        "print(json.dumps([counts, checks]))\n"
    )
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False,
                          env={**os.environ, "PYTHONPATH": SRC}, cwd=tmp_path, timeout=120)
    print(done.stdout, done.stderr)
    counts, checks = json.loads(done.stdout.strip().splitlines()[-1])
    assert [code for code, _ in counts] == [0] * 8
    assert len({fds for _, fds in counts}) == 1, f"descriptors open after each run: {counts}"
    assert checks == [0, 0, 0]
    assert (tmp_path / "same.jsonl").read_text().count('"kind": "seal"') >= 3


@pytest.mark.parametrize("name", ["proj \N{GRINNING FACE}", "plain"])
def test_hlyn_show_writes_toml_that_reads_back_with_shm_and_log(tmp_path, name):
    """Finding 26: a character past U+FFFF was written as a surrogate pair,
    which TOML rejects; and `shm` and `log` were missing. "plain" is the twin."""
    tomllib = pytest.importorskip("tomllib")  # Python 3.11 and newer
    folder = tmp_path / name
    folder.mkdir()
    log = tmp_path / "audit" / f"{name}.jsonl"
    log.parent.mkdir()
    done = hlyn("show", "--read", str(folder), "--shm", "--log", str(log))
    data = tomllib.loads(done.stdout)
    assert done.returncode == 0 and str(folder) in data["read"]
    assert data["shm"] is True and data["log"] == str(log)


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS file names must be UTF-8")
def test_hlyn_show_says_a_path_that_isnt_utf8_needs_json(tmp_path):
    folder = os.path.join(os.fsencode(tmp_path), b"bad\xff")
    os.mkdir(folder)
    done = hlyn("show", "--read", os.fsdecode(folder))
    assert done.returncode != 0 and "use --json" in done.stderr
    assert json.loads(hlyn("show", "--read", os.fsdecode(folder), "--json").stdout)


KILLED = "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"


@pytest.mark.parametrize(("code", "expected"), [(KILLED, 137), ("pass", 0)])
def test_hlyn_watch_says_a_killed_command_as_a_shell_does_and_leaves_no_folder(tmp_path, code, expected):
    """Finding 31: a command killed by a signal gave a negative exit code,
    and every watch left its folder behind. "pass" is the twin."""
    scratch = tmp_path / "tmp"
    scratch.mkdir()
    done = hlyn("watch", "--", sys.executable, "-c", code, env={"TMPDIR": str(scratch)})
    left = [name for name in os.listdir(scratch) if name.startswith("hlyn-watch-")]
    print("left behind:", left)
    assert done.returncode == expected and left == []


@pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
@pytest.mark.parametrize("quiet", [True, False])
def test_no_report_still_logs_every_refusal(tmp_path, quiet):
    """Finding 40: `--no-report` turned off the listener, so a refusal it
    would have heard (the kernel's on macOS, the preloaded reporter's on
    Linux) never reached the log either. Without it is the twin."""
    secret = tmp_path / "secret.txt"
    secret.write_text("x")
    work = tmp_path / "work"
    work.mkdir()
    log = tmp_path / "audit" / "run.jsonl"
    log.parent.mkdir()
    args = ["run", "--read", str(work), "--log", str(log), *(["--no-report"] if quiet else []),
            "--", "/bin/cat", str(secret)]
    for _ in range(3):  # macOS's log can miss one report (FINDINGS, "Seatbelt folds")
        log.unlink(missing_ok=True)
        hlyn(*args, cwd=work)
        records = [json.loads(line) for line in log.read_text().splitlines()]
        denied = [r["target"] for r in records if r["kind"] == "deny"]
        print("deny records:", denied)
        if any(target.endswith("secret.txt") for target in denied):
            break
    assert any(target.endswith("secret.txt") for target in denied)


def test_output_the_caller_had_not_flushed_is_written_once(tmp_path):
    """`hlyn run` called from a longer-lived process (`cli.main`): what that
    process printed and Python still held is written once, not again by the
    forked child before its exec."""
    if not enforces():
        pytest.skip("this machine can't enforce")
    caller = ("import sys\nfrom hlyn import cli\nprint('before the run')\n"
              "code = cli.main(['run', '--no-log', '--no-report', '--', '/bin/echo', 'the command'])\n"
              "print('after the run', code)\n")
    done = subprocess.run([sys.executable, "-c", caller], env={**os.environ, "PYTHONPATH": SRC},
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False)
    print(repr(done.stdout))
    assert done.stdout.count("before the run") == 1
    assert "the command" in done.stdout and done.stdout.count("after the run 0") == 1
