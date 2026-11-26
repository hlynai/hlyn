# SPDX-License-Identifier: Apache-2.0
"""`--file-size`: no file the command writes grows past the size given (HL-17.17).

The kernel enforces it (RLIMIT_FSIZE): a write past it fails with EFBIG. Its
default answer is a signal, SIGXFSZ, that kills the writer; hlyn ignores that
signal in the command on purpose, before exec, so an agent sees an error it
can report instead of dying (Python ignores it by itself, so the tests write
from `dd`, a program that doesn't).
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest
from conftest import SRC, enforces

from hlyn import cli, limits

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")


def env() -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": SRC}


def write(tmp_path, mb: int, *flags: str) -> tuple[subprocess.CompletedProcess, int]:
    """`dd` writes `mb` MB to a file in a granted folder under `flags`; the
    run's result, and how large the file grew."""
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    target = out / "big"
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--no-log", "--no-report", *flags,
                           "--write", str(out), "--exec", "/bin/dd", "--",
                           "/bin/dd", "if=/dev/zero", f"of={target}", "bs=1048576", f"count={mb}"],
                          capture_output=True, text=True, timeout=60, check=False, env=env())
    return done, target.stat().st_size if target.exists() else -1


def test_a_write_past_the_size_fails_with_efbig_and_stops_at_it(tmp_path):
    done, grew = write(tmp_path, 2, "--file-size", "1MB")
    print(f"exit {done.returncode}; the file grew to {grew}; dd said {done.stderr.strip()!r}")
    assert done.returncode == 1, "dd reports the error and exits 1: not killed"
    assert grew == 1 << 20
    assert "File too large" in done.stderr


def test_a_write_within_the_size_works(tmp_path):
    """The allowed twin: 1 MB under the same limit is written whole."""
    done, grew = write(tmp_path, 1, "--file-size", "1MB")
    print(f"exit {done.returncode}; the file grew to {grew}")
    assert done.returncode == 0 and grew == 1 << 20


def test_without_hlyn_ignoring_it_the_signal_kills_the_writer(tmp_path):
    """Why hlyn ignores SIGXFSZ: the same limit set outside hlyn, the signal
    left at its default, and `dd` is killed by it (signal 25 on Linux, 25 on
    macOS too)."""
    target = tmp_path / "big"
    code = ("import os, resource, signal, sys\n"
            "resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20, 1 << 20))\n"
            "signal.signal(signal.SIGXFSZ, signal.SIG_DFL)\n"
            "os.execv('/bin/dd', ['/bin/dd', 'if=/dev/zero', 'of=' + sys.argv[1],\n"
            "                     'bs=1048576', 'count=2'])\n")
    done = subprocess.run([sys.executable, "-c", code, str(target)], capture_output=True, text=True,
                          timeout=30, check=False)
    print(f"exit {done.returncode}; the file grew to {target.stat().st_size}")
    assert done.returncode == -25


def test_with_no_size_given_nothing_is_limited(tmp_path):
    """No flag, no limit: 2 MB is written whole."""
    done, grew = write(tmp_path, 2)
    print(f"exit {done.returncode}; the file grew to {grew}")
    assert done.returncode == 0 and grew == 2 << 20


ROW = {"limit": "file-size", "value": "64MB", "by": "kernel (RLIMIT_FSIZE)"}


@pytest.mark.parametrize(("given", "row"), [([], None), (["--file-size", "64MB"], ROW)])
def test_the_record_says_the_size(given, row):
    chosen = limits.read(cli.build().parse_args(["run", *given, "--", "true"]))
    rows = [r for r in chosen.rows() if r["limit"] == "file-size"]
    print(given, rows)
    assert rows == ([row] if row else [])


@pytest.mark.parametrize("word", ["1m", "512", "0MB"])
def test_a_size_that_isnt_one_is_refused_naming_the_flag(word):
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "run", "--file-size", word, "--",
                           "/usr/bin/true"], capture_output=True, text=True, timeout=30, check=False,
                          env=env())
    print(done.returncode, repr(done.stderr))
    assert done.returncode == 2 and done.stderr.startswith(f"hlyn: --file-size {word} ")
