# SPDX-License-Identifier: Apache-2.0
"""A full disk under the library: `hlyn.run(fn)`, `hlyn.on()`, `hlyn.spawn`.

Each says how many records never reached the log, exactly, and its twin with
room says nothing. (`hlyn run`: test_record_full.py.)
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

import pytest
from conftest import SRC, enforces
from smalldisk import disk

from hlyn import seal

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
linux = pytest.mark.skipif(sys.platform != "linux", reason="the gate's refusals are Linux's")
ENV = {**os.environ, "PYTHONPATH": SRC}
HEAD = """
import os, socket, sys, urllib.parse, warnings
import hlyn
log, net = sys.argv[1], sys.argv[2].split()
def nothing():
    return 7
def proxied():
    proxy = urllib.parse.urlsplit(os.environ["HTTPS_PROXY"])
    for n in range(30):
        with socket.create_connection((proxy.hostname, proxy.port), 5) as s:
            host = f"h{n}.example.net"
            s.sendall(f"CONNECT {host}:443 HTTP/1.1\\r\\nHost: {host}\\r\\n\\r\\n".encode())
            s.recv(1000)
    return 7
def direct():
    for n in range(30):
        s = socket.socket()
        s.settimeout(5)
        try:
            s.connect((f"192.0.2.{n + 1}", 443))
        except OSError:
            pass
        s.close()
    return 7
"""
RUN = HEAD + """
with warnings.catch_warnings(record=True) as heard:
    warnings.simplefilter("always")
    got = hlyn.run(globals()[sys.argv[3]], log=log, net=net or False)
print("result", got)
for w in heard:
    print(w.category.__name__, w.message)
"""
ON = HEAD + """
hlyn.on(log=log, net=net or False)
print("result", globals()[sys.argv[3]]())
"""
SPAWN = HEAD + """
hlyn.spawn(["/bin/echo", "result 7"], log=log, net=net or False)
"""


def go(script: str, log: str, net: str, what: str) -> subprocess.CompletedProcess[str]:
    done = subprocess.run([sys.executable, "-c", script, log, net, what], capture_output=True, text=True,
                          timeout=60, check=False, env=ENV)
    print(f"exit {done.returncode}\n{done.stdout}{done.stderr}---")
    assert "Traceback" not in done.stderr and "Exception ignored" not in done.stderr
    assert "result 7" in done.stdout, "the run's own work must not suffer"
    return done


def rows(log: str) -> list[dict]:
    """The run's records, whole; a cut one swallows no other."""
    with open(log, "rb") as fh:
        *ended, last = fh.read().split(b"\n")
    out = []
    for part in filter(None, ended):
        try:
            out.append(json.loads(part))
        except ValueError:
            assert part.count(b'{"t": ') <= 1, "a cut record swallowed another"
    print(f"{len(out)} whole records, {len(last)} bytes cut at the end")
    return [row for row in out if row["kind"] not in ("earlier", "log-seal")]


def said(text: str) -> int:
    """Every count the run gave, together."""
    return sum(int(n) for n in re.findall(r"hlyn: (\d+) (?:records? w|of the gate's records w)", text))


CASES = [
    pytest.param("", "nothing", 100, id="opening record"),
    pytest.param("example.com", "nothing", 100, id="opening record, hosts"),
    pytest.param("example.com", "proxied", 1500, id="proxy"),
    pytest.param("example.com", "direct", 1500, id="gate", marks=linux),
]


@pytest.mark.parametrize(("net", "what", "room"), CASES)
def test_run_counts_every_lost_record_in_a_warning(tmp_path, net, what, room):
    with disk(str(tmp_path)) as small:
        whole = str(tmp_path / "whole.jsonl")
        calm = go(RUN, whole, net, what)
        made = len(rows(whole))
        assert "Unrecorded" not in calm.stdout and said(calm.stdout + calm.stderr) == 0
        assert seal.verify(whole)["state"] == "sealed"
        log = small.record(room)
        done = go(RUN, log, net, what)
        kept = len(rows(log))
        print(f"{made} made, {kept} kept, {said(done.stdout + done.stderr)} said lost")
        assert kept < made and said(done.stdout + done.stderr) == made - kept
        if what != "direct":  # the gate's are said by the gate, on stderr
            assert "Unrecorded hlyn: " in done.stdout
        assert "could not be sealed" in done.stderr and seal.verify(log)["state"] == "unsealed"


def test_run_under_error_warnings_fails_when_the_record_is_not_whole(tmp_path):
    with disk(str(tmp_path)) as small:
        log = small.record(100)
        code = RUN.replace('simplefilter("always")', 'simplefilter("error", hlyn.Unrecorded)')
        done = subprocess.run([sys.executable, "-c", code, log, "", "nothing"], capture_output=True,
                              text=True, timeout=60, check=False, env=ENV)
        print(done.returncode, done.stdout, done.stderr)
        assert done.returncode == 1 and "hlyn.log.Unrecorded: hlyn: 1 record was not written" in done.stderr


ROOMY = HEAD + """
from hlyn import log as record
settle = record.settle
def late(path, *more):  # the disk has room again by the time the caller writes what its child left
    os.unlink(os.path.join(os.path.dirname(path), "ballast"))
    return settle(path, *more)
record.settle = late
""" + RUN.removeprefix(HEAD)


@pytest.mark.parametrize("net", ["", "example.com"], ids=["plain", "hosts"])
def test_an_opening_record_that_did_not_fit_is_written_by_the_caller(tmp_path, net):
    with disk(str(tmp_path)) as small:
        log = small.record(100)
        done = go(ROOMY, log, net, "nothing")
        got = rows(log)
        print([row["kind"] for row in got])
        assert [row["kind"] for row in got] == ["seal"]
        assert "Unrecorded" not in done.stdout and said(done.stdout + done.stderr) == 0
        assert seal.verify(log)["state"] == "sealed"


@pytest.mark.parametrize(("net", "what", "room"), CASES[:2])
def test_on_says_at_exit_what_it_could_not_write(tmp_path, net, what, room):
    with disk(str(tmp_path)) as small:
        whole = str(tmp_path / "whole.jsonl")
        calm = go(ON, whole, net, what)
        made = len(rows(whole))
        assert said(calm.stderr) == 0 and seal.verify(whole)["state"] == "sealed"
        log = small.record(room)
        done = go(ON, log, net, what)
        kept = len(rows(log))
        print(f"{made} made, {kept} kept")
        assert kept < made and said(done.stderr) == made - kept
        assert seal.verify(log)["state"] == "unsealed"


@pytest.mark.parametrize(("net", "what", "room"), CASES[:2])
def test_spawn_says_it_before_it_becomes_the_command(tmp_path, net, what, room):
    with disk(str(tmp_path)) as small:
        whole = str(tmp_path / "whole.jsonl")
        calm = go(SPAWN, whole, net, what)
        made = len(rows(whole))
        assert said(calm.stderr) == 0
        log = small.record(room)
        done = go(SPAWN, log, net, what)
        kept = len(rows(log))
        print(f"{made} made, {kept} kept")
        assert kept < made and said(done.stderr) == made - kept


def test_agent_code_never_holds_the_pipe_to_the_record(tmp_path):
    """`hlyn.run(fn)`'s child leaves what it couldn't write on a pipe the caller
    writes to the log from: closed before `fn` runs, or agent code could write
    records of its own there."""
    code = HEAD + """
def pipes():
    import stat
    found = []
    for fd in range(3, 256):
        try:
            mode = os.fstat(fd).st_mode
        except OSError:
            continue
        if stat.S_ISFIFO(mode):
            found.append(fd)
    return found
print(hlyn.run(pipes, log=log))
"""
    done = subprocess.run([sys.executable, "-c", code, str(tmp_path / "r.jsonl"), "", ""],
                          capture_output=True, text=True, timeout=60, check=False, env=ENV)
    print(done.returncode, done.stdout, done.stderr)
    found = json.loads(done.stdout)
    assert len(found) == 1, "only the pipe its result goes back on"
