# SPDX-License-Identifier: Apache-2.0
"""--scratch SIZE: the agent's TMPDIR, a tmpfs of the run's own, capped by
the kernel by bytes and by files (HL-17.39).

Runs where the run can have a mount namespace of its own (root, or an
ordinary user where user namespaces are allowed): tools/linuxtest.sh. The
refusals run everywhere.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap

import pytest
from conftest import SRC, enforces, namespaces_ok

from hlyn import cli, limits, procns, tmpfs
from hlyn.error import Invalid
from hlyn.report import BLOCKED_ENV

pytestmark = pytest.mark.skipif(not enforces(), reason="this machine can't seal (see hlyn probe)")
mounted = pytest.mark.skipif(sys.platform != "linux" or not namespaces_ok(),
                             reason="no mount namespace of the run's own here (tools/linuxtest.sh has one)")

FILL = textwrap.dedent(f"""
    import os, sys
    where, megabytes, files = os.environ["TMPDIR"], int(sys.argv[1]), int(sys.argv[2])
    said = []
    try:
        with open(os.path.join(where, "big"), "wb") as fh:
            for _ in range(megabytes):
                fh.write(b"\\1" * (1 << 20))
        said.append("bytes ok")
    except OSError as exc:
        said.append("bytes " + exc.strerror)
    made = 0
    try:
        for made in range(files):
            open(os.path.join(where, f"f{{made}}"), "w").close()
        said.append(f"files ok {{files}}")
    except OSError as exc:
        said.append(f"files {{exc.strerror}} after {{made}}")
    blocked = os.environ.get({BLOCKED_ENV!r}, "")
    said.append("refusal list readable" if blocked and os.access(blocked, os.R_OK) else "no refusal list")
    print(where, "|", " | ".join(said), flush=True)
""")


def fill(size: str, megabytes: int, files: int, *flags: str, log=None) -> subprocess.CompletedProcess:
    argv = [sys.executable, "-m", "hlyn.cli", "run", *(["--log", str(log)] if log else ["--no-log"]),
            "--scratch", size, *flags, "--", sys.executable, "-c", FILL, str(megabytes), str(files)]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False,
                          env={**os.environ, "PYTHONPATH": SRC})
    print(f"--scratch {size}, {megabytes} MB and {files} files: exit {done.returncode}; printed "
          f"{done.stdout!r}; said {done.stderr[-300:]!r}")
    return done


@mounted
def test_past_the_cap_writes_fail_by_bytes_and_by_files(tmp_path):
    """1 MB: a 2 MB file fails with ENOSPC; so does the 255th file (256
    inodes: the folder and the big file are two). hlyn's refusal list, in the
    agent's folder above, is still there to read."""
    done = fill("1MB", 2, 300, log=tmp_path / "run.jsonl")
    where, *said = [part.strip() for part in done.stdout.split("|")]
    assert done.returncode == 0 and where.endswith("/scratch")
    assert said == ["bytes No space left on device", "files No space left on device after 254",
                    "refusal list readable"]
    rows = [json.loads(line) for line in (tmp_path / "run.jsonl").read_text().splitlines()]
    row = next(r for r in rows if r["kind"] == "limits")["limits"]
    assert {"limit": "scratch", "value": "1MB",
            "by": "kernel (a tmpfs of the run's own as TMPDIR, 256 files at most; counts as memory; the "
                  "agent's other writes in its folder aren't capped)"} in row
    assert not os.path.exists(where)  # removed after the run; empty outside the namespace


@mounted
def test_under_the_cap_it_all_goes():
    """The allowed twin: 1 MB and 100 files under 8 MB."""
    done = fill("8MB", 1, 100)
    where, *said = [part.strip() for part in done.stdout.split("|")]
    assert where.endswith("/scratch")  # in the capped folder, not merely somewhere writable
    assert said == ["bytes ok", "files ok 100", "refusal list readable"]


def prepare(*flags: str, possible: bool = True, monkeypatch=None):
    args = cli.build().parse_args(["run", "--scratch", "1MB", *flags, "--", "true"])
    if monkeypatch is not None:
        monkeypatch.setattr(procns, "possible", lambda: possible)
        monkeypatch.setattr(procns, "scratch", None)
        monkeypatch.setattr(tmpfs.sys, "platform", "linux")
    return tmpfs.prepare(cli._policy(args), limits.read(args), False)


@pytest.mark.parametrize(("flags", "possible", "said"), [
    ((), False, "--scratch needs a mount namespace of the run's own, and this machine can't give one.\n"
                "      (Docker's stock profile and Ubuntu's AppArmor rule refuse them to ordinary users.)\n"
                "      Run without --scratch"),
    (("--keep-running",), True, "--scratch is mounted in the run's own namespace, which ends with the "
                                "command: programs kept running would lose it.\n"
                                "      Run without --keep-running"),
    (("--no-tmp",), True, "--scratch is capped inside the agent's own scratch folder, and this policy turns "
                          "that off (tmp=False).\n      Run without --scratch, or with tmp on")],
    ids=["no-namespace", "keep-running", "no-tmp"])  # named, not by their text: pytest versions differ
def test_where_it_cant_hold_it_is_refused_never_given_uncapped(monkeypatch, flags, possible, said):
    with pytest.raises(Invalid) as refused:
        prepare(*flags, possible=possible, monkeypatch=monkeypatch)
    print(refused.value)
    assert str(refused.value) == said and procns.scratch is None


def test_where_it_can_the_folder_is_made_inside_the_agents(monkeypatch, tmp_path):
    """The twin of the refusals: a `scratch` folder inside the agent's tmp,
    and procns told to mount 1 MB with 256 files there."""
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    plan, chosen, own, folder = prepare(monkeypatch=monkeypatch)
    try:
        print(folder, procns.scratch)
        assert folder == os.path.join(str(plan.tmp), "scratch") and os.path.isdir(folder) and own
        assert procns.scratch == (folder, 1 << 20, 256) and chosen.scratch_at == folder
    finally:
        tmpfs.remove(folder)
        os.rmdir(str(plan.tmp))


@mounted
def test_a_run_without_it_after_one_with_it_in_the_same_process_gets_no_tmpfs(tmp_path):
    """Found 2026-11-28: the folder to mount was kept in `procns` after the
    run, so a library's next run without --scratch mounted the last one's.
    In one process: a run with 1 MB (a 2 MB file fails), then one without
    (its TMPDIR isn't a scratch folder, and the 2 MB goes). The second run has
    a mount namespace of its own too (`own`, as `hlyn claude` gives), where a
    folder left from the first would be mounted (or fail to be)."""
    script = textwrap.dedent(f"""
        import sys
        from hlyn import cli
        from hlyn.policy import Policy
        fill = {FILL!r}
        argv = [sys.executable, "-c", fill, "2", "3"]
        cli.main(["run", "--no-log", "--no-report", "--scratch", "1MB", "--", *argv])
        sys.stdout.flush()
        code = cli._launch(argv, Policy(log=False), own=True, quiet=True)
        print("second run exit", code, flush=True)
    """)
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60,
                          check=False, env={**os.environ, "PYTHONPATH": SRC}, cwd=tmp_path)
    print(f"printed {done.stdout!r}; said {done.stderr[-500:]!r}")
    lines = done.stdout.splitlines()
    first, second = [[part.strip() for part in line.split("|")] for line in lines[:2]]
    assert first[0].endswith("/scratch") and first[1] == "bytes No space left on device"
    assert not second[0].endswith("/scratch") and second[1:3] == ["bytes ok", "files ok 3"]
    assert lines[2:] == ["second run exit 0"]


@pytest.mark.parametrize(("size", "inodes"), [(1024, 1), (4096, 1), (64 << 20, 16384)],
                         ids=["1KB", "4KB", "64MB"])
def test_the_folder_is_the_users_alone_and_holds_one_file_a_page(monkeypatch, tmp_path, size, inodes):
    """The scratch folder made 0700 (no other user may even pass through it),
    and the tmpfs given one inode per 4 KB page, at least one."""
    from hlyn.policy import Policy

    monkeypatch.setattr(tmpfs.sys, "platform", "linux")
    monkeypatch.setattr(procns, "possible", lambda: True)
    monkeypatch.setattr(procns, "scratch", None)
    old = os.umask(0o002)
    try:
        policy = Policy(log=False, tmp=str(tmp_path))
        _, chosen, own, folder = tmpfs.prepare(policy, limits.Limits(scratch=size), False)
    finally:
        os.umask(old)
    mode = os.stat(folder).st_mode & 0o777
    print(f"--scratch {size}: {folder} mode {oct(mode)}, mount {procns.scratch}, own {own}")
    assert mode == 0o700 and own and chosen.scratch_at == folder
    assert procns.scratch == (folder, size, inodes)


def test_macos_refuses_it_naming_the_flag(monkeypatch):
    from hlyn.policy import Policy

    monkeypatch.setattr(tmpfs.sys, "platform", "darwin")
    with pytest.raises(Invalid) as refused:
        tmpfs.prepare(Policy(log=False), limits.Limits(scratch=64 << 20), False)
    print(refused.value)
    assert str(refused.value) == "--scratch isn't available on macOS yet.\n      Run without --scratch"
