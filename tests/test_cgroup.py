# SPDX-License-Identifier: Apache-2.0
"""Linux: a cgroup of the run's own through the user's systemd (HL-17.25).

`systemd-run --user --scope -p Delegate=yes` makes it; hlyn checks from
inside that it got a scope, delegated to the user, with the controllers its
limits need, and where there is no user manager says why and falls back.
The scope is tried where a user manager runs (`tools/sdtest.sh`: systemd
255+ as pid 1, an ordinary user with lingering on); the fallback everywhere.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys

import pytest
from conftest import SRC

from hlyn import cgroup

linux = pytest.mark.skipif(sys.platform != "linux", reason="cgroups are Linux's")
managed = pytest.mark.skipif(cgroup.manager() is not None,
                             reason=f"no user manager here ({cgroup.manager()}); tools/sdtest.sh has one")


@linux
@managed
def test_a_scope_is_made_delegated_with_memory_and_pids():
    got = cgroup.probe(tried=True)
    print(got)
    assert got["cgroup"] is True and "cgroup_why" not in got
    assert {"memory", "pids"} <= set(got["cgroup_controllers"])


@linux
@managed
def test_inside_the_scope_the_group_is_the_users_own():
    """What the probe relies on, seen directly: run under the wrap, `here`
    names a .scope this user owns; the twin, the same check outside the
    wrap (this test's own process, started by a shell, not systemd-run), is
    refused as not a scope of its own."""
    code = "from hlyn import cgroup; cgroup.main()"
    done = subprocess.run(cgroup.wrap([sys.executable, "-c", code]), capture_output=True, text=True,
                          timeout=30, check=False, env={**os.environ, "PYTHONPATH": SRC})
    print("under the wrap:", done.returncode, done.stdout, done.stderr)
    outside = cgroup.here()
    print("outside:", outside)
    inside = __import__("json").loads(done.stdout)
    assert inside["ok"] is True and str(inside["path"]).endswith(".scope")  # its owner: checked inside
    # Outside: in no scope, or in one that isn't this user's (where `docker
    # exec` lands depends on systemd's own moves: /init.scope measured).
    assert outside["ok"] is False
    assert str(outside["why"]).startswith("not in a scope of its own: ") or str(outside["why"]).endswith(
        " was not delegated to this user")


@linux
@managed
def test_probe_says_it_in_a_row():
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "probe"], capture_output=True, text=True,
                          timeout=60, check=False, env={**os.environ, "PYTHONPATH": SRC})
    print(done.stdout)
    row = [line for line in done.stdout.splitlines() if "cgroup of each run" in line]
    assert len(row) == 1 and row[0].lstrip().startswith("yes ") and "memory" in row[0] and "pids" in row[0]


@linux
def test_without_a_user_manager_the_reason_is_said(tmp_path):
    """No systemd for this user: each missing piece is named, and a socket at
    the user manager's path is what passes (the allowed twin)."""
    found = {"systemd-run": "/usr/bin/systemd-run", "busctl": "/usr/bin/busctl"}
    which = found.get
    said = {
        "no systemd-run": cgroup.manager({"XDG_RUNTIME_DIR": str(tmp_path)}, which=lambda _name: None),
        "no session": cgroup.manager({}, which=which),
        "no manager": cgroup.manager({"XDG_RUNTIME_DIR": str(tmp_path)}, which=which),
    }
    (tmp_path / "systemd").mkdir()
    (tmp_path / "systemd" / "private").write_text("a file, not a socket")
    said["a file there"] = cgroup.manager({"XDG_RUNTIME_DIR": str(tmp_path)}, which=which)
    os.unlink(tmp_path / "systemd" / "private")
    listening = socket.socket(socket.AF_UNIX)
    listening.bind(str(tmp_path / "systemd" / "private"))
    said["no bus"] = cgroup.manager({"XDG_RUNTIME_DIR": str(tmp_path)}, which=which)
    bus = socket.socket(socket.AF_UNIX)
    bus.bind(str(tmp_path / "bus"))
    said["a socket there"] = cgroup.manager({"XDG_RUNTIME_DIR": str(tmp_path)}, which=which)
    said["the bus named"] = cgroup.manager({"XDG_RUNTIME_DIR": str(tmp_path),
                                            "DBUS_SESSION_BUS_ADDRESS": f"unix:path={tmp_path}/elsewhere"},
                                           which=which)
    listening.close()
    bus.close()
    print(said)
    assert said["no systemd-run"] == "systemd-run is not installed"
    assert said["no session"] == "no user session: $XDG_RUNTIME_DIR is not set"
    assert said["no manager"] == said["a file there"] == (
        f"no user manager: {tmp_path}/systemd/private is not there "
        "(systemd --user is not running for this user)")
    assert said["no bus"] == (f"no user bus: {tmp_path}/bus is not there "
                              "(dbus-user-session is not installed or not running)")
    assert said["the bus named"] == (f"no user bus: {tmp_path}/elsewhere is not there "
                                     "(dbus-user-session is not installed or not running)")
    assert said["a socket there"] is None


@linux
def test_here_refuses_what_is_not_a_delegated_scope(tmp_path):
    """`here` on made-up /proc and cgroup trees: v1 only, a plain group, a
    scope another user owns, and the one that passes."""
    def case(line: str, owner_is_me: bool = True) -> dict[str, object]:
        proc = tmp_path / "cgroup"
        proc.write_text(line + "\n")
        folder = tmp_path / "root" / "u.slice" / "run-1.scope"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "cgroup.controllers").write_text("cpu memory pids\n")
        if not owner_is_me:
            os.chmod(folder, 0o500)
        try:
            return cgroup.here(str(proc), str(tmp_path / "root"))
        finally:
            os.chmod(folder, 0o700)
    said = {"v1": case("4:pids:/user.slice"), "plain": case("0::/u.slice"),
            "not writable": case("0::/u.slice/run-1.scope", owner_is_me=False),
            "scope": case("0::/u.slice/run-1.scope")}
    print(said)
    assert said["v1"] == {"ok": False, "why": "this machine's cgroups are not version 2, which hlyn needs"}
    assert said["plain"] == {"ok": False, "why": "not in a scope of its own: /u.slice"}
    if os.getuid() != 0:  # root may write anything: the owner check is what refuses then
        why = "the scope /u.slice/run-1.scope was not delegated to this user"
        assert said["not writable"] == {"ok": False, "why": why}
    assert said["scope"] == {"ok": True, "path": "/u.slice/run-1.scope",
                             "controllers": ["cpu", "memory", "pids"], "offered": ""}


@linux
def test_probe_says_why_not_where_there_is_no_user_manager():
    """The fallback in a row: here (the suite's own Linux bed has no systemd),
    `hlyn probe` says no and why."""
    if cgroup.manager() is None:
        pytest.skip("a user manager runs here: the other tests are this one's twin")
    done = subprocess.run([sys.executable, "-m", "hlyn.cli", "probe", "--quick"], capture_output=True,
                          text=True, timeout=60, check=False, env={**os.environ, "PYTHONPATH": SRC})
    print(done.stdout)
    row = [line for line in done.stdout.splitlines() if "cgroup of each run" in line]
    assert len(row) == 1 and row[0].lstrip().startswith("no ")
    assert row[0].endswith(f": {cgroup.manager()}")


@pytest.mark.parametrize(("controllers", "want"), [
    (["cpu"], {"cgroup": False, "cgroup_controllers": ["cpu"],
               "cgroup_why": "the scope was delegated without memory, pids (its slice hands down: nothing)"}),
    (["cpu", "memory", "pids"], {"cgroup": True, "cgroup_controllers": ["cpu", "memory", "pids"]})])
def test_a_scope_without_the_controllers_is_not_the_tier(monkeypatch, controllers, want):
    """What the scope really got is what counts, not what was asked for
    (crun re-reads it): measured once, a user manager still starting gave
    its first scope none. What `here` reads stands in, both ways."""
    seen = {"ok": True, "path": "/a/run-1.scope", "controllers": controllers}
    monkeypatch.setattr(cgroup, "manager", lambda: None)
    monkeypatch.setattr(cgroup, "attach", lambda _pid: None)
    monkeypatch.setattr(cgroup, "here", lambda _proc: seen)
    got = cgroup.probe(tried=True)
    print(controllers, got)
    assert got == want
