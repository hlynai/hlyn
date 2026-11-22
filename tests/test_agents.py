# SPDX-License-Identifier: Apache-2.0
"""What every `hlyn <agent>` shares (`agents`): on macOS with Xcode.app
selected, the developer-tool stubs are pointed at the Command Line Tools so
git works confined (HL-74). Each case shows what is changed and what is left
alone, and a real run shows git refused without the switch and working with
it."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest
from conftest import SRC, enforces

from hlyn import agents, claude, opencode

XCODE = "/Applications/Xcode.app/Contents/Developer"


@pytest.fixture
def tools(tmp_path, monkeypatch):
    """A Command Line Tools folder with git, Xcode.app selected, on macOS."""
    clt = tmp_path / "CommandLineTools"
    (clt / "usr" / "bin").mkdir(parents=True)
    (clt / "usr" / "bin" / "git").write_text("")
    monkeypatch.setattr(agents, "CLT", str(clt))
    monkeypatch.setattr(agents, "_selected", lambda: XCODE)
    monkeypatch.setattr(agents.sys, "platform", "darwin")
    return str(clt)


def test_with_xcode_app_selected_the_tools_switch_to_the_command_line_tools(tools):
    env: dict[str, str] = {}
    row = agents.developer(env)
    print(env, row)
    assert env == {"DEVELOPER_DIR": tools}
    assert row is not None and row[0] == "✓" and "Command Line Tools" in row[2][1]


def test_a_developer_dir_you_set_is_left_alone(tools):
    env = {"DEVELOPER_DIR": XCODE}
    row = agents.developer(env)
    print(env, row)
    assert env == {"DEVELOPER_DIR": XCODE} and row is None


def test_with_the_command_line_tools_selected_nothing_changes(tools, monkeypatch):
    monkeypatch.setattr(agents, "_selected", lambda: tools)
    env: dict[str, str] = {}
    row = agents.developer(env)
    print(env, row)
    assert env == {} and row is None


def test_without_the_command_line_tools_the_table_says_how_to_get_them(tools, tmp_path, monkeypatch):
    monkeypatch.setattr(agents, "CLT", str(tmp_path / "missing"))
    env: dict[str, str] = {}
    row = agents.developer(env)
    print(env, row)
    assert env == {}
    assert row is not None and row[0] == "!" and "xcode-select --install" in row[2][1]


def test_off_macos_nothing_changes(tools, monkeypatch):
    monkeypatch.setattr(agents.sys, "platform", "linux")
    env: dict[str, str] = {}
    assert agents.developer(env) is None and env == {}


def test_both_agents_keep_the_developer_dir_through_the_scrub(tools, tmp_path):
    env = {"DEVELOPER_DIR": tools, "HOME": str(tmp_path), "SECRET_TOKEN": "x"}
    binary = str(tmp_path / "bin" / "agent")
    kept = {"claude": claude.policy(binary, env, str(tmp_path)).env,
            "opencode": opencode.policy(binary, env, str(tmp_path)).env}
    print(kept)
    for name, names in kept.items():
        assert isinstance(names, tuple) and "DEVELOPER_DIR" in names, name
        assert "SECRET_TOKEN" not in names, name


def _selected_here() -> str:
    if sys.platform != "darwin":
        return ""
    return subprocess.run(["xcode-select", "-p"], capture_output=True, text=True, check=False).stdout.strip()


@pytest.mark.skipif(".app/" not in _selected_here(), reason="needs macOS with Xcode.app selected")
@pytest.mark.skipif(not os.path.exists("/Library/Developer/CommandLineTools/usr/bin/git"),
                    reason="needs the Command Line Tools")
def test_git_runs_confined_with_the_switch_and_not_without_it(tmp_path):
    """The agents' system reads (`agents.basics`) and a private xcrun cache, as
    `hlyn claude` and `hlyn opencode` give them, and any program, as they
    allow; only DEVELOPER_DIR differs."""
    if not enforces():
        pytest.skip("this machine can't enforce")
    reads = [arg for path in agents.basics() for arg in ("--read", path)]

    def git(extra: dict[str, str]) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, "PYTHONPATH": SRC, "xcrun_db": str(tmp_path / "xcrun_db"), **extra}
        if "DEVELOPER_DIR" not in extra:
            env.pop("DEVELOPER_DIR", None)
        cmd = [sys.executable, "-c", "from hlyn.cli import main; raise SystemExit(main())", "run", *reads,
               "--write", str(tmp_path), "--exec-any", "--env", "xcrun_db", "--env", "DEVELOPER_DIR",
               "--", "/usr/bin/git", "--version"]
        return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60, check=False)

    without = git({})
    print("--- without the switch:", without.returncode, without.stdout, without.stderr[-600:])
    switched: dict[str, str] = {}
    agents.developer(switched)
    print("--- switch:", switched)
    done = git(switched)
    print("--- with it:", done.returncode, done.stdout, done.stderr[-300:])
    assert without.returncode != 0 and "git version" not in without.stdout
    assert switched == {"DEVELOPER_DIR": agents.CLT}
    assert done.returncode == 0 and done.stdout.startswith("git version")
