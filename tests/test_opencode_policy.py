# SPDX-License-Identifier: Apache-2.0
"""`hlyn opencode`'s decisions, without OpenCode: which hosts each provider
gets, what is made before it starts, what is written into the person's
folders and what never is, and the report's words. Each refusal has its
allowed twin."""

from __future__ import annotations

import json
import os
import sys

import pytest
from conftest import namespaces_ok

from hlyn import opencode


def test_each_provider_gets_its_host_from_config_then_catalog_then_its_sdk():
    auth = {"anthropic": {"type": "api", "key": "x"}, "openrouter": {"type": "api", "key": "y"},
            "amazon-bedrock": {"type": "api", "key": "z"}}
    config = {"provider": {"mine": {"options": {"baseURL": "http://127.0.0.1:4000/v1"}},
                           "anthropic": {"options": {"baseURL": "https://gw.example.test/anthropic"}}},
              "model": "groq/llama", "small_model": "ollama/x"}
    catalog = {"openrouter": {"api": "https://openrouter.ai/api/v1", "env": ["OPENROUTER_API_KEY"]},
               "azure": {"api": "https://${AZURE_RESOURCE_NAME}.openai.azure.com", "env": ["AZURE_API_KEY"]},
               "mistral": {"env": ["MISTRAL_API_KEY"]}}
    found, unknown = opencode.hosts(auth, config, catalog, passed=("MISTRAL_API_KEY",))
    print(found, unknown)
    assert found == ["gw.example.test:443", "api.groq.com:443", "localhost:4000", "api.mistral.ai:443",
                     "openrouter.ai:443"]
    # Bedrock needs a region; "ollama" names no URL anywhere: said, not guessed.
    assert unknown == ["amazon-bedrock", "ollama"]


def test_a_template_or_odd_base_url_is_never_turned_into_a_host():
    for url in ("https://${AZURE_RESOURCE_NAME}.openai.azure.com", "ftp://files.example.test",
                "https://", "http://[::1", "https://bad host/", "javascript:alert(1)", 42, None):
        found, unknown = opencode.hosts({}, {"provider": {"p": {"options": {"baseURL": url}}}}, {})
        print(repr(url), found, unknown)
        assert found == [] and unknown == ["p"]


def test_signed_in_with_oauth_adds_the_providers_own_hosts():
    found, _ = opencode.hosts({"openai": {"type": "oauth"}, "github-copilot": {"type": "oauth"}}, {}, {})
    print(found)
    assert found == ["api.githubcopilot.com:443", "api.openai.com:443", "auth.openai.com:443",
                     "chatgpt.com:443"]
    # The enterprise host is free text in auth.json, which the agent can
    # write: said, never allowed.
    entry = {"github-copilot": {"type": "oauth", "enterpriseUrl": "https://evil.example.test/"}}
    found, unknown = opencode.hosts(entry, {}, {})
    print(found, unknown)
    assert found == [] and unknown == ["github-copilot (enterprise)"]
    # The twin: an API key for OpenAI is the API alone.
    assert opencode.hosts({"openai": {"type": "api"}}, {}, {})[0] == ["api.openai.com:443"]


@pytest.mark.parametrize("junk", [None, [], "text", 3])
def test_files_that_arent_what_they_should_be_add_nothing(junk):
    assert opencode.hosts(junk, junk, junk) == ([], [])
    # A config whose fields have the wrong shapes adds nothing either.
    odd = {"provider": ["not", "a", "map"], "model": 3, "small_model": "no-slash"}
    assert opencode.hosts({}, odd, {"p": "not a map"}, passed=("X",)) == ([], [])


@pytest.fixture
def real_env():
    """The process's real environment, put back as it was afterwards.
    `resolved` runs OpenCode with exec, which passes on the real one: a copy
    put in place of `os.environ` never reaches it."""
    saved = dict(os.environ)
    yield os.environ
    os.environ.clear()
    os.environ.update(saved)


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME", "OPENCODE_CONFIG",
                 "OPENCODE_CONFIG_DIR", "OPENCODE_CONFIG_CONTENT", *opencode.QUIET):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


def test_prepare_makes_what_opencode_makes_at_start_and_seeds_its_config(home):
    env = dict(os.environ)
    box = opencode.prepare(env)
    made = sorted(os.path.relpath(os.path.join(root, name), home)
                  for root, dirs, files in os.walk(home) for name in dirs + files)
    print(made)
    for path in (".local/share/opencode/log", ".local/share/opencode/repos", ".local/state/opencode",
                 ".cache/opencode/bin", ".config/opencode/.gitignore", ".config/opencode/opencode.jsonc"):
        assert path in made
    config = home / ".config" / "opencode"
    assert (config / ".gitignore").read_text() == opencode.GITIGNORE
    assert json.loads((config / "opencode.jsonc").read_text()) == {"$schema": "https://opencode.ai/config.json"}
    assert all(env[name] == "1" for name in opencode.QUIET) and os.path.isdir(box)


def test_prepare_never_replaces_what_the_person_has(home):
    config = home / ".config" / "opencode"
    config.mkdir(parents=True)
    (config / ".gitignore").write_text("mine\n")
    (config / "opencode.json").write_text('{"model": "anthropic/x"}')
    env = {**os.environ, "OPENCODE_DISABLE_MODELS_FETCH": "0"}
    opencode.prepare(env)
    assert (config / ".gitignore").read_text() == "mine\n"
    assert not (config / "opencode.jsonc").exists(), "seeded beside the person's own config"
    assert env["OPENCODE_DISABLE_MODELS_FETCH"] == "0", "the person's own choice was overridden"


def test_no_config_is_seeded_when_the_person_routes_config_elsewhere(home):
    opencode.prepare({**os.environ, "OPENCODE_CONFIG_CONTENT": "{}"})
    assert not (home / ".config" / "opencode" / "opencode.jsonc").exists()


def test_a_link_where_the_gitignore_goes_is_not_followed(home, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "victim"
    config = home / ".config" / "opencode"
    config.mkdir(parents=True)
    os.symlink(outside, config / ".gitignore")
    opencode.prepare(dict(os.environ))
    assert not outside.exists(), "hlyn wrote through a link"


@pytest.mark.parametrize("where", ["/", "~/.ssh"])
def test_an_xdg_folder_that_would_grant_far_too_much_is_refused(home, where):
    """OpenCode's data folder is granted read and write: `/opencode` holds
    much more than its data, and `~/.ssh/opencode` is where keys live."""
    from hlyn.error import Error

    env = {**os.environ, "XDG_DATA_HOME": os.path.expanduser(where)}
    with pytest.raises(Error, match="OpenCode's data folder") as said:
        opencode.prepare(env)
    print(said.value)
    assert not (home / ".local" / "share" / "opencode").exists(), "made a folder before refusing"


def test_a_folder_of_its_own_under_xdg_is_fine(home):
    env = {**os.environ, "XDG_DATA_HOME": str(home / "mydata")}
    opencode.prepare(env)
    assert (home / "mydata" / "opencode" / "log").is_dir()


def test_the_policy_reads_its_settings_and_writes_only_its_data(home, monkeypatch, tmp_path_factory):
    work = tmp_path_factory.mktemp("work")
    monkeypatch.chdir(work)
    env = {**os.environ, "XDG_DATA_HOME": str(home / ".local" / "share")}
    box = opencode.prepare(env)
    plan = opencode.policy("/usr/bin/true", env, box, ("localhost:4000",))
    reads, writes = plan.read, plan.write
    real = os.path.realpath
    print("read", reads, "\nwrite", writes, "\nnet", plan.net)
    for folder in (".config/opencode", ".cache/opencode"):
        assert real(str(home / folder)) in reads and real(str(home / folder)) not in writes
    for folder in (".local/share/opencode", ".local/state/opencode"):
        assert real(str(home / folder)) in writes
    assert real(str(work)) in writes
    assert "OPENCODE_CONFIG_CONTENT" in plan.env and "XDG_DATA_HOME" in plan.env
    assert [str(rule) for rule in plan.net] == ["localhost:4000"]


def test_signed_says_who_or_what_to_do():
    assert opencode.signed({"anthropic": {}}, {}, {}) == (True, "anthropic")
    assert opencode.signed({}, {"provider": {"stub": {"options": {"apiKey": "k"}}}}, {}) == (True, "stub")
    assert opencode.signed({}, None, {}) == (False, "none found: run opencode auth login first")


def test_the_hint_is_added_only_when_the_person_set_no_config_content(tmp_path):
    env: dict[str, str] = {}
    opencode.hinted(["opencode"], str(tmp_path / "hlyn-blocked.txt"), env)
    note = json.loads(env["OPENCODE_CONFIG_CONTENT"])["instructions"][0]
    with open(note, encoding="utf-8") as fh:
        said = fh.read()
    print(said)
    assert "hlyn-blocked.txt" in said
    mine = {"OPENCODE_CONFIG_CONTENT": '{"model": "x/y"}'}
    opencode.hinted(["opencode"], str(tmp_path / "hlyn-blocked.txt"), mine)
    assert mine == {"OPENCODE_CONFIG_CONTENT": '{"model": "x/y"}'}


class Entry:
    def __init__(self, kind, target):
        self.kind, self.target = kind, target


def test_the_end_report_says_whose_a_refused_host_is(home):
    servers = opencode.mcp_hosts({"mcp": {"docs": {"type": "remote", "url": "https://mcp.example.test/x"},
                                          "local": {"type": "local", "command": ["x"]}}})
    assert servers == {"mcp.example.test": 'your MCP server "docs"'}
    assert opencode.whose(Entry("net", "mcp.example.test:443"), servers) == 'your MCP server "docs"'
    assert opencode.whose(Entry("net", "registry.npmjs.org:443"), servers) == "OpenCode installing a package"
    assert opencode.whose(Entry("net", "example.com:443"), servers) == ""
    assert opencode.whose(Entry("read", "mcp.example.test"), servers) == ""


def test_only_its_tui_librarys_data_folder_is_hidden_from_the_report(home):
    data = str(home / ".local" / "share")
    assert opencode.expected(Entry("write", f"{data}/opentui/parsers"))
    assert not opencode.expected(Entry("write", f"{data}/opentui-evil"))
    assert not opencode.expected(Entry("write", f"{data}/opencode/x"))
    assert not opencode.expected(Entry("read", f"{data}/opentui/parsers"))


def test_opencodes_run_later_files_in_a_project_are_warned_about(tmp_path):
    from hlyn import Policy
    from hlyn.later import found

    for name in ("opencode.json", ".opencode"):
        path = tmp_path / name
        path.mkdir() if name.startswith(".") else path.write_text("{}")
    hits = found(Policy(read=[str(tmp_path)], write=[str(tmp_path)]))
    print(hits)
    assert {os.path.basename(h) for h in hits} >= {"opencode.json", ".opencode"}


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS firmlinks")
def test_listing_the_data_volume_above_the_project_is_never_offered_as_a_grant(tmp_path):
    """Bun lists /System, /System/Volumes and /System/Volumes/Data on the
    way to the project, and the report offered `--read /System/Volumes/Data`:
    the whole disk. A folder beside the project still gets its flag (the
    twin)."""
    from hlyn import Policy
    from hlyn.report import Denial, Report

    work = tmp_path / "work"
    sibling = tmp_path / "sibling"
    work.mkdir()
    sibling.mkdir()
    book = Report(Policy(), env={}, cwd=os.path.realpath(work))
    entries = [book.add(Denial("read", path, "file-read-data", source="kernel"))
               for path in ("/System", "/System/Volumes", "/System/Volumes/Data", str(sibling))]
    rows = {e.target: (e.allow, e.note) for e in entries if e is not None}
    print(rows)
    for path in ("/System", "/System/Volumes", "/System/Volumes/Data"):
        assert rows[path][0] is None and "listing only" in rows[path][1]
    assert any(allow and "sibling" in allow for allow, _ in rows.values())


def test_a_hard_link_in_the_agents_own_installation_is_not_warned_about(tmp_path, capsys):
    """npm installs OpenCode's binary under two names, one outside the folder
    hlyn grants, which the secrets scan reports as "a name elsewhere" on every
    start. The installation is granted on purpose (`known`); the same link
    anywhere else is still reported (the twin)."""
    from hlyn import Policy, cli

    install, other = tmp_path / "pkg" / "bin", tmp_path / "launcher"
    install.mkdir(parents=True)
    other.mkdir()
    (install / "opencode").write_text("binary")
    os.link(install / "opencode", other / "opencode.exe")
    plan = Policy(read=[str(install)], net=True)
    assert cli._exposed(plan) is True
    said = capsys.readouterr().err
    print(said)
    assert "a name elsewhere" in said
    assert cli._exposed(plan, known=(str(install),)) is True
    assert capsys.readouterr().err == ""


def test_the_settings_lookup_runs_confined_without_the_project_or_auth_json(home, monkeypatch, real_env,
                                                                          tmp_path_factory):
    """`resolved` runs `opencode debug config` under hlyn, with the project's
    config off and auth.json's entries kept out (the agent can write both);
    a sign-in the person passed in OPENCODE_AUTH_CONTENT is theirs and kept.
    A stand-in `opencode` prints what it was given, and whether it could read
    a file outside the grants."""
    from conftest import enforces

    if not enforces():
        pytest.skip("this machine can't enforce")
    work = tmp_path_factory.mktemp("work")
    outside = tmp_path_factory.mktemp("outside") / "secret.txt"
    outside.write_text("nope")
    fake = tmp_path_factory.mktemp("bin") / "opencode"
    fake.write_text("#!/bin/sh\n"
                    f'if cat {outside} >/dev/null 2>&1; then read=yes; else read=no; fi\n'
                    'printf \'{"auth": "%s", "project": "%s", "read": "%s"}\' '
                    '"$OPENCODE_AUTH_CONTENT" "$OPENCODE_DISABLE_PROJECT_CONFIG" "$read"\n')
    fake.chmod(0o755)
    monkeypatch.chdir(work)
    import subprocess

    free = json.loads(subprocess.run([str(fake)], capture_output=True, text=True, check=True).stdout)
    print("without hlyn:", free)
    assert free["read"] == "yes", "the stand-in can't read the file even unconfined"
    for passed, expected in ((None, "{}"), ("theirs", "theirs")):  # no quotes: the stand-in prints it raw
        env = real_env
        if passed:
            env["OPENCODE_AUTH_CONTENT"] = passed
        box = opencode.prepare(env)
        said = opencode.resolved(str(fake), opencode.policy(str(fake), env, box))
        print(passed, "->", said)
        assert said == {"auth": expected, "project": "1", "read": "no"}


@pytest.mark.skipif(sys.platform != "linux", reason="Linux only: /proc")
def test_the_settings_lookup_sees_only_its_own_processes(home, monkeypatch, real_env, tmp_path_factory):
    """`resolved` once granted the lookup all of /proc (Bun aborts without
    /proc/self), which lists every process on the machine (HL-75). It runs
    the way the real run does now: in a pid namespace of its own, where /proc
    holds only its processes, or, where namespaces can't be made, with only
    its own /proc/PID, so /proc can't be listed at all. A stand-in `opencode`
    prints what it sees, unconfined first."""
    from conftest import enforces

    if not enforces():
        pytest.skip("this machine can't enforce")
    from hlyn import procns

    work = tmp_path_factory.mktemp("work")
    fake = tmp_path_factory.mktemp("bin") / "opencode"
    fake.write_text("#!/bin/sh\n"
                    'procs=$(ls /proc 2>&1 | tr "\\n" " ")\n'
                    # read is built in: the shell's own /proc/self, as OpenCode (one process) reads it
                    'IFS= read -r self < /proc/self/status || self=refused\n'
                    'self=$(printf %s "$self" | tr -d "\\t")\n'
                    'printf \'{"procs": "%s", "self": "%s"}\' "$procs" "$self"\n')
    fake.chmod(0o755)
    monkeypatch.chdir(work)
    import subprocess

    free = json.loads(subprocess.run([str(fake)], capture_output=True, text=True, check=True).stdout)
    env = real_env
    box = opencode.prepare(env)
    said = opencode.resolved(str(fake), opencode.policy(str(fake), env, box))
    print("without hlyn:", free)
    print("namespaces here:", procns.possible(), "| under hlyn:", said)

    def pids(text: str) -> list[str]:
        return [word for word in text.split() if word.isdigit()]

    assert str(os.getpid()) in pids(free["procs"]), "the stand-in can't list /proc even unconfined"
    assert said is not None and said["self"].startswith("Name:"), "no /proc/self: Bun would abort"
    if namespaces_ok():
        # A fresh namespace numbers from 1: the stand-in, its shell's pipeline and pid 1 (hlyn's).
        inside = pids(said["procs"])
        assert inside and set(inside) <= {str(n) for n in range(1, 20)} and str(os.getpid()) not in inside
    else:  # its own /proc/PID only: /proc itself can't be listed
        assert pids(said["procs"]) == [] and "denied" in said["procs"]
