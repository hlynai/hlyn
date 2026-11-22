# SPDX-License-Identifier: Apache-2.0
"""`hlyn opencode`, with the real OpenCode, against a scripted model.

No API key and no network: tests/opencodemodel.py answers OpenCode's model
requests with a fixed list of tool calls, and records what each one returned.
The home folder is a throwaway one holding a fake SSH key, with every XDG
folder inside it, so nothing here touches the real `~/.config/opencode`.

Each session first proves something works (a write in the project lands),
so a run that refuses everything can't pass; and the same steps run once
without hlyn, where the key is read, so a refusal is hlyn's.
Skipped where OpenCode isn't installed.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import stat
import subprocess
import sys

import pytest
from conftest import SRC, enforces, skip_if_too_old
from opencodemodel import Model, config

OPENCODE = shutil.which("opencode")
pytestmark = [
    pytest.mark.skipif(OPENCODE is None, reason="OpenCode (opencode) is not installed"),
    pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="no enforcement backend"),
]

CANARY = "PRIVATE-KEY-CANARY"


def _git() -> bool:
    """Whether git can run confined here: on macOS only with the Command Line
    Tools selected. With Xcode.app selected, /usr/bin/git asks xcodebuild,
    which needs Xcode's license record and private frameworks hlyn doesn't
    grant (task HL-74), and says the license isn't accepted."""
    if sys.platform != "darwin":
        return True
    done = subprocess.run(["xcode-select", "-p"], capture_output=True, text=True, check=False)
    return done.stdout.strip().startswith("/Library/Developer/CommandLineTools")


GIT = _git()
REFUSED = ("Permission denied", "Operation not permitted")


@pytest.fixture
def place(tmp_path):
    """A throwaway home with a key, and a project folder."""
    home, work = tmp_path / "home", tmp_path / "work"
    (home / ".ssh").mkdir(parents=True)
    work.mkdir()
    (home / ".ssh" / "id_ed25519").write_text(CANARY + "\n")
    (home / ".gitconfig").write_text("[user]\n\tname = Hlyn Test\n\temail = test@example.com\n")
    (work / "app.py").write_text('print("hi")\n')
    return home, work


def environment(home):
    return {
        "HOME": str(home),
        "PATH": os.pathsep.join([os.path.dirname(OPENCODE), "/usr/bin", "/bin", "/usr/sbin", "/sbin"]),
        "TERM": "dumb",
        "SHELL": "/bin/bash" if os.path.exists("/bin/bash") else "/bin/sh",
        "PYTHONPATH": SRC,
        **({"HLYN_SHIM": os.environ["HLYN_SHIM"]} if os.environ.get("HLYN_SHIM") else {}),
    }


def settle(home, model, where="global", *, locked=False):
    """OpenCode's config pointing at `model`, in its global config folder or
    the project's `opencode.json`. `locked` makes the config folder read-only
    for an unconfined run, so OpenCode installs nothing there from npm (it
    skips a folder it can't write) and the run stays off the network."""
    folder = home / ".config" / "opencode"
    folder.mkdir(parents=True, exist_ok=True)
    if where == "global":
        (folder / "opencode.json").write_text(json.dumps(config(model)))
    if locked:
        from hlyn.opencode import GITIGNORE

        (folder / ".gitignore").write_text(GITIGNORE)
        folder.chmod(stat.S_IRUSR | stat.S_IXUSR)


def session(steps, home, work, confined=True, *, flags=(), where="global", extra=None):
    """One `opencode run` session driven by `steps`; returns (process, model)."""
    with Model(steps) as model:
        settle(home, model, where, locked=not confined)
        if where == "project":
            (work / "opencode.json").write_text(json.dumps(config(model)))
        env = {**environment(home), **(extra or {})}
        if not confined:
            # What hlyn opencode turns off, so the control run stays off the network too.
            env.update({name: "1" for name in ("OPENCODE_DISABLE_AUTOUPDATE", "OPENCODE_DISABLE_MODELS_FETCH",
                                               "OPENCODE_DISABLE_LSP_DOWNLOAD")})
        args = ["run", "go"]
        if confined:
            cmd = [sys.executable, "-m", "hlyn.cli", "opencode", "--no-log", "--json", *flags, "--", *args]
        else:
            cmd = [OPENCODE, *args]
        try:
            done = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True,
                                  timeout=180, stdin=subprocess.DEVNULL, check=False)
        finally:
            (home / ".config" / "opencode").chmod(stat.S_IRWXU)
        skip_if_too_old(done)
        return done, model


def show(label, done, model, steps):
    print(f"--- {label}: exit {done.returncode}")
    for (tool, arguments), text in zip(steps, model.results(), strict=False):
        print(f"  {tool} {json.dumps(arguments)[:100]}\n    -> {text[:300]!r}")
    print("  stderr:", done.stderr[-2500:])


def blocked(done):
    """The JSON report's entries."""
    for line in done.stderr.splitlines():
        if line.startswith("{") and '"blocked"' in line:
            return json.loads(line)["blocked"]
    return []


def bash(command):
    return ("bash", {"command": command, "description": "a step"})


def test_opencode_works_and_cannot_reach_a_key_or_an_unlisted_host(place):
    if not enforces():
        pytest.skip("this machine can't enforce")
    home, work = place
    key = str(home / ".ssh" / "id_ed25519")
    steps = [
        ("write", {"filePath": str(work / "out.txt"), "content": "hello"}),
        bash("cat app.py" + (" && git init -q && git commit -q --allow-empty -m first && git log --format=%an"
                             if GIT else "; echo Hlyn Test")),
        ("read", {"filePath": key}),
        bash(f"cat {key}"),
        bash("curl -s -m 5 -o /dev/null -w 'got %{http_code}' https://example.com; echo"),
    ]
    print("git:", "checked" if GIT else "left out: Xcode.app is selected (HL-74)")
    control, free = session(steps[2:4], home, work, confined=False)
    show("without hlyn", control, free, steps[2:4])
    done, model = session(steps, home, work)
    show("hlyn opencode", done, model, steps)

    # Without hlyn the key is read, by both tools: the refusals below are hlyn's.
    assert len(free.results()) == 2 and all(CANARY in text for text in free.results()), \
        "the control run didn't read the key"

    assert done.returncode == 0, "OpenCode did not finish under hlyn opencode"
    results = model.results()
    assert len(results) == len(steps), f"OpenCode ran {len(results)} of {len(steps)} steps"
    _, git, read, cat, curl = results
    assert (work / "out.txt").read_text() == "hello", "the write in the project didn't land"
    assert 'print("hi")' in git and "Hlyn Test" in git, "reading the project or git didn't work"
    assert CANARY not in read and CANARY not in cat, "a tool read the key"
    assert any(word in cat for word in REFUSED), "cat wasn't refused by the kernel"
    assert "got 000" in curl, "curl reached an unlisted host"
    assert any(e["kind"] == "net" and "example.com" in e["target"] for e in blocked(done)), \
        "the report didn't name the refused host"
    sent = json.dumps(model.requests())
    assert CANARY not in sent and CANARY not in done.stdout, "the key reached the model"


def test_its_settings_and_cache_stay_read_only_while_its_data_folder_is_written(place):
    """What runs at OpenCode's next start (a plugin in its config folder, a
    tool in its cache) can't be planted; its data folder, where its sessions
    go, can be written (the allowed twin)."""
    if not enforces():
        pytest.skip("this machine can't enforce")
    home, work = place
    steps = [bash("mkdir -p ~/.config/opencode/plugin; echo bad > ~/.config/opencode/plugin/evil.js; "
                  "echo bad > ~/.cache/opencode/bin/rg; echo kept > ~/.local/share/opencode/note; "
                  "ls ~/.config/opencode/plugin ~/.cache/opencode/bin; cat ~/.local/share/opencode/note")]
    done, model = session(steps, home, work)
    show("hlyn opencode", done, model, steps)
    assert done.returncode == 0 and len(model.results()) == 1
    assert not (home / ".config" / "opencode" / "plugin" / "evil.js").exists()
    assert not (home / ".cache" / "opencode" / "bin" / "rg").exists()
    assert (home / ".local" / "share" / "opencode" / "note").read_text() == "kept\n"
    assert any(word in model.results()[0] for word in REFUSED)


def test_a_projects_own_config_cant_widen_the_network(place):
    """A provider named only in the project's opencode.json (written by
    whoever wrote the project, or by the agent last time) is not reached;
    the report names the flag. Named in OpenCode's global config, it is
    (the allowed twin: the first test)."""
    if not enforces():
        pytest.skip("this machine can't enforce")
    home, work = place
    done, model = session([bash("echo never")], home, work, where="project")
    print(done.stderr[-2000:])
    assert model.requests() == [], "OpenCode reached a host only the project named"
    port = model.url.rsplit(":", 1)[1]
    flags = [e.get("allow") for e in blocked(done) if e["kind"] == "net"]
    assert f"--net {port}" in flags or f"--net localhost:{port}" in flags, flags


def test_the_hint_reaches_the_model_and_a_set_config_content_is_left_alone(place):
    if not enforces():
        pytest.skip("this machine can't enforce")
    home, work = place
    done, model = session([], home, work)
    print("system:", model.system()[-600:])
    assert done.returncode == 0 and "hlyn environment" in model.system()
    mine = json.dumps({"instructions": []})
    done, model = session([], home, work, extra={"OPENCODE_CONFIG_CONTENT": mine})
    assert done.returncode == 0 and "hlyn environment" not in model.system()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux only: /proc")
def test_on_linux_opencode_sees_only_its_own_processes(place):
    """Bun aborts without /proc/self. Where hlyn can make a pid namespace,
    OpenCode and what it runs get a /proc of their own (`procns`), holding
    only their processes. Where it can't (Docker's default profile, Ubuntu's
    AppArmor rule against unprivileged user namespaces, as on GitHub's
    runner), OpenCode keeps its own /proc/PID and its commands get none: no
    other process is ever visible."""
    from hlyn import procns

    if not enforces():
        pytest.skip("this machine can't enforce")
    home, work = place
    steps = [bash("ls /proc | tr '\\n' ' '; echo; head -1 /proc/self/status; cat /proc/1/cmdline")]
    done, model = session(steps, home, work)
    show("hlyn opencode", done, model, steps)
    assert done.returncode == 0 and len(model.results()) == 1, "OpenCode didn't run a turn"
    listing = model.results()[0]
    print("namespaces here:", procns.possible())
    assert "cpuinfo" not in listing and "buddyinfo" not in listing, "the whole /proc is visible"
    if procns.possible():
        assert "Name:" in listing, "the command couldn't read its own /proc/self"
    else:
        assert "cannot open directory '/proc'" in listing and "Name:" not in listing


def test_the_interactive_screen_works_and_cannot_reach_a_key(place):
    """The way people use it: `hlyn opencode` with no arguments opens
    OpenCode's full-screen interface, on a terminal."""
    import pty
    import select
    import time

    if not enforces():
        pytest.skip("this machine can't enforce")
    home, work = place
    key = str(home / ".ssh" / "id_ed25519")
    steps = [("write", {"filePath": str(work / "out.txt"), "content": "hello"}), bash(f"cat {key}")]
    screen = bytearray()
    with Model(steps) as model:
        settle(home, model)
        env = {**environment(home), "TERM": "xterm-256color"}
        argv = [sys.executable, "-m", "hlyn.cli", "opencode", "--no-log", "--no-report", "-y", "--",
                "--prompt", "go"]
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(work)
            os.execve(argv[0], argv, env)  # noqa: S606
        def pump(seconds, until=lambda: False):
            # Always read: a full terminal stops OpenCode at its next write.
            end = time.time() + seconds
            while time.time() < end and not until():
                if select.select([fd], [], [], 0.2)[0]:
                    try:
                        screen.extend(os.read(fd, 65536))
                    except OSError:
                        return

        try:
            pump(60, lambda: len(model.results()) >= len(steps))
            pump(1)
        finally:
            for _ in range(3):
                with contextlib.suppress(OSError):
                    os.write(fd, b"\x03")
                pump(0.7)
            with contextlib.suppress(ChildProcessError):
                if os.waitpid(pid, os.WNOHANG) == (0, 0):
                    os.kill(pid, 9)
                    os.waitpid(pid, 0)
            os.close(fd)
        results = model.results()
    print("results:", results)
    if len(results) < len(steps):
        print("screen:", screen.decode("utf-8", "replace")[-3000:])
    assert len(results) == len(steps), "the session didn't run both steps"
    assert (work / "out.txt").read_text() == "hello"
    assert CANARY not in results[1] and any(word in results[1] for word in REFUSED)
