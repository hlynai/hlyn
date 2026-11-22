# SPDX-License-Identifier: Apache-2.0
"""What every coding agent needs under hlyn, whichever it is (`claude`,
`opencode`): the system files its shell and git read, the kernel settings its
runtime reads on Linux, where its record goes, and the table it shows before
it starts.

Each list here was measured by running the real agents under hlyn and reading
what was refused (FINDINGS.md, "hlyn claude" and "hlyn opencode").
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import textwrap
from collections.abc import Callable, MutableMapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, TextIO

from .policy import Policy, under

# System shell start-up files, read by the shell an agent's tool starts (and,
# on macOS, the PATH list its path_helper reads). World-readable
# configuration, no secrets; refused, each command reports them.
SHELLS: tuple[str, ...] = (
    "/etc/profile", "/etc/zprofile", "/etc/zshrc", "/etc/zshenv", "/etc/bashrc", "/etc/bash.bashrc",
    "/etc/paths", "/etc/paths.d", "/etc/profile.d",
)

# git's configuration. git stops ("fatal: unable to access") when a config
# file exists and can't be read, so without these every git command fails for
# anyone with a ~/.gitconfig, or with Homebrew's git. `~/.git-credentials`
# stays closed, and so does `~/.config/git/credentials`, git's other
# credential store: the files git reads there are named, not the folder.
GIT: tuple[str, ...] = (
    "/etc/gitconfig", "/opt/homebrew/etc/gitconfig", "/usr/local/etc/gitconfig",
    "~/.gitconfig", "~/.config/git/config", "~/.config/git/ignore", "~/.config/git/attributes",
)

# macOS: /usr/bin/git and the other developer tools are stubs that run the
# real ones from here, and git reads iconv's tables. CoreFoundation reads
# ~/.CFUserTextEncoding (the user's text encoding) in every program.
TOOLS: tuple[str, ...] = (
    "/Library/Developer/CommandLineTools", "/Applications/Xcode.app", "/usr/share/i18n",
    "~/.CFUserTextEncoding",
)

# Linux: kernel settings Bun (Claude Code's and OpenCode's runtime) reads to
# size its memory, refused on every run otherwise. Single files of numbers,
# nothing per process. (It also needs its own /proc/self, in every program it
# starts: `procns`, `cli._own`.)
KERNEL: tuple[str, ...] = (
    "/sys/kernel/mm/transparent_hugepage/enabled", "/proc/sys/vm/mmap_min_addr",
    "/proc/sys/vm/overcommit_memory", "/sys/devices/system/cpu/online",
)


def _limits() -> list[str]:
    """Linux: the memory and CPU limits of the cgroup hlyn runs in, which the
    command starts in too, read by Bun the same way."""
    try:
        with open("/proc/self/cgroup", encoding="utf-8") as fh:
            line = next((row for row in fh if row.startswith("0::")), "")
    except OSError:
        return []
    where = os.path.join("/sys/fs/cgroup", line[3:].strip().lstrip("/"))
    return [os.path.join(where, name) for name in ("memory.max", "memory.high", "cpu.max")]


def basics() -> list[str]:
    """The system files above that exist here, plus the terminal the person
    started the agent on. The shell an agent's tool runs opens it for job
    control and prompts, and reports a refusal on every command without it.
    Typing into it stays refused by both kernels (`TIOCSTI`; FINDINGS.md,
    "Terminal control"), which is the dangerous part."""
    extra = [*SHELLS, *GIT, "/dev/tty"]
    if sys.platform == "darwin":
        extra += TOOLS
    elif sys.platform == "linux":
        extra += [*KERNEL, *_limits()]
    return [path for path in map(os.path.expanduser, extra) if os.path.exists(path)]


def install(binary: str) -> list[str]:
    """The agent's installation, to read, by both names: the command is
    usually a link in a bin folder (`~/.local/bin`) pointing at the version
    it runs, and the agent lists both while starting. A folder that holds much
    more than the installation (a binary kept directly in ~ or /) is granted
    as the one file instead."""
    read = []
    for name in (os.path.realpath(binary), binary):
        folder = os.path.dirname(name)
        read.append(name if risky(folder) else folder)
    return read


def shells(env: MutableMapping[str, str], box: str) -> None:
    """Point the scratch files the agent's shell and tools make outside
    TMPDIR into `box`, the private temporary folder: zsh, the macOS default
    shell, makes its here-document files at $TMPPREFIX* (/tmp/zsh by default);
    xcrun (behind /usr/bin/git on macOS) caches in the per-user temporary
    folder every app shares, and prints an error on each call when refused."""
    env.setdefault("TMPPREFIX", os.path.join(box, "zsh"))
    if sys.platform == "darwin":
        env.setdefault("xcrun_db", os.path.join(box, "xcrun_db"))


# Variables every agent's environment keeps by name: where its shell and
# xcrun put their scratch files (`shells`), and which developer tools the
# macOS stubs run (`developer`). Paths, no secrets.
KEPT: tuple[str, ...] = ("SHELL", "TMPPREFIX", "xcrun_db", "DEVELOPER_DIR")

# macOS: Apple's Command Line Tools, where /usr/bin/git and the other stubs
# find the real tools without asking Xcode.
CLT = "/Library/Developer/CommandLineTools"


def _selected() -> str:
    """The developer folder `xcode-select` points the stubs at, or ""."""
    try:
        done = subprocess.run(["/usr/bin/xcode-select", "-p"], capture_output=True, text=True,
                              timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def developer(env: MutableMapping[str, str]) -> Row | None:
    """macOS: point the developer-tool stubs at the Command Line Tools when
    Xcode.app is selected, and say so in the opening table.

    With Xcode.app selected, /usr/bin/git (and python3, clang, make) runs
    xcrun, which finds the real tool by running `xcodebuild -find` unless its
    cache already knows it. The agent's cache is new each run (`shells`), and
    xcodebuild can't run confined: it reads Xcode's license record and
    private frameworks and crashes, so git said the license wasn't accepted
    (FINDINGS.md, "git under Xcode.app"). With DEVELOPER_DIR at the Command
    Line Tools, xcrun finds them there without xcodebuild. A DEVELOPER_DIR
    the person set is theirs and left alone."""
    if sys.platform != "darwin" or env.get("DEVELOPER_DIR"):
        return None
    chosen = _selected()
    if ".app" + os.sep not in chosen:
        return None
    if os.path.exists(os.path.join(CLT, "usr", "bin", "git")):
        env["DEVELOPER_DIR"] = CLT
        return ("✓", "green", ["developer tools", "Command Line Tools", "run"])
    return ("!", "yellow", ["git", "xcode-select --install", "won't run"])


def record(writable: tuple[str, ...] | bool = (), name: str = "claude") -> str:
    """Where `hlyn <name>` keeps its record of what was allowed and refused.

    Not the terminal: the record's lines would draw over the agent's screen.
    A file in the person's own log folder instead, outside the project;
    `--log PATH` puts it elsewhere and `--no-log` turns it off. If that folder
    is one the agent may write (started in the home folder), the record goes
    to a private folder under the system's temporary folder instead, where it
    can't be replaced (`Policy` refuses a log the agent could delete).
    """
    home = os.path.expanduser("~")
    if sys.platform == "darwin":
        folder = os.path.join(home, "Library", "Logs", "hlyn")
    else:
        state_home = os.environ.get("XDG_STATE_HOME") or os.path.join(home, ".local", "state")
        folder = os.path.join(state_home, "hlyn")
    real = os.path.realpath(folder)
    if writable is True or any(under(real, os.path.realpath(item)) for item in writable or ()):
        folder = os.path.join(tempfile.gettempdir(), f"hlyn-{os.getuid()}")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    return os.path.join(folder, f"{name}.jsonl")


def risky(where: str, who: str = "Claude Code") -> str | None:
    """Why granting `where` whole, read and write, gives the agent far more
    than a project, or None."""
    real = os.path.realpath(where)
    home = os.path.realpath(os.path.expanduser("~"))
    if real == home:
        return f"this is your home folder: {who} could read and change everything in it"
    if real == "/" or real == os.path.dirname(home) or (len(real.split(os.sep)) <= 2 and real != home):
        return f"{real} holds much more than a project: {who} could read and change all of it"
    return None


def names(paths: list[str]) -> list[str]:
    """`paths` as a person would type them: ./ inside this folder, ~/ in
    the home folder; each once."""
    from .report import safe, tilde

    here = os.path.realpath(os.getcwd())
    named: list[str] = []
    for path in paths:
        real = os.path.realpath(path)
        name = safe("./" + os.path.relpath(real, here) if real.startswith(here + os.sep) else tilde(real))
        if name not in named:
            named.append(name)
    return named


Row = tuple[str, str, list[str | list[str]]]  # mark, colour, cells


@dataclass(frozen=True)
class Start:
    """What `hlyn <agent>` worked out before asking (`cli._agent`): the
    policy flags add to (`base`), the folders granted on purpose and so not
    warned about (`known`), a note to print when nobody is asked, the opening
    table (`show`), and, for the end report, the refusals it expects (`hide`)
    and what started a refused connection (`who`)."""

    base: Policy
    known: tuple[str, ...]
    note: str | None
    show: Callable[[Policy, list[str], list[str], str | None, TextIO], str]
    hide: Callable[[object], bool]
    who: Callable[[object], str]


def describe(title: str, who: str, own: Sequence[Row], plan: Policy, base: Policy, signed: tuple[bool, str],
             secrets: list[str], runs: list[str], log: str | None, stream: TextIO | None = None,
             notes: Sequence[Row] = ()) -> str:
    """What `hlyn <agent>` is about to give the agent, as a table to take in
    at a glance: what it can use (✓), what it can't (✗), what to watch (!).
    `own` is the agent's own rows after "this folder" (its state folders);
    `notes` are its warnings, shown before "everything else". Fitted to the
    window; nothing wraps."""
    from .report import tilde
    from .term import Paint, table, width

    stream = stream or sys.stderr
    paint, cols = Paint(stream), width(stream)
    cwd = os.getcwd()

    lines = [paint(title, "bold"), ""]
    danger = risky(cwd, who)
    if danger:
        # A warning is a sentence, so it wraps to the window (a table cell is cut instead).
        said = textwrap.wrap(danger[0].upper() + danger[1:] + ". Start it inside a project folder instead.",
                             cols - 5)
        lines += [f"  {paint('!', 'red', 'bold')}  {paint(said[0], 'red')}",
                  *(f"     {paint(more, 'red')}" for more in said[1:]), ""]
    rows: list[Row] = []

    def add(mark: str, colour: str, what: str, where: str | list[str], access: str = "") -> None:
        rows.append((mark, colour, [what, where, access]))

    add("✓", "green", "this folder", tilde(cwd), "read + write")
    rows.extend(own)
    named = plan.net if isinstance(plan.net, tuple) else ()
    hosts = (["any host"] if plan.net is True
             else [str(h).removesuffix(":443") for h in named] or ["none"])
    add("✓", "green", "network", hosts, "connect")
    add("✓", "green", "programs", "any, confined the same way", "run")
    ok, how = signed
    add("✓" if ok else "!", "green" if ok else "yellow", "sign-in", how, "use" if ok else "")
    for field, word in (("read", "read"), ("write", "read + write")):
        mine, theirs = getattr(plan, field), getattr(base, field)
        if mine is True:
            add("✓", "green", "also", "every file", word)
        elif isinstance(mine, tuple):
            extra = [tilde(p) for p in mine if p not in (theirs or ())]
            if extra:
                add("✓", "green", "also", extra, word)
    if plan.shm:
        add("!", "yellow", "also", "shared memory", "use")
    if plan.env is True:
        add("✓", "green", "also", "your whole environment, secrets included")
    rows.extend(notes)
    add("✗", "red", "everything else", "other folders, hosts, your keys", "blocked")
    if secrets:
        found = names(secrets)
        add("!", "yellow", "secret" if len(found) == 1 else "secrets", found, "readable")
    if runs:
        add("!", "yellow", "runs later", names(runs), "writable")
    lines += table(["what", "where", "access"], rows, cols, paint)
    if runs:
        lines.append(paint("  ! runs later: what's written there runs outside hlyn", "dim"))
    if log:
        lines += ["", paint(f"  record of what it's refused: {tilde(log)}", "dim")]
    return "\n".join(lines)


class Kit(Protocol):
    """The module that knows one agent (`claude`, `opencode`), as `cli._agent` uses it."""

    NAME: str
    TITLE: str
    NOTMP: str

    def command(self, args: list[str]) -> list[str]: ...

    def early(self, args: Any, full: list[str]) -> int | None: ...

    def start(self, full: list[str], env: MutableMapping[str, str],
              passed: tuple[str, ...] = ()) -> Start: ...

    def hinted(self, full: list[str], path: str, env: MutableMapping[str, str]) -> list[str]: ...
