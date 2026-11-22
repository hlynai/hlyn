# SPDX-License-Identifier: Apache-2.0
"""`hlyn opencode`: OpenCode, confined, in one command.

    hlyn opencode                      OpenCode in this folder
    hlyn opencode --read ~/docs        plus one more readable folder
    hlyn opencode -- run "fix it"      arguments after -- go to opencode

Everything here was read in OpenCode's source (v1.19.6) and then measured by
running the real OpenCode under hlyn against a scripted model
(tests/opencodemodel.py); FINDINGS.md, "hlyn opencode". OpenCode gets:

- this folder, to read and write: the project it works on;
- its data and state folders (`~/.local/share/opencode`,
  `~/.local/state/opencode`), to write: its sessions, logs, snapshots and
  saved sign-ins;
- its config and cache folders, to read only. The config folder holds the
  plugins, agents and MCP servers OpenCode starts, and the cache the packages
  and tools it runs: writable, the agent could plant code there that runs the
  next time OpenCode starts, without hlyn too. OpenCode installs nothing in a
  folder it can't write (`Npm.install`), and with the network limited it
  couldn't fetch anything anyway;
- its own installation, to read; any program, to run;
- the network: the model hosts of the providers it is signed in to or
  configured with, outside this project (a project's `opencode.json` is
  written by whoever wrote the project, or by the agent last time);
- its variables (`OPENCODE_*`, the XDG folders, `SHELL`), with every other
  secret removed: a provider's key variable goes in with `--env NAME`;
- a private temporary folder (`TMPDIR`).

OpenCode passes its whole environment to every command it runs, and its
sign-ins are in its data folder: the programs it starts can read its keys.
The network list is what keeps them from going anywhere else.

Each flag adds to this, as for `hlyn run`.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import sys
import tempfile
from collections.abc import MutableMapping
from typing import Any, TextIO
from urllib.parse import urlsplit

from . import agents
from .error import Error
from .policy import Policy

__all__ = ["NAME", "TITLE", "command", "folders", "hosts", "policy", "prepare", "start"]

NAME = "opencode"
TITLE = "OpenCode"
NOTMP = ("hlyn opencode needs its private folder: OpenCode keeps its temporary files there (TMPDIR). "
         "Use hlyn run -- opencode for another layout.")

# Traffic that isn't the model, each off unless the person set the variable:
# the update check (the TUI runs npm, pnpm, bun and brew to find how it was
# installed, every 10 minutes), the model list from models.opencode.ai (the
# binary bundles one, and the cache's copy is read first), and language
# servers downloaded into the cache and run.
QUIET: tuple[str, ...] = (
    "OPENCODE_DISABLE_AUTOUPDATE", "OPENCODE_DISABLE_MODELS_FETCH", "OPENCODE_DISABLE_LSP_DOWNLOAD",
)

# What OpenCode writes in each config folder it loads (`ensureGitignore`),
# exactly. It dies when that write fails with anything but EACCES, which is
# what Seatbelt answers on macOS (EPERM): so hlyn writes it first, as
# OpenCode's own first start would.
GITIGNORE = "node_modules\npackage.json\npackage-lock.json\nbun.lock\n.gitignore"
# And the global config it seeds when there is none (`loadGlobal`).
SEED = '{\n  "$schema": "https://opencode.ai/config.json"\n}'

# The hosts the bundled SDKs call when the catalog names no base URL (read in
# the binary's strings, FINDINGS.md "hlyn opencode"), by OpenCode's provider id.
DEFAULTS: dict[str, str] = {
    "anthropic": "api.anthropic.com", "openai": "api.openai.com",
    "google": "generativelanguage.googleapis.com", "groq": "api.groq.com", "xai": "api.x.ai",
    "mistral": "api.mistral.ai", "cerebras": "api.cerebras.ai", "togetherai": "api.together.xyz",
    "deepinfra": "api.deepinfra.com", "cohere": "api.cohere.com", "perplexity": "api.perplexity.ai",
    "vercel": "ai-gateway.vercel.sh",
}
# A signed-in (OAuth) provider's own hosts: OpenAI refreshes at auth.openai.com
# and calls chatgpt.com (`plugin/openai/codex.ts`); Copilot calls its API
# (`plugin/github-copilot/copilot.ts`).
OAUTH: dict[str, tuple[str, ...]] = {
    "openai": ("auth.openai.com", "chatgpt.com"),
    "github-copilot": ("api.githubcopilot.com",),
}
# What OpenCode reaches for on its own, by host, for the end report.
OWN: dict[str, str] = {
    "registry.npmjs.org": "OpenCode installing a package",
    "github.com": "OpenCode downloading a tool",
    "models.opencode.ai": "OpenCode's list of models",
}
HOSTNAME = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?")


def command(args: list[str]) -> list[str]:
    """`opencode` from PATH, with the arguments meant for it."""
    found = shutil.which("opencode")
    if not found:
        raise Error(
            "opencode is not on PATH. Install OpenCode (https://opencode.ai/docs), "
            "or run another build with hlyn run -- /path/to/opencode."
        )
    return [found, *args]


def early(args: Any, full: list[str]) -> int | None:
    """Nothing to do before the run (`hlyn claude` signs in here)."""
    return None


def _xdg(env: MutableMapping[str, str], name: str, *default: str) -> str:
    # As xdg-basedir does: an empty variable means the default.
    return env.get(name) or os.path.join(os.path.expanduser("~"), *default)


def folders(env: MutableMapping[str, str]) -> dict[str, str]:
    """OpenCode's own folders (`packages/core/src/global.ts`)."""
    return {
        "data": os.path.join(_xdg(env, "XDG_DATA_HOME", ".local", "share"), "opencode"),
        "config": os.path.join(_xdg(env, "XDG_CONFIG_HOME", ".config"), "opencode"),
        "cache": os.path.join(_xdg(env, "XDG_CACHE_HOME", ".cache"), "opencode"),
        "state": os.path.join(_xdg(env, "XDG_STATE_HOME", ".local", "state"), "opencode"),
    }


def _configs(env: MutableMapping[str, str]) -> list[str]:
    """The config folders OpenCode loads that hlyn grants read-only: its own,
    `~/.opencode` when there is one, and `OPENCODE_CONFIG_DIR` when set."""
    found = [folders(env)["config"]]
    home = os.path.join(os.path.expanduser("~"), ".opencode")
    if os.path.isdir(home):
        found.append(home)
    if env.get("OPENCODE_CONFIG_DIR"):
        found.append(os.path.abspath(os.path.expanduser(env["OPENCODE_CONFIG_DIR"])))
    return found


def _check(env: MutableMapping[str, str]) -> None:
    """The XDG folders come from the environment, and OpenCode's are granted
    under them, two read and write: each must be a folder of OpenCode's own,
    not a home, the filesystem root or a place keys live."""
    from .secret import credential

    for kind, path in folders(env).items():
        wide = agents.risky(path, TITLE)
        if wide or credential(os.path.realpath(path)):
            why = wide or "a place keys or tokens live"
            raise Error(f"OpenCode's {kind} folder would be {path}: {why}. "
                        "Point the XDG_* variable at a folder of your own, or unset it.")


def prepare(env: MutableMapping[str, str]) -> str:
    """Set up what OpenCode expects before it starts, and return the private
    temporary folder. OpenCode makes its folders at start, and one it can't
    make ends it before its first request; read-only ones must already exist."""
    _check(env)
    where = folders(env)
    for path in (where["data"], os.path.join(where["data"], "log"), os.path.join(where["data"], "repos"),
                 where["config"], where["state"], os.path.join(where["cache"], "bin")):
        os.makedirs(path, mode=0o700, exist_ok=True)
    for folder in _configs(env):
        if os.path.isdir(folder):
            _write(os.path.join(folder, ".gitignore"), GITIGNORE)
    routed = ("OPENCODE_CONFIG", "OPENCODE_CONFIG_DIR", "OPENCODE_CONFIG_CONTENT")
    if not any(env.get(name) for name in routed):
        names = ("opencode.jsonc", "opencode.json", "config.json")
        if not any(os.path.exists(os.path.join(where["config"], name)) for name in names):
            _write(os.path.join(where["config"], names[0]), SEED)
    # By its real path, as the policy stores `tmp`, so every name for it agrees.
    box = os.path.realpath(tempfile.mkdtemp(prefix="hlyn-opencode-"))
    for name in QUIET:
        env.setdefault(name, "1")
    agents.shells(env, box)
    return box


def _write(path: str, text: str) -> None:
    """Make `path` holding `text`, unless something is there already."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    except FileExistsError:
        return
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def _loads(path: str) -> Any:
    """The JSON in `path`, or None when it is missing or not JSON."""
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _dict(value: object) -> dict[str, Any]:
    """`value` when it is a JSON object, else an empty one: every file read
    here may be anything."""
    return value if isinstance(value, dict) else {}


def _auth(env: MutableMapping[str, str], data: str) -> Any:
    """OpenCode's sign-ins, where it reads them (`Auth.all`): the person's
    `OPENCODE_AUTH_CONTENT`, else auth.json in its data folder."""
    if env.get("OPENCODE_AUTH_CONTENT"):
        try:
            return json.loads(env["OPENCODE_AUTH_CONTENT"])
        except ValueError:
            return None
    return _loads(os.path.join(data, "auth.json"))


def _host(url: object) -> str | None:
    """The `net` entry for a base URL, or None when it isn't a plain
    http(s) URL with a host name (a template such as `${RESOURCE}`)."""
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or not host:
        return None
    if host in ("127.0.0.1", "::1"):
        host = "localhost"
    elif not HOSTNAME.fullmatch(host):
        return None
    return f"{host}:{port or (443 if parts.scheme == 'https' else 80)}"


def hosts(auth: Any, config: Any, catalog: Any, passed: tuple[str, ...] = ()) -> tuple[list[str], list[str]]:
    """The hosts OpenCode's providers need, and the providers whose host
    isn't known (Bedrock and Azure need a region or resource name).

    The providers are the ones OpenCode is signed in to (`auth`, its
    auth.json), the ones its global config names (`config`, as `opencode
    debug config` resolves it, without this project's), and the ones whose key
    variable is passed (`passed`, `--env` names). Each provider's host comes
    from its configured base URL, else the catalog's (`catalog`, its
    models.json), else its SDK's default.

    auth.json is in OpenCode's data folder, which the agent can write, so
    nothing in it is ever made into a host: a provider it names gets only a
    host from the tables above (the config folder and the cache are
    read-only to the agent). An agent can still add a known provider there,
    and the next session reaches that provider's API host."""
    auth, config, catalog = _dict(auth), _dict(config), _dict(catalog)
    configured = _dict(config.get("provider"))
    ids = {str(name) for name in auth} | {str(name) for name in configured}
    for field in ("model", "small_model"):
        if isinstance(config.get(field), str) and "/" in config[field]:
            ids.add(config[field].split("/", 1)[0])
    for name, entry in catalog.items():
        listed = _dict(entry).get("env")
        if isinstance(listed, list) and any(var in passed for var in listed):
            ids.add(str(name))
    found: list[str] = []
    unknown: list[str] = []
    for name in sorted(ids):
        options = _dict(_dict(configured.get(name)).get("options"))
        host = (_host(options.get("baseURL")) or _host(_dict(catalog.get(name)).get("api"))
                or (f"{DEFAULTS[name]}:443" if name in DEFAULTS else None))
        signed = _dict(auth.get(name))
        extra = [f"{h}:443" for h in OAUTH.get(name, ())] if signed.get("type") == "oauth" else []
        if name == "github-copilot" and signed.get("enterpriseUrl"):
            # Its host is free text in auth.json, which the agent can write:
            # said, never allowed (`hosts` docstring).
            unknown.append(f"{name} (enterprise)")
            continue
        if host is None and not extra:
            unknown.append(name)
        for item in ([host] if host else []) + extra:
            if item not in found:
                found.append(item)
    return found, unknown


def resolved(binary: str, base: Policy, timeout: float = 30) -> dict[str, Any] | None:
    """OpenCode's global config as OpenCode itself resolves it (`opencode
    debug config`: its files, `{env:...}` and `{file:...}` substitutions,
    `OPENCODE_CONFIG`, `OPENCODE_CONFIG_CONTENT`), without this project's
    (`OPENCODE_DISABLE_PROJECT_CONFIG`). Run confined, with no network, before
    the real run. None when it can't be read: hlyn then takes the providers
    from auth.json alone, and the report names any other host.

    It runs the way the real run does (`cli._launch` with `own`): on Linux
    Bun aborts without /proc/self, and there the lookup gets a pid namespace
    with a /proc of its own, or else its own /proc/PID, never the machine's
    /proc (HL-75). A helper process does it, its output going to a file, in
    a session of its own that is ended after `timeout` seconds."""
    import signal
    import time

    from . import cli

    # The variables set below, kept by name: the policy keeps only names that existed when it was made.
    named = ("OPENCODE_AUTH_CONTENT", "OPENCODE_DISABLE_PROJECT_CONFIG", *QUIET)
    kept = base.env if base.env is True else tuple(dict.fromkeys((*(base.env or ()), *named)))
    plan = base.with_(net=False, log=False, env=kept)
    with tempfile.TemporaryFile() as out:
        helper = os.fork()
        if helper == 0:  # pragma: no cover - the child's coverage isn't collected
            try:
                os.setsid()
                with open(os.devnull, "r+b") as null:
                    os.dup2(null.fileno(), 0)
                    os.dup2(null.fileno(), 2)
                os.dup2(out.fileno(), 1)
                # The project's config left out, and auth.json's entries kept
                # out of config substitution (the agent can write both); a
                # sign-in the person passed is theirs. All OPENCODE_*: kept.
                os.environ.setdefault("OPENCODE_AUTH_CONTENT", "{}")
                os.environ["OPENCODE_DISABLE_PROJECT_CONFIG"] = "1"
                os.environ.update({name: "1" for name in QUIET})
                code = cli._launch([binary, "debug", "config"], plan, quiet=True, own=True)
            except BaseException:  # noqa: BLE001 - whatever it was, there is no config to read
                code = 70
            os._exit(code)
        end = time.monotonic() + timeout
        status = None
        while status is None:
            done, found = os.waitpid(helper, os.WNOHANG)
            if done:
                status = found
            elif time.monotonic() > end:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(helper, signal.SIGKILL)
                os.waitpid(helper, 0)
                return None
            else:
                time.sleep(0.02)
        if os.waitstatus_to_exitcode(status) != 0:
            return None
        out.seek(0)
        try:
            data = json.loads(out.read().decode("utf-8", "replace"))
        except ValueError:
            return None
    return data if isinstance(data, dict) else None


def _others(env: MutableMapping[str, str]) -> list[str]:
    """Files OpenCode reads outside its folders, where they exist: Claude
    Code's instructions and skills (OpenCode reads them too, unless told not
    to) and the shared skills folder. Instructions, not keys."""
    home = os.path.expanduser("~")
    found = [os.path.join(home, ".agents", "skills")]
    if not env.get("OPENCODE_DISABLE_CLAUDE_CODE"):
        found += [os.path.join(home, ".claude", "CLAUDE.md"), os.path.join(home, ".claude", "skills")]
    if env.get("OPENCODE_CONFIG"):
        found.append(os.path.abspath(os.path.expanduser(env["OPENCODE_CONFIG"])))
    return [path for path in found if os.path.exists(path)]


def policy(binary: str, env: MutableMapping[str, str], tmp: str, net: tuple[str, ...] = ()) -> Policy:
    """What OpenCode needs, as a policy. `tmp` is the folder `prepare` made;
    `net` the hosts `hosts` found."""
    cwd = os.getcwd()
    where = folders(env)
    read = [cwd, *agents.install(binary), *_configs(env), where["cache"], *_others(env), *agents.basics()]
    # OPENCODE_CONFIG_CONTENT by name too: `hinted` may set it after this.
    keep = sorted({
        name for name in env
        if name.startswith("OPENCODE_")
        or name in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME",
                    *agents.KEPT)
    } | {"OPENCODE_CONFIG_CONTENT"})
    return Policy(
        read=tuple(dict.fromkeys(read)),
        write=(cwd, where["data"], where["state"], *(["/dev/tty"] if os.path.exists("/dev/tty") else [])),
        exec=True,
        net=net,  # type: ignore[arg-type]  # host strings; Policy parses them
        env=tuple(keep),
        tmp=tmp,
    )


def _searcher(env: MutableMapping[str, str]) -> bool:
    """Whether OpenCode's search tools will find ripgrep: on PATH, or the copy
    OpenCode keeps in its cache. Otherwise it downloads one from github.com,
    which hlyn refuses (`packages/core/src/ripgrep/binary.ts`)."""
    return bool(shutil.which("rg")) or os.path.isfile(os.path.join(folders(env)["cache"], "bin", "rg"))


def signed(auth: Any, config: Any, env: MutableMapping[str, str]) -> tuple[bool, str]:
    """Whether and how OpenCode will sign in, for the opening table."""
    names = sorted(str(name) for name in auth) if isinstance(auth, dict) else []
    configured = config.get("provider") if isinstance(config, dict) else None
    if isinstance(configured, dict):
        names += sorted(name for name, entry in configured.items()
                        if isinstance(entry, dict) and isinstance(entry.get("options"), dict)
                        and entry["options"].get("apiKey") and name not in names)
    if env.get("OPENCODE_API_KEY"):
        names.append("opencode (OPENCODE_API_KEY)")
    if not names:
        return False, "none found: run opencode auth login first"
    return True, ", ".join(names)


def expected(entry: object) -> bool:
    """Refusals `hlyn opencode` expects, left out of its report: its TUI
    library saving parser data in `~/.local/share/opentui` (it runs without),
    and macOS reading the text-encoding hint of a home other than HOME. The
    record and `--json` keep them."""
    kind, target = getattr(entry, "kind", ""), str(getattr(entry, "target", ""))
    data = os.path.join(_xdg(os.environ, "XDG_DATA_HOME", ".local", "share"), "opentui")
    from .report import tilde

    if kind == "read" and os.path.basename(target) == ".CFUserTextEncoding":
        return True  # macOS reads it from the account's home, whatever HOME says
    return kind == "write" and any(target == name or target.startswith(name + os.sep)
                                   for name in (data, tilde(data)))


def whose(entry: object, servers: dict[str, str]) -> str:
    """What started a refused connection: one of OpenCode's MCP servers
    (`servers`, from its global config), or OpenCode itself."""
    if getattr(entry, "kind", "") != "net":
        return ""
    host = str(getattr(entry, "target", "")).rsplit(":", 1)[0]
    return servers.get(host) or OWN.get(host, "")


def mcp_hosts(config: Any) -> dict[str, str]:
    """Hosts of the remote MCP servers OpenCode's global config names."""
    found: dict[str, str] = {}
    servers = config.get("mcp") if isinstance(config, dict) else None
    for name, entry in (servers.items() if isinstance(servers, dict) else ()):
        url = entry.get("url") if isinstance(entry, dict) else None
        host = urlsplit(url).hostname if isinstance(url, str) else None
        if host:
            found.setdefault(host, f'your MCP server "{name}"')
    return found


def hinted(full: list[str], path: str, env: MutableMapping[str, str]) -> list[str]:
    """Tell the model where hlyn lists what it refused (`report.Blocked`):
    one instructions file, in hlyn's private folder beside that list, added
    through `OPENCODE_CONFIG_CONTENT` (OpenCode adds configured instructions
    to the ones it has). Nothing is written into the person's project, and a
    `OPENCODE_CONFIG_CONTENT` they set themselves is left as it is."""
    if env.get("OPENCODE_CONFIG_CONTENT"):
        return full
    note = os.path.join(os.path.dirname(path), "hlyn-instructions.md")
    _write(note, f"This session runs in an hlyn environment that refuses what it wasn't given. When a "
                 f"file, command or network access is refused, read {path} (also $HLYN_BLOCKED): it says "
                 f"why and which hlyn flag would allow it. You can't change it from inside; tell the user "
                 f"the flag.\n")
    env["OPENCODE_CONFIG_CONTENT"] = json.dumps({"instructions": [note]})
    return full


def start(full: list[str], env: MutableMapping[str, str], passed: tuple[str, ...] = ()) -> agents.Start:
    """Everything `hlyn opencode` works out before asking: the folders made,
    the providers and their hosts, the policy, and the opening table."""
    from .report import tilde

    box = prepare(env)
    tools = agents.developer(env)
    where = folders(env)
    auth = _auth(env, where["data"])
    catalog = _loads(os.path.join(where["cache"], "models.json"))
    bare = policy(full[0], env, box)
    config = resolved(full[0], bare)
    found, unknown = hosts(auth, config, catalog, passed)
    base = policy(full[0], env, box, tuple(found))
    sign = signed(auth, config, env)
    notes: list[agents.Row] = [("!", "yellow", ["its keys", "readable by the programs it runs", ""])]
    if config is None:
        notes.append(("!", "yellow", ["its settings", "unreadable: run opencode debug config", ""]))
    if unknown:
        notes.append(("!", "yellow", ["no host for", unknown, "add --net HOST"]))
    if tools:
        notes.append(tools)
    if not _searcher(env):
        fix = "brew install ripgrep" if sys.platform == "darwin" else "install ripgrep"
        notes.append(("!", "yellow", ["code search", f"needs ripgrep: {fix}", ""]))
    own: list[agents.Row] = [
        ("✓", "green", ["OpenCode's data", [tilde(where["data"]), tilde(where["state"])], "read + write"]),
        ("✓", "green", ["its settings", [tilde(p) for p in (*_configs(env), where["cache"])], "read"]),
    ]
    servers = mcp_hosts(config)

    def show(plan: Policy, secrets: list[str], runs: list[str], log: str | None, stream: TextIO) -> str:
        return agents.describe("hlyn opencode: OpenCode, confined", TITLE, own, plan, base, sign,
                               secrets, runs, log, stream, notes)

    def who(entry: object) -> str:
        return whose(entry, servers)

    # Its data and state folders hold its sign-ins and snapshots, and its
    # installation may be a hard link (npm's): all granted on purpose.
    known = (where["data"], where["state"], *agents.install(full[0]))
    return agents.Start(base=base, known=known, note=None, show=show, hide=expected, who=who)
