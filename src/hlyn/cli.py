# SPDX-License-Identifier: Apache-2.0
"""The command line.

    hlyn run -- python agent.py          confine, then run it
    hlyn claude                          Claude Code, confined to this folder
    hlyn opencode                        OpenCode, confined to this folder
    hlyn probe                          what can this machine enforce
    hlyn show --read /src                what would this policy grant
    hlyn presets                         what is available out of the box

`run` is the whole onboarding story for anyone who would rather not touch their
code: the agent is confined before its first instruction, and nothing inside it
needs to know.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from typing import TYPE_CHECKING, Any, NoReturn

from . import __version__, agents, caps, jail, limits, pgroup, spec, terminal
from .error import Error, Invalid
from .policy import Policy, plain, ports, preset, presets

if TYPE_CHECKING:
    from .tree import Held

__all__ = ["build", "main"]


def build() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(
        prog="hlyn",
        description="Runtime containment for AI agents. Denies everything not granted.",
    )
    top.add_argument("-V", "--version", action="version", version=f"hlyn {__version__}")
    sub = top.add_subparsers(dest="verb", required=True)

    def grants(p: argparse.ArgumentParser, starts: bool = True) -> None:
        if starts:
            p.add_argument("-p", "--preset", metavar="NAME", help=f"one of: {', '.join(sorted(presets))}")
            p.add_argument("-f", "--policy", metavar="FILE",
                           help="read the policy from a .toml, .json or .yaml file")
        p.add_argument("--read", action="append", metavar="PATH", default=[],
                       help="readable path (repeatable)")
        p.add_argument("--write", action="append", metavar="PATH", default=[],
                       help="writable path (repeatable)")
        p.add_argument("--exec", action="append", metavar="PATH", default=[],
                       help="runnable program (repeatable)")
        p.add_argument("--exec-any", action="store_true", help="allow running any program")
        # No `type=int`: a host is as valid here as a port.
        p.add_argument("--net", action="append", metavar="HOST|PORT", default=[],
                       help="reachable host (api.openai.com, *.example.com, localhost:5432, "
                            "10.0.0.5:5432) or TCP port (443: every host on it, UDP stays open); "
                            "hosts or ports, not both; repeatable")
        p.add_argument("--net-any", action="store_true", help="allow all network access")
        p.add_argument("--env", action="append", metavar="NAME", default=[],
                       help="environment variable to keep (repeatable)")
        p.add_argument("--env-any", action="store_true", help="keep the whole environment, secrets included")
        p.add_argument("--shm", action="store_true",
                       help="allow POSIX shared memory and semaphores, which Python multiprocessing "
                            "(Lock, Queue, Pool, shared_memory) needs; on Linux this opens /dev/shm, "
                            "where the agent can also reach your other programs' segments; on a Mac "
                            "only the names Python makes (/mp-*, /psm_*)")
        p.add_argument("--no-tmp", action="store_true", help="do not provide a private scratch directory")
        p.add_argument("--log", metavar="PATH", help="write the record here instead of stderr")
        p.add_argument("--no-log", action="store_true", help="record nothing")
        p.add_argument("--seal-every", action="append", metavar="TIME|SIZE", default=[],
                       help="seal the record while the run goes, every TIME (30s, 5m) or SIZE "
                            "(64MB), whichever comes first (default 1m and 8MB); end seals only "
                            "when the run ends. Repeatable")
        limits.flags(p)
        caps.flags(p)

    go = sub.add_parser("run", help="confine this shell's child, then run a command")
    grants(go)
    go.add_argument("--keep-fd", action="append", type=int, metavar="N", default=[],
                    help="pass on open descriptor N (3 or more; repeatable). Every other one "
                         "above 2 is closed")
    go.add_argument("--no-stdin", action="store_true",
                    help="give the command /dev/null as its standard input (otherwise it reads "
                         "whatever this shell hands it)")
    go.add_argument("--no-report", action="store_true",
                    help="do not list what was blocked when the command ends")
    go.add_argument("--json", action="store_true",
                    help="print the list of what was blocked as JSON (on stderr)")
    go.add_argument("cmd", nargs=argparse.REMAINDER, help="-- command to run")

    cc = sub.add_parser(
        "claude", help="run Claude Code confined to this folder (flags add to what it gets)",
    )
    grants(cc, starts=False)
    cc.add_argument("--no-report", action="store_true",
                    help="do not list what was blocked when Claude Code ends")
    cc.add_argument("--json", action="store_true",
                    help="print the list of what was blocked as JSON (on stderr)")
    cc.add_argument("-y", "--yes", action="store_true",
                    help="start without showing what Claude Code gets and asking first")
    cc.add_argument("--login", action="store_true",
                    help="macOS: sign in once with `claude setup-token` and keep the token in your "
                         "keychain, outside the agent's reach")
    cc.add_argument("--logout", action="store_true", help="macOS: remove the token --login kept")
    cc.add_argument("cmd", nargs=argparse.REMAINDER, help="-- arguments for claude")

    oc = sub.add_parser(
        "opencode", help="run OpenCode confined to this folder (flags add to what it gets)",
    )
    grants(oc, starts=False)
    oc.add_argument("--no-report", action="store_true",
                    help="do not list what was blocked when OpenCode ends")
    oc.add_argument("--json", action="store_true",
                    help="print the list of what was blocked as JSON (on stderr)")
    oc.add_argument("-y", "--yes", action="store_true",
                    help="start without showing what OpenCode gets and asking first")
    oc.add_argument("cmd", nargs=argparse.REMAINDER, help="-- arguments for opencode")

    keep = sub.add_parser("log", help="check a --log file for edits")
    keeps = keep.add_subparsers(dest="act", required=True)
    verify = keeps.add_parser("verify", help="say whether the log is intact, edited or cut short")
    verify.add_argument("file", help="the --log file")
    verify.add_argument("--anchor", metavar="HASH",
                        help="the last seal's hash as you kept it; the log must end in that seal")
    verify.add_argument("--json", action="store_true", help="print as JSON")

    check = sub.add_parser("probe", help="report what this machine can enforce")
    check.add_argument("--json", action="store_true", help="print as JSON")
    check.add_argument("--quick", action="store_true",
                       help="read the kernel's version and libraries only; don't confine a test program")

    kinds = sub.add_parser("presets", help="list the built-in presets and what each grants")
    kinds.add_argument("--json", action="store_true", help="print as JSON")

    look = sub.add_parser(
        "watch", help="run a Python program unconfined and print the policy it would need",
    )
    look.add_argument("--json", action="store_true", help="print as JSON rather than TOML")
    look.add_argument("cmd", nargs=argparse.REMAINDER, help="-- command to run")

    show = sub.add_parser("show", help="print the policy a set of flags produces")
    grants(show)
    show.add_argument("--intent", action="store_true",
                      help="print what was asked for, as a policy file, instead of what it resolves to")
    show.add_argument("--json", action="store_true", help="print as JSON rather than TOML")
    return top


def _policy(args: argparse.Namespace, start: Policy | None = None) -> Policy:
    """Turn flags into a policy, without applying anything. `start`, when
    given, is the policy the flags add to (`hlyn claude`'s).

    A file and a preset are both starting points, and flags add to whichever
    was given -- never replace or narrow it. They are mutually exclusive on
    purpose: silently layering a file on top of a preset would make the
    effective policy something neither document states.

    `--net` is the one field where that "always widen" rule is wrong (design
    4.1, gap 8.6). A bare port or host already means "reachable"; if the base
    already allows any network, naming one is the user asking to restrict to
    it, not to add it to "any". `--net` narrows an open network instead of
    being silently swallowed by it, and says so on stderr. `--net-any` is the
    explicit way to keep it open. Every other field (`--read`, `--write`,
    `--exec`, `--env`) only ever widens: naming a path or name on top of a
    field that already grants everything is a no-op, since the wider grant
    already covers it, so there is nothing misleading about leaving it be.
    """
    preset_, file = getattr(args, "preset", None), getattr(args, "policy", None)
    if preset_ and file:
        raise Error("give either --preset or --policy, not both: each is a whole policy.")
    if start is not None:
        base = start
    elif file:
        base = spec.load(file)
    elif preset_:
        base = jail._plan(preset_, {})
    else:
        base = Policy()
    net_from = None
    if base.net is True and start is None:
        if file:
            net_from = f"net = true in {file}"
        elif preset_:
            net_from = f"--preset {preset_}"
    edits: dict[str, object] = {}
    # A link is granted as what it names (`policy.real`); say so, since that
    # is not the path that was typed.
    from .policy import linked

    for flag, typed in (("--read", args.read), ("--write", args.write), ("--exec", args.exec)):
        for name, target in linked(typed or ()):
            print(f"hlyn: {flag} {name} is a link; granting what it names: {target}", file=sys.stderr)
    if args.read:
        edits["read"] = _add(base.read, args.read)
    if args.write:
        edits["write"] = _add(base.write, args.write)
    if args.exec_any:
        edits["exec"] = True
    elif args.exec:
        edits["exec"] = _add(base.exec, args.exec)
    if args.net_any:
        edits["net"] = True
    elif args.net:
        edits["net"] = _narrow_net(base.net, args.net, net_from)
    if args.env_any:
        edits["env"] = True
    elif args.env:
        edits["env"] = _add(base.env, args.env)
    if args.no_tmp:
        edits["tmp"] = False
    if getattr(args, "shm", False):
        edits["shm"] = True
    if args.no_log:
        edits["log"] = False
    elif args.log:
        edits["log"] = args.log
    return base.with_(**edits) if edits else base


def _add(base: tuple[object, ...] | bool, extra: list[str]) -> object:
    """A field widened by flags. A field already granting everything stays so."""
    if base is True:
        return True
    return [*(base or ()), *extra]


def _narrow_net(base: tuple[object, ...] | bool, extra: list[str], source: str | None) -> object:
    """`--net` widens a list of ports or hosts, but
    *replaces* a base that already allows any network.

    This is the opposite of `_add`, on purpose (design 4.1, gap 8.6): naming a
    port when the base is "any network" is the one place widening would
    silently restrict nothing, which defeats the point of naming it at all.
    Reported on stderr so the change is never silent, with the flag that
    would keep the network open. `source` names where the "any network" came
    from (a preset or a policy file); it is only unset when `base` is not
    `True`, in which case this behaves exactly like `_add`.
    """
    if base is not True:
        return _add(base, extra)
    if source:
        try:
            shown = ", ".join(str(item) for item in ports(extra))  # type: ignore[union-attr]
        except Error:
            shown = ", ".join(extra)  # the policy will refuse it, with the reason
        print(
            f"hlyn: net was any network (from {source}); --net narrows it to "
            f"{shown}. Use --net-any to keep it open.",
            file=sys.stderr,
        )
    return list(extra)


SEED = """\
# Written by `hlyn watch`. Imported automatically by every Python that starts
# with this directory on PYTHONPATH, which is how the command being watched
# ends up recording without being modified.
import os, sys
try:
    import hlyn.watch
    hlyn.watch.start()
except Exception:
    pass
# Whatever sitecustomize would have run without us still has to run. Ours is
# first on the path, not instead of theirs.
_mine = os.path.dirname(os.path.abspath(__file__))
sys.path = [p for p in sys.path if os.path.abspath(p or ".") != _mine]
try:
    import sitecustomize  # noqa: F401
except ImportError:
    pass
"""


def _watch(cmd: list[str], as_json: bool) -> int:
    """Run `cmd` unconfined with recording turned on, then print what it needed.

    The command is not modified and does not have to cooperate. A generated
    `sitecustomize` on PYTHONPATH is imported by any Python that starts inside
    this run -- the command itself and any Python it spawns -- which is what
    makes the observation cover the whole tree rather than one process.
    """
    import shutil
    box = tempfile.mkdtemp(prefix="hlyn-watch-")
    try:
        return _watching(cmd, as_json, box)
    finally:
        shutil.rmtree(box, ignore_errors=True)  # its seed and what it recorded (finding 31)


def _watching(cmd: list[str], as_json: bool, box: str) -> int:
    """`_watch`, with its folder `box` made, and removed by the caller."""
    import subprocess

    from . import watch

    with open(os.path.join(box, "sitecustomize.py"), "w", encoding="utf-8") as fh:
        fh.write(SEED)

    seen = os.path.join(box, "seen.json")
    where = os.environ.copy()
    where[watch.CHANNEL] = seen
    where["PYTHONPATH"] = os.pathsep.join([box, *filter(None, [where.get("PYTHONPATH")])])
    # The package itself has to be importable by the child, which it is not if
    # hlyn is being run from a checkout rather than an install.
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if os.path.isdir(os.path.join(root, "hlyn")):
        where["PYTHONPATH"] = os.pathsep.join([where["PYTHONPATH"], root])

    # Programs that use HTTPS_PROXY -- requests, httpx, curl, git, pip, npm,
    # Node, Go -- name their real destination only to the proxy they go
    # through, so they go through hlyn's own, in the mode that lets
    # everything through and says where each connection went. Chains
    # through the user's own proxy, as a run would (5.5).
    heard, recorder = _recorder(where)
    # And every program's own file, program and network calls, Python or not,
    # C extensions included, from the library `hlyn run` preloads to hear
    # refusals, told here to report what was allowed instead (Linux).
    ear = _uses(where)

    print("hlyn watch: running unconfined, recording what it touches", file=sys.stderr)
    # The command's own output goes to stderr, not stdout. Our stdout carries
    # exactly one thing -- the policy -- so `hlyn watch -- ... > policy.toml`
    # produces a file that parses. Mixing the agent's prints into it produces
    # one that does not, and the error arrives a step later where it makes no
    # sense. The user still sees everything; only the stream differs.
    try:
        process = subprocess.Popen(cmd, env=where, stdout=2)  # noqa: S603
    except OSError as exc:
        print(f"hlyn watch: couldn't start {cmd[0]}: {exc.strerror or exc}", file=sys.stderr)
        return 127
    uses: list[Any] = []
    while process.poll() is None:
        if ear is not None and ear.fileno() is not None:
            import select

            select.select([ear.fileno()], [], [], 0.2)
            uses.extend(ear.read())
        else:
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(0.2)
    # Killed by a signal: 128 + N, as a shell and `hlyn run` say it (finding 31).
    code = process.returncode if process.returncode >= 0 else 128 - process.returncode
    if ear is not None:
        uses.extend(ear.finish())
        ear.close()

    watch._load(seen)
    _heard(uses)
    if recorder is not None:
        _recorded(heard, recorder)
    if not watch.seen():
        print(
            "hlyn watch: nothing was recorded. The command may not be Python, or may "
            "have exited before importing anything.",
            file=sys.stderr,
        )
        return code or 1

    plan = watch.suggest()
    print(f"\n# observed over one run of: {' '.join(cmd)}", file=sys.stderr)
    print("# a draft to cut down, not a policy to trust\n", file=sys.stderr)
    sys.stdout.write(spec.dumps(plan) if as_json else _toml(spec.shape(plan)))
    return code


def _uses(where: dict[str, str]) -> Any:
    """`hlyn watch`'s preloaded listener, pointed at the allowed calls, and
    `where` set up to load it; or None where there is none (macOS, or a
    library that wasn't built)."""
    if sys.platform != "linux":
        return None
    from .core import preload

    ear = preload.Listener(uses=True)
    if ear.lib is None:
        ear.close()
        return None
    where.update(ear.env(where))
    return ear


def _heard(uses: list[Any]) -> None:
    """Add what the preloaded library saw the program use to watch's record,
    in the same form Python's own audit hooks give it."""
    from . import watch

    for use in uses:
        target = use.target
        if use.kind in ("read", "write") and target.startswith("/"):
            watch._seen.add((use.kind, os.path.normpath(target)))
        elif use.kind == "exec":
            watch._program(target, dict(os.environ))
        elif use.kind == "net":
            port, _, address = target.partition(" ")
            if port.isdigit() and address and not address.startswith("unix:"):
                watch._seen.add(("net", port))
                watch._seen.add(("addr", f"{address} {port}"))


def _recorder(where: dict[str, str]) -> tuple[int, Any]:
    """Start `hlyn watch`'s recording proxy and point `where` at it. Returns
    the pipe it reports on and the proxy, or `(-1, None)` if it can't start:
    then watch records what Python itself sees, as before, and says so."""
    from . import route

    heard, said = os.pipe()
    try:
        way = route.start((), events=said, record=True)
    except Error as exc:
        os.close(heard)
        print(f"hlyn watch: recording hosts through a proxy isn't possible here ({exc}); "
              f"hosts will be recorded from Python only.", file=sys.stderr)
        return -1, None
    finally:
        os.close(said)
    where.update(route.env(jail._port(way), base=where))
    return heard, way


def _recorded(heard: int, way: Any) -> None:
    """Add the hosts `hlyn watch`'s proxy saw, and forget the proxy itself:
    the program only connected to it because it was told to."""
    import ipaddress

    from . import watch

    way.close()  # the proxy exits, and its report pipe ends
    data = b""
    with os.fdopen(heard, "rb") as fh:
        data = fh.read()
    for line in data.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict) or event.get("kind") != "seen":
            continue
        host, _, port = str(event.get("target", "")).rpartition(":")
        if not port.isdigit() or not host:
            continue
        try:
            ipaddress.ip_address(host.strip("[]"))
            watch._seen.add(("target", f"{host.strip('[]')} {port}"))
        except ValueError:
            watch._seen.add(("host", f"{host} {port}"))
    for local in ("127.0.0.1", "::1"):
        watch._seen.discard(("addr", f"{local} {way.port}"))
    watch._seen.discard(("host", f"localhost {way.port}"))
    watch._seen.discard(("net", str(way.port)))


def _toml(data: dict[str, object]) -> str:
    """Render a policy as TOML, without taking on a dependency to write it.

    Only the shapes a policy actually holds -- lists of strings, lists of
    integers, strings and booleans -- so this is a rendering, not a TOML
    writer, and it is not exported as one.
    """
    out = []
    for field, value in data.items():
        if isinstance(value, bool):
            out.append(f"{field} = {str(value).lower()}")
        elif isinstance(value, str):
            out.append(f"{field} = {_toml_string(value)}")
        elif not value:
            out.append(f"{field} = []")
        elif isinstance(value, (list, tuple)):
            items = ",\n".join(f"  {_toml_string(item) if isinstance(item, str) else json.dumps(item)}"
                                for item in value)
            out.append(f"{field} = [\n{items},\n]")
        else:
            out.append(f"{field} = {json.dumps(value)}")
    return "\n".join(out) + "\n"


def _toml_string(text: str) -> str:
    """A TOML basic string. `json.dumps` wrote a character past U+FFFF as a
    surrogate pair, which TOML rejects (ares 2026-11-18, finding 26); TOML
    takes it as it is. Anything a terminal would interpret is escaped
    (`\\uXXXX`, valid TOML). A path holding bytes that aren't UTF-8 can't be
    written in TOML at all, and says so rather than print a broken file."""
    out = []
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise Invalid(f"{text.encode('utf-8', 'surrogateescape')!r} isn't UTF-8, so TOML can't hold it; "
                          f"use --json")
        if ch in '"\\':
            out.append("\\" + ch)
        elif ch.isprintable():
            out.append(ch)
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    return '"' + "".join(out) + '"'


def _machine(out: dict[str, object]) -> str:
    """`probe`'s answer as sentences, for a person rather than a pipeline."""
    where = {"darwin": "macOS", "linux": "Linux"}.get(str(out.get("platform")), out.get("platform"))
    if out.get("enforce"):
        head = f"ok  hlyn can confine programs on this machine ({where} {out.get('kernel', '')})".rstrip()
    else:
        why = out.get("why", "unknown reason")
        head = f"NO  hlyn cannot confine programs on this machine ({where}): {why}"
    linux = out.get("platform") == "linux"
    rows = [
        ("files and programs", out.get("enforce"), ""),
        ("network ports", out.get("ports"), ""),
        ("host names in net (api.openai.com)", out.get("hosts"),
         f": {out['why']}" if out.get("enforce") and out.get("why") else ""),
        ("isolation between agents on this machine", out.get("scope"),
         f" ({out['scope_why']})" if out.get("scope_why") else ""),
        ("local sockets only in write-granted folders" + _checker(out), out.get("sockets"),
         " (needs Linux 7.1 or newer, or libseccomp 2.5 or newer for hlyn's gate)" if linux else ""),
        ("mode, owner and times changed only in write-granted folders",
         out.get("metadata"), f": {out['metadata_why']}" if out.get("metadata_why") else
         " (needs libseccomp 2.5 or newer, and not inside another seccomp listener)" if linux else ""),
        ("listing what was blocked, after hlyn run", out.get("report"), ""),
    ]
    if linux:
        delegated = out.get("cgroup_controllers")
        rows.append(("a cgroup per run: ends it whole, holds its limits", out.get("cgroup"),
                     f": {out['cgroup_why']}" if out.get("cgroup_why") else ""))
        if out.get("cgroup") and isinstance(delegated, list):
            rows[-1] = (rows[-1][0] + f" ({' '.join(map(str, delegated))})", True, "")
    tried = out.get("tried")
    if isinstance(tried, dict) and tried.get("ok") is not None:
        # The rows above are read from versions and libraries; this one was done.
        rows.insert(1, ("tried: a confined test program was refused the rest",
                        tried["ok"], f": {tried['why']}"))
    lines = [head, *(f"    {'yes' if yes else 'no':<4}{name}{'' if yes else why}" for name, yes, why in rows)]
    if out.get("reduced"):
        lines.append(f"    note: host names work in reduced mode here: {out['reduced']}.")
    if out.get("grab") is False:
        lines.append("    note: with --net PORTS, a program that races its own threads may reach a local "
                     "socket here: hlyn's gate can't take a copy of the program's socket (pidfd_getfd is "
                     "refused; in Docker, --cap-add SYS_PTRACE allows it), so it lets each connect run for "
                     "Landlock to check. Linux 7.1 or newer, host names in --net, or the network off don't "
                     "have this.")
    return "\n".join(lines) + "\n"


def _checker(out: dict[str, object]) -> str:
    """What limits local sockets here, for probe's line (Linux)."""
    return {
        "kernel": ", checked by the kernel",
        "gate": ", checked by hlyn's gate (Linux 7.1 or newer checks them in the kernel)",
    }.get(str(out.get("socket_check")), "")


def _gist(plan: Policy) -> str:
    """What a policy grants, in a few words."""
    here = os.getcwd()

    def which(value: object) -> str:
        if value is True:
            return "everything"
        return ", ".join("this folder" if item == here else str(item) for item in value)  # type: ignore[attr-defined]

    said = []
    if plan.read:
        said.append(f"read {which(plan.read)}")
    if plan.write:
        said.append(f"write {which(plan.write)}")
    if plan.exec:
        said.append("run any program" if plan.exec is True else f"run {which(plan.exec)}")
    if plan.net:
        if plan.net is True:
            said.append("any network")
        elif plan.hosts():
            said.append(f"hosts {which(plan.hosts())}")
        else:
            said.append(f"TCP ports {which(plan.net)}")
    if plan.env:
        said.append("the whole environment" if plan.env is True else f"env {which(plan.env)}")
    if not said:
        said.append("nothing beyond the Python runtime")
    if plan.tmp is False:
        said.append("no scratch folder")
    return "; ".join(said)


# The command ended well but its record didn't: not a success. 125 is what
# `timeout` and `docker run` exit with when they, not the command, failed.
INCOMPLETE = 125


def _launch(cmd: list[str], plan: Policy, quiet: bool = False, as_json: bool = False,
            own: bool = False, brief: dict[str, Any] | None = None, keep: tuple[int, ...] = (),
            every: tuple[float | None, int | None] = (None, None),
            chosen: limits.Limits = limits.DEFAULT) -> int:
    """Run `cmd` confined in a child, and say what it was refused. `keep` lists
    the descriptors to pass on (`--keep-fd`); every other one above 2 is closed.
    `every` is how often the record is sealed while it goes (`_every`). `own`
    gives the command its own /proc on Linux (`procns`, `_own`). `brief`, from
    `hlyn claude`, asks for the compact report (`Report.brief`) with these
    arguments. `chosen` holds the run's limits (`limits.read`).

    The child seals itself and becomes `cmd`; this process stays unconfined to
    wait, listen for refusals while the command runs, pass on the exit code,
    and say what to try next. Exec-ing directly would leave nobody to say it
    -- and a bare "Operation not permitted" is the first thing every new user
    meets.

    A pipe that closes on exec tells a failure to start (already reported by
    the child) apart from the command itself failing.
    """
    from . import report, usage
    from .full import STOPPED, Full

    # The run's own cgroup, or namespaces, when a limit needs them (HL-17.26, 17.28).
    caps.kept = chosen.capabilities  # before anything forks: the gate and the command both drop to it
    dac = {1, 2}  # dac_override, dac_read_search: given back, nothing to warn about
    # root: only root reaches past permissions; an ordinary user's grants reach what they did
    powerless = (sys.platform == "linux" and os.geteuid() == 0 and caps.kept is not None
                 and not dac & set(caps.kept))
    if powerless:
        reads, writes = plan.reads(), plan.writes()
        hits = caps.unreachable([] if reads is True else list(reads), [] if writes is True else list(writes))
        if hits:  # said whatever --no-report says: a start-up warning, as later.py's
            print(caps.warning(hits), file=sys.stderr)
    group, chosen, own = _tier(plan, chosen, own)
    ends, unended = _ends(plan, chosen, group)
    from . import tmpfs

    plan, chosen, own, scratched = tmpfs.prepare(plan, chosen, own)  # --scratch (HL-17.39)
    if own and chosen.keep_running and sys.platform == "linux":
        from . import procns

        if procns.possible():  # its pid 1 exits with the command, and the kernel ends the rest (T40)
            raise Invalid("--keep-running can't keep programs in the agent's own process view: "
                          "they end with it.\n      Run without --keep-running")

    # --no-report hides the list, but the log still gets every refusal heard
    # (finding 40); only with no log at all is there nothing to listen for.
    ear = _listener(quiet and plan.log is False)
    lib = getattr(ear, "lib", None)
    if powerless and lib is not None and not ear.why and caps.unreachable([lib], []):  # no copy was made
        ear.why = "the command can't open hlyn's report library (run as root, it has none of root's powers)"
        print(caps.unopened(lib), file=sys.stderr)  # known before it starts: said then, as the grants are
    # The agent's own list of refusals (`report.Blocked`), in its scratch
    # folder, which is made here so this process knows where it is. Not with
    # --no-report: the person asked for no list, and the agent gets none.
    blocked = None
    if not quiet:
        if plan.tmp is True:
            plan = plan.with_(tmp=tempfile.mkdtemp(prefix="hlyn-"))
        if isinstance(plan.tmp, str):
            from .policy import scratch

            scratch(plan.tmp)  # a caller's folder: private, theirs, not home or keys
            blocked = report.Blocked.start(plan.tmp, (brief or {}).get("hide"))
    # Everything from here on is undone on the way out, however it goes: a
    # Ctrl-C while the macOS listener is starting would otherwise leave its
    # `log stream` running for good, since nothing it filters for will come.
    ticker = _ticker(plan, every)
    lost, sealed = 0, None
    book = None
    full = spent = None
    watched = chosen.processes if sys.platform == "darwin" else None  # counted by hlyn (HL-17.29)
    gauged = chosen.memory if group is None else None  # watched (HL-17.33, 17.34)
    if gauged is not None:  # the watcher kept in memory, or the row says why not (T20)
        from dataclasses import replace

        from . import memory

        chosen = replace(chosen, locked=memory.lock())
    if isinstance(plan.log, str):
        full = Full(plan.log, chosen.unrecorded, deadline=chosen.time, idle=chosen.idle, processes=watched)
        spent = usage.Run()
        _log(plan)
        usage.limits(chosen.rows())
    elif chosen.time is not None or chosen.idle is not None or watched is not None or gauged is not None \
            or chosen.cpu is not None or chosen.disk_floor is not None:
        full = Full(None, deadline=chosen.time, idle=chosen.idle, processes=watched)  # without a record
    held = terminal.save()  # put back after a stop (T6); None when hlyn doesn't hold one
    began = time.time()  # a lock file newer than this, left by a stop, is named (T8)
    failed, status, finished = True, 0, False
    try:
        ear.start()
        book = report.Report(plan)
        book.silent = quiet
        book.blocked = blocked
        failed, status = _wait(cmd, ear.grant(plan), ear, book, plan, own, keep, ticker, full, spent,
                               chosen=chosen, group=group, ends=ends, unended=unended)
        finished = True
    finally:
        tmpfs.remove(scratched)
        oomed = None  # why the kernel ended the run for --memory, if it did
        if full is not None and full.cpu is not None and spent is not None:  # --cpu: the whole run's count
            # The cgroup's count is whole after the run too. hlyn's own adding up:
            # the most it counted while the run ran, or, now the command is
            # reaped, what hlyn reaped, whichever is more (a run that ended
            # between two counts, or whose last count fell between a process's
            # exit and its wait, is whole only in the second).
            used = full.cpu() if group is not None else full.cpu_used
            if used is not None and group is None:
                used = max(used, full.cpu.reaped())
            if used is not None:
                how = (full.cpu.how if group is not None
                       else f"{full.cpu.how}, the most counted while it ran or reaped after it")
                if full.cpu.why:  # counts that couldn't be made, said (as --processes does, HL-17.55)
                    how += f"; at times not counted: {full.cpu.why}"
                spent.run_cpu = {"value": round(used, 3), "method": how}
            elif full.cpu.why:  # never counted: said, not left to the command's own figure
                spent.run_cpu = {"value": None,
                                 "method": f"{full.cpu.how}: not counted while it ran: {full.cpu.why}"}
        if full is not None and full.memory is not None and spent is not None:  # --memory watched: its peak
            spent.memory = {"value": full.memory.peak,
                            "method": "watched by hlyn: the most read; under the cap the run's "
                                      "footprints added up (an upper bound), past it their "
                                      "proportional shares" if sys.platform == "darwin" else
                            "watched by hlyn: the most read; under the cap the run's RSS added "
                            "up (an upper bound), past it its PSS"}
        if ends is not None:  # the group made only to end the run: removed as the limits' is
            gone = ends.close()
            if gone is not None:
                print(f"hlyn: {gone}.", file=sys.stderr)
        if group is not None:
            oomed = _capped(group, chosen, book, spent)
        elif watched is not None:  # the most hlyn counted at once; the backstop keeps no count of refusals
            peak = full.processes.peak if full is not None and full.processes is not None else None
            if book is not None:
                book.limited["processes"] = {"limit": chosen.processes, "refused": None, "peak": peak}
            missed = full.processes.why if full is not None and full.processes is not None else ""
            if spent is not None:  # a count that couldn't be made is said, not passed over (HL-17.55)
                spent.processes = {"value": peak, "refused": None,
                                   "method": "counted by hlyn every 1 s: the most seen at once" + (
                                       f"; at times not counted: {missed}" if missed else "")}
        elif chosen.nproc is not None:  # no count kept here: said, not left out
            if book is not None:
                book.limited["processes"] = {"limit": chosen.processes, "refused": None, "peak": None}
            if spent is not None:
                spent.processes = {"value": None, "refused": None,
                                   "method": "not counted: RLIMIT_NPROC keeps no peak or count of refusals"}
        # Before anything is written: a report drawn on the command's screen
        # vanishes with it. Only when the command couldn't put it back itself.
        ended = not finished or (not failed and os.WIFSIGNALED(status)) or (
            full is not None and full.stopped is not None) or oomed is not None
        if held is not None and ended:
            done = terminal.put_back(held)
            if book is not None:
                book.terminal = done
        terminal.close(held)
        ear.close()
        if blocked is not None:
            blocked.close()
        stopped = (full is not None and full.stopped is not None) or oomed is not None
        if stopped and book is not None:
            from . import locks

            book.locks = locks.left(plan.write if isinstance(plan.write, tuple) else (os.getcwd(),), began)
        if spent is not None:
            spent.stopped = stopped
            spent.unlisted = ear.why or _deaf(ear, cmd)  # the record says it too, as the report does (HL-91)
            spent.write(*((book.refusals(), book.unlogged) if book is not None else (0, 0)))
        lost, sealed = _sealed(plan, ticker, book.unlogged if book is not None else 0, hint=not stopped)
        if isinstance(plan.log, str):  # written and sealed: its descriptor isn't kept for the next run
            from . import log

            log.release(plan.log)

    if failed:
        return 1
    code = os.waitstatus_to_exitcode(status)
    book.why = ear.why or _deaf(ear, cmd)
    hlyns = full.reason if full is not None and full.stopped is not None else ""
    book.stopped = (hlyns or oomed or "") if stopped else ""
    book.unwritten, book.sealed = lost, sealed
    if as_json:
        sys.stderr.write(json.dumps(book.json(code)) + "\n")
    elif brief is not None:
        sys.stderr.write(book.brief(code, cmd, **brief))
    else:
        sys.stderr.write(book.text(code, cmd))
    if stopped:
        return STOPPED
    if code == 0 and (lost or sealed is False) and not chosen.unrecorded:
        return INCOMPLETE
    return code if code >= 0 else 128 - code


def _tier(plan: Policy, chosen: limits.Limits, own: bool) -> tuple[Any, limits.Limits, bool]:
    """Where --processes is kept: the run's own cgroup (`cgroup.Group`, its
    limit written), else a count in the run's own user namespace (`nproc`:
    the command's cap set, and `own` on, which makes the namespace), else
    refused with both reasons, before anything runs. Also refused where a
    write grant would let the command change its own cgroup limit (T43).
    --memory has no tier but the cgroup yet (HL-17.31): without one it is
    refused, with --processes or not. The group, the limits, and `own`."""
    if chosen.processes is None and chosen.memory is None:
        return None, chosen, own
    if sys.platform == "darwin":  # both watched: --processes with a backstop (17.29), --memory (17.34)
        if chosen.processes is not None:
            from dataclasses import replace

            from . import processes

            cap, why = processes.plan(chosen.processes)
            chosen = replace(chosen, backstop=cap, backstop_why=why)
        return None, chosen, own
    from . import cgroup

    named = " and ".join(flag for flag, value in (("--processes", chosen.processes),
                                                  ("--memory", chosen.memory)) if value is not None)
    writes = plan.writes()
    covering = [w for w in writes if w == cgroup.ROOT or cgroup.ROOT.startswith(w.rstrip("/") + "/")] \
        if writes is not True else ["(everything)"]
    if covering:
        raise Invalid(f"{named} can't hold while --write {covering[0]} lets the command change its "
                      f"own limit (it covers {cgroup.ROOT}).\n"
                      f"      Narrow that grant, or run without {named}")
    made = cgroup.Group.make()
    if isinstance(made, str):
        from dataclasses import replace

        if chosen.memory is not None:  # watched instead (HL-17.33), said in the limits row
            chosen = replace(chosen, memory_why=made)
        if chosen.processes is None:
            return None, chosen, own

        from . import nproc, procns

        # The user namespace first: its try says why it can't be had (root,
        # an old kernel, unshare refused), which procns's can't (HL-17.30).
        counted = nproc.possible()
        if counted is None and not procns.possible():
            counted = "no pid namespace of the run's own here"
        if counted is None:
            return None, replace(chosen, nproc=nproc.cap(chosen.processes), nproc_why=made), True
        raise Invalid("--processes needs a cgroup or a user namespace of the run's own; this machine has "
                      f"neither:\n      cgroup:     {made}\n"
                      "                  allowed by: a systemd login for this user (a desktop, or ssh with "
                      "pam_systemd)\n"
                      f"      namespace:  {counted}\n                  allowed by: {nproc.allowed(counted)}\n"
                      "      Run without --processes (hlyn probe shows what this machine allows)")
    if chosen.processes is not None:
        try:
            made.limit("pids.max", str(chosen.processes))
        except OSError as exc:
            raise Invalid(f"--processes couldn't be set in {made.run}: {exc.strerror or exc}.\n"
                          "      Run without --processes") from None
    if chosen.memory is not None:
        from . import memory

        why = memory.set_cap(made, chosen.memory)
        if why is not None:
            raise Invalid(f"--memory can't hold: {why}.\n      Run without --memory")
    return made, chosen, own


def _ends(plan: Policy, chosen: limits.Limits, group: Any) -> tuple[Any, str]:
    """Linux: the run's cgroup only to end it (`cgroup.ending`, HL-116.2),
    where no limit made one (`_tier`), and why there is none: the group,
    else None and the reason, for the record. Off Linux: neither."""
    if sys.platform != "linux" or group is not None:
        return None, ""
    if chosen.processes is not None or chosen.memory is not None:  # asked for the limits, and refused
        return None, chosen.memory_why or chosen.nproc_why or "no cgroup for the limits"
    from . import cgroup

    got = cgroup.ending(plan.writes(), chosen.keep_running)
    return (None, got) if isinstance(got, str) else (got, "")


def _capped(group: Any, chosen: limits.Limits, book: Any, spent: Any) -> str | None:
    """After the run: what --processes refused (`pids.events`) and the most
    there were at once (`pids.peak`); whether the kernel ended the run for
    --memory (`memory.ended`) and the most memory it held; for the report and
    the record. Then its group is removed, unless programs were kept in it.
    Why the run was stopped (for the report), or None."""
    stopped = None
    if chosen.processes is not None:
        events = dict(line.split() for line in group.read("pids.events").splitlines()
                      if len(line.split()) == 2)
        refused = int(events.get("max", "0") or 0)
        peak = int(group.read("pids.peak").strip() or 0)
        if book is not None:
            book.limited["processes"] = {"limit": chosen.processes, "refused": refused, "peak": peak}
        if spent is not None:
            spent.processes = {"value": peak, "refused": refused}
    if chosen.memory is not None:
        from . import memory, usage

        killed, held = memory.ended(group)
        if spent is not None and held is not None:
            spent.memory = {"value": held, "method": "cgroup memory.peak (the whole run)"}
        if killed:
            cap = limits.said(chosen.memory)
            print(f"hlyn: ✗ stopped: the run reached --memory {cap}, and the kernel ended every process "
                  f"of it.\n      Allow more with --memory {limits.said(chosen.memory * 2)}", file=sys.stderr)
            usage.stopped("memory", cap, held, "kernel (cgroup memory.max)")
            stopped = f"it reached --memory {cap}"
    why = group.close(kept=chosen.keep_running)
    if why is not None:
        print(f"hlyn: {why}.", file=sys.stderr)
    return stopped


def _every(args: argparse.Namespace) -> tuple[float | None, int | None]:
    """`--seal-every` as seconds and bytes (`seal.every`), its defaults when
    not given; a value it can't read is an `Error`, before anything runs."""
    from . import seal

    try:
        return seal.every(args.seal_every or list(seal.EVERY))
    except ValueError as exc:
        raise Error(str(exc)) from None


def _ticker(plan: Policy, every: tuple[float | None, int | None]) -> Any:
    """The record's seals while the run goes (`seal.Every`), made before the
    fork, or None: no record file, or one that can't be opened now (said;
    `_sealed` tries again at the end)."""
    if not isinstance(plan.log, str) or every == (None, None):
        return None
    from . import log, seal

    try:
        return seal.Every(log.record(plan.log, plan.writes()), *every)
    except (OSError, ValueError) as exc:
        print(f"hlyn: the log {plan.log} won't be sealed while the run goes: {exc}", file=sys.stderr)
        return None


def _sealed(plan: Policy, ticker: Any = None, unlogged: int = 0,
            hint: bool = True) -> tuple[int, bool | None]:
    """Seal the record file, if the run wrote one, so a later edit shows
    (`seal.py`). How many records never reached it, and whether it is sealed
    (None: no file); either is said, with what to do (`hint`). `unlogged` is
    what the gate and the proxy could not write."""
    if not isinstance(plan.log, str):
        return 0, None
    from . import log

    lost = log.missing(plan.log, unlogged, hint)
    try:
        if ticker is not None:
            log.record(plan.log, plan.writes())  # the same checks as every other write
            ticker.close()
        else:
            log.seal_file(plan.log, plan.writes())
    except (OSError, ValueError) as exc:
        print(f"hlyn: the log {plan.log} could not be sealed: {exc}", file=sys.stderr)
        return lost, False
    return lost, True


def _own(grants: Policy) -> Policy:
    """`grants`, plus the /proc the command needs (Linux), for `hlyn claude`.

    Called in the process that seals and then execs the command, after
    `procns.contain` has tried to start it in a pid namespace with a procfs of
    its own. If that worked, all of /proc is granted, and it holds only the
    command's own processes. If not (Docker's default profile, a policy
    against user namespaces), the command's own /proc/PID is granted: it
    keeps its PID through the exec, but a program it starts has no /proc.
    Either way another process's environment or command line is not readable
    (FINDINGS.md, "hlyn claude"). Claude Code's runtime (Bun) aborts without
    /proc/self/cgroup, and Node's `process.memoryUsage()` reads
    /proc/self/statm.
    """
    if sys.platform != "linux" or grants.read is True:
        return grants
    from . import procns

    return grants.with_(read=procns.grant(grants.read or ()))


def _wait(cmd: list[str], grants: Policy, ear: Any, book: Any, plan: Policy,
          own: bool = False, keep: tuple[int, ...] = (), ticker: Any = None,
          full: Any = None, spent: Any = None, chosen: limits.Limits = limits.DEFAULT,
          group: Any = None, ends: Any = None, unended: str = "") -> tuple[bool, int]:
    """Fork, seal and start the command, then listen until it exits, sealing
    the record as it goes (`ticker`, a `seal.Every`) and stopping the command
    if it can't be written (`full`, a `full.Full`). What it used goes to
    `spent`, a `usage.Run`. `group`: the run's cgroup for its limits; `ends`:
    one made only to end it (`_ends`), or why none (`unended`).

    Returns whether it failed to start, and its wait status.
    """
    import select
    import signal

    from . import log, procns, tree  # imported now: nothing may be after the fork

    joined = group if group is not None else ends  # the cgroup the command joins and is ended by

    # SIGCHLD wakes the wait below the moment the command exits, instead of
    # on the next poll. Set up before the fork so an instant exit is not missed.
    # Host mode (DESIGN-host-allowlisting.md 5.2, 5.8): the proxy starts
    # here, before the fork, and lives as long as the command and what it
    # starts; its denials go to this run's log.
    way = None
    heard = -1  # the helpers' denials, one JSON line each, for the report
    told: tuple[int | None, int | None] = (None, None)  # the gate's log and report pipe
    # Unix sockets before Linux 7.1 (jail.watched): a gate with no proxy.
    minded = not plan.hosts() and jail.watched(grants)
    if minded:
        from . import gate

        heard, said = os.pipe()
        try:
            with jail._denials(plan) as fd:
                told = (os.dup(fd) if fd is not None else None, os.dup(said))
        except BaseException:
            os.close(heard)
            raise
        finally:
            os.close(said)
        os.set_blocking(heard, False)
    if plan.hosts():
        from . import gate, route

        heard, said = os.pipe()
        try:
            with jail._denials(plan) as fd:
                way = route.start(plan.hosts(), log=fd, events=said, inherit=True, gate=jail.gated(),
                                  wait=False)
                if jail.gated():
                    told = (os.dup(fd) if fd is not None else None, os.dup(said))
        except BaseException:
            os.close(heard)
            raise
        finally:
            os.close(said)
        os.set_blocking(heard, False)
    proxied = b""

    wake_r, wake_w = os.pipe()
    for fd in (wake_r, wake_w):
        os.set_blocking(fd, False)
    old_wake = signal.set_wakeup_fd(wake_w)
    old_chld = signal.signal(signal.SIGCHLD, lambda *_: None)
    restore: dict[signal.Signals, Any] = {}  # the handlers set below, to put back on the way out
    r = -1
    left = -1  # the opening record, when the command's process couldn't write it
    estate = b""
    command: int | None = None  # the command's process, which a gate may stand before
    # The launcher's child (the command, or its gate), held unreaped until the
    # run is over: a command leading its own group holds it (`pgroup`).
    pid = 0
    child: pgroup.Child | None = None
    grouped: list[pgroup.Group] = []  # the command's own process group, once known
    # macOS behind a gate: the gate says the command's pid, then its exit,
    # which it holds unreaped until this end closes (`gate._held_until`,
    # HL-117): its group stays the run's while what it left is ended.
    hold, holdbuf = -1, b""
    # With one thread, the gate can serve in the forked process rather than
    # start a fresh interpreter (gate.become's `fresh`, as `hlyn.run(fn)`
    # does): no other thread can have held a lock across the fork.
    alone = False
    # What the child's environment gets besides what the policy keeps: the
    # listener's variables, and where its list of refusals is (`Blocked`).
    where = ear.env
    if getattr(book, "blocked", None) is not None:
        from .report import BLOCKED_ENV

        path = book.blocked.path
        where = jail._both(ear.env, lambda _keep: {BLOCKED_ENV: path})
    # The run's limits, for the agent's harness to show it (§7, "Telling the
    # agent"); set after the policy's own, so a parent's can't stand in.
    limited = chosen.told(time.time())
    where = jail._both(where, lambda _keep: {limits.ENV: limited,
                                              **({"TMPDIR": chosen.scratch_at} if chosen.scratch_at else {})})
    if (way is not None or minded) and sys.platform == "linux":
        from .core.landlock import crowd

        alone = len(crowd()) <= 1
        if alone:
            gate.prepare()
    # The run's processes, hlyn's own among them told apart (`tree`): orphans
    # come to this process, not pid 1, once the proxy has detached (above).
    helpers = tree.Helpers()
    marked = None  # macOS: the run's canary (`canary.py`), where its processes are counted
    if sys.platform == "linux":
        from . import cgroup

        for row in cgroup.sweep():  # what runs killed outright left in the cgroup tier (T26)
            if not getattr(book, "silent", False):
                print(f"hlyn: {row}.", file=sys.stderr)
        adopting = tree.subreaper()
        if adopting is not None and chosen is not None and chosen.memory is not None and group is None:
            raise Error(f"--memory is watched here (no cgroup: {chosen.memory_why}), and the run's "
                        f"processes can't be told apart: {adopting}.\n      Run without --memory")
    else:
        from . import canary

        for said in canary.sweep():  # what runs killed outright left (T26)
            if not getattr(book, "silent", False):
                print(f"hlyn: {said}.", file=sys.stderr)
        # Made with --keep-running too: what is kept is named.
        made = canary.Canary.make(grants.reads(), grants.writes())
        adopting = made if isinstance(made, str) else "macOS: told by the canary"  # not a subreaper
        if not isinstance(made, str):
            marked = made
            read = grants.read if isinstance(grants.read, tuple) else ()  # True: no canary was made
            grants = grants.with_(read=(*read, made.path))
    try:
        counted = chosen.processes is not None or chosen.memory is not None  # watched: counted (17.29, 17.34)
        if not chosen.keep_running or counted:
            _tellable(adopting, marked, grants, ear.tag, way, counting=chosen.keep_running)
        r, w = os.pipe()  # not inherited, so a successful exec closes `w`
        theirs = -1
        if (way is not None or minded) and sys.platform == "darwin" and pgroup.HOLD:
            import socket

            # Not inheritable: only the gate gets its end, across its own exec.
            mine_s, theirs_s = socket.socketpair()
            hold, theirs = mine_s.detach(), theirs_s.detach()
        left, leave = os.pipe()  # the same
        jail._flush()  # else the child writes what this process holds a second time
        # What hlyn reaped before the command (the canary's self-test just
        # now: 0.04 s on GitHub's macOS runner) is not the run's CPU.
        from . import cpu

        reaped_before = cpu.children()
        # No gate: the command leads a process group of its own, with the
        # terminal if hlyn has it, so the run's programs can be ended whole
        # (`pgroup`, HL-89); a gate does the same for the command behind it.
        # Not in the agent's own process view (Linux), whose pid 1, a helper
        # of hlyn's, would be in that group, and whose end ends them all.
        lone = way is None and not minded and not (own and sys.platform == "linux")
        tty = pgroup.terminal() if lone else None
        pid = os.fork()
        if pid == 0:
            signal.set_wakeup_fd(-1)
            signal.signal(signal.SIGCHLD, signal.SIG_DFL)
            for fd in (r, left, wake_r, wake_w, *(fd for fd in (heard, hold) if fd >= 0)):
                os.close(fd)

            def start() -> NoReturn:
                log.fresh()
                log.bequeath(leave)
                log.present()
                try:
                    # The command's own /proc, or its own pid's (`_own`). Without the
                    # namespace the scratch folder would be uncapped: refused.
                    if own and sys.platform == "linux" and not procns.contain() and procns.scratch:
                        raise Error("--scratch needs the run's own mount namespace, and it couldn't be "
                                    "made.\n      Run without --scratch")
                    mine = _own(grants) if own else grants
                    chosen.first()  # out of memory, the agent goes first (not procns's pid 1)
                    if joined is not None:
                        joined.join()  # the command alone, before its seal: hlyn's own stay out (T4)
                    if way is None:
                        jail._spawn(cmd, mine, where, ear.tag, keep=keep, last=chosen.apply)
                    else:
                        port = jail._port(way)
                        jail._spawn(cmd, mine, jail._both(where, jail._proxied(port)), ear.tag,
                                    proxy=(port, way.pid), keep=(*keep, way.life),  # the lifetime pipe
                                    last=chosen.apply)
                except Error as exc:
                    print(f"hlyn: {exc}", file=sys.stderr)
                except OSError as exc:
                    # The exec itself, after the seal: what it refused is in
                    # the report that follows, with the flag to allow it.
                    print(f"hlyn: can't start {cmd[0]}: {exc.strerror or exc}.", file=sys.stderr)
                except BaseException:  # noqa: BLE001 - anything at all, reported, then the child exits
                    import traceback

                    traceback.print_exc()
                os.write(w, b"x")
                os._exit(1)

            if way is None and not minded:
                if lone:
                    with contextlib.suppress(OSError):  # not led: the launcher then sends nothing by group
                        pgroup.lead(tty)
                start()
            # This child becomes the gate for the command: CLI -> gate -> agent.
            gate.become(start, forward=True, isolate=True, close=[*([way.life] if way else []), w, leave],
                        fresh=not alone, log=told[0], events=told[1], hold=theirs if theirs >= 0 else None)

        child = pgroup.Child(pid)
        held = tree.Held(pid)  # never reaped but by `child` (`tree.reap`, `_left`)
        if theirs >= 0:
            os.close(theirs)
            gate_child = child

            def holding() -> bool:
                """The command is the gate's, unreaped: the gate is alive (seen
                without taking anything), so it hasn't been released, and
                hasn't died (launchd would have reaped the command)."""
                return gate_child.held() and not gate_child.exited()
        os.close(w)
        os.close(leave)
        os.set_blocking(left, False)
        if way is not None or minded:
            helpers.add(pid)  # the gate, which stands before the command
        elif lone:
            with contextlib.suppress(OSError):
                os.setpgid(pid, pid)  # both sides set it, as shells do, so neither order loses
            grouped.extend(pgroup.led(pid, child.held))

        def whole(number: int) -> bool:
            """The command's process group, signalled at once (`pgroup`)."""
            return bool(grouped) and grouped[0].send(number)

        def ending(how: Callable[..., tree.Ended] = tree.stop) -> tree.Ended:
            """Stop every process of the run (`tree.stop`), or end what the
            command left (`tree.end`), told apart as `_left` counts them."""
            if marked is not None:
                from .core import mac

                profile = mac.profile(grants, ear.tag, jail._port(way) if way is not None else None)
                return how(lambda found_one: marked.members(profile, found_one=found_one), marked.send,
                           marked.named, whole=whole)
            if adopting is not None:
                if joined is None:
                    return tree.Ended(why=adopting)
                # No subreaper: the run's cgroup tells its programs instead,
                # each still in run/ and signalled through a pidfd, and ends
                # what is left at once, as it does after each kill (HL-118).
                return how(joined.members, joined.send, tree.named, whole=whole, exact=joined.end)

            def scan(found_one: Any) -> Any:
                # The run's orphans exit under the launcher while it ends
                # them, and nothing else reaps them until it returns: a
                # fork-and-exit chain's links piled up there (455 at once on
                # the root bed), each counting against the user's processes
                # (HL-115). Reaped before every scan, the held child never.
                tree.reap(held)
                return tree.members(os.getpid(), helpers, found_one)

            # The run's cgroup, where it has one, ends all of it at once after
            # each kill: a chain that left the process group too (HL-116).
            exact = joined.end if joined is not None else None
            return how(scan, tree.send, tree.named, whole=whole, exact=exact)

        def leftovers(scan: Any, send: Any, named: Any, grace: float = tree.GRACE,
                      whole: tree.Whole | None = None, exact: tree.Exact | None = None) -> tree.Ended:
            """`tree.end`, not trusting one empty scan (HL-89): on Linux the
            launcher's own children say whether an orphan is left (exact);
            on macOS, which has no such list, more scans are made, and a
            member of the command's group that can still be signalled says
            so (`pgroup.Group.live`)."""
            if marked is not None:
                return tree.end(scan, send, named, grace=grace, looks=tree.LOOKS, whole=whole,
                                unsure=lambda: bool(grouped) and grouped[0].live())
            if adopting is not None and joined is not None:  # told by the cgroup (HL-118)
                return tree.end(scan, send, named, grace=grace, whole=whole, exact=exact,
                                unsure=joined.populated)
            return tree.end(scan, send, named, grace=grace, whole=whole, exact=exact,
                            unsure=lambda: (tree.reap(held), tree.adopted(helpers, held))[1])

        profiled: list[str] = []

        def members() -> Any:
            """The run's processes now, each with who it is, as `ending` finds
            them; or why they can't be told (--idle)."""
            if marked is not None:
                from .core import mac

                if not profiled:
                    port = jail._port(way) if way is not None else None
                    profiled.append(mac.profile(grants, ear.tag, port))
                return marked.members(profiled[0])
            if adopting is not None:
                return joined.members() if joined is not None else adopting
            return tree.members(os.getpid(), helpers)

        if chosen.disk_floor is not None and full is not None:  # its filesystems' free space (HL-17.38)
            from . import disk

            writes = grants.writes()
            paths = ["/"] if writes is True else [*writes, *([plan.log] if isinstance(plan.log, str) else [])]
            full.watch_disk(disk.Floor(paths), chosen.disk_floor, wake_w)
        if chosen.cpu is not None and full is not None:  # the whole run's CPU (HL-17.37)
            full.cpu, full.cpu_limit = cpu.Use(members, group, reaped_before), chosen.cpu
        if chosen.memory is not None and group is None and full is not None:
            from . import memory

            use = memory.Use(members, chosen.memory)
            full.watch_memory(use, chosen.memory, wake_w, how=use.said)
        for fd in told:
            if fd is not None:
                os.close(fd)
        if way is not None:
            way.close()  # the command holds the proxy now
        # Ctrl-C reaches the child through the terminal; this process only
        # waits. A signal sent to this process by pid is passed on, so killing
        # hlyn kills the command it launched.
        old_int = signal.signal(signal.SIGINT, signal.SIG_IGN)

        def forward(num: int, _frame: object) -> None:
            # Only while the command is ours: once reaped, its pid may be
            # another process's (ares 2026-11-18, finding 11). Held as a
            # zombie, macOS refuses it (EPERM).
            if child.held():
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.kill(pid, num)

        restore[signal.SIGINT] = old_int
        for sig in (signal.SIGTERM, signal.SIGHUP):
            restore[sig] = signal.signal(sig, forward)
        if lone and tty is None and grouped:
            # The terminal's keys reach hlyn's group, no longer the command's:
            # passed on to all of it, as the terminal would have (`pgroup.KEYS`).
            for sig in pgroup.KEYS:
                restore.setdefault(sig, signal.getsignal(sig))
                signal.signal(sig, lambda num, _frame: whole(num))
        elif way is not None or minded:
            # Ctrl-Z reaching this process (hlyn's group, with no terminal
            # handed over; or hlyn alone) is passed to the gate, which passes
            # it on and stops with the command; this process stops when it
            # sees that (the loop below), never first. Stopped at once by
            # default, it told the shell the job had stopped while the gate
            # still ran: a quick `fg` came before the gate stopped, the gate
            # stopped after it, and the run stayed stopped (CI x86_64
            # 2026-12-01; the bed, 2 runs of 120); sent to hlyn alone, the
            # command ran on.
            restore.setdefault(signal.SIGTSTP, signal.signal(signal.SIGTSTP, forward))

        if not isinstance(plan.log, str):  # a file: from the start (`_launch`)
            _log(plan)
        failed = False
        status = None
        while status is None:
            watch = [wake_r, *(fd for fd in (r, left, heard, hold) if fd >= 0)]
            listening = ear.fileno()
            if listening is not None:
                watch.append(listening)
            ready, _, _ = select.select(watch, [], [], 0.5)
            if heard >= 0 and heard in ready:
                proxied = _proxied(heard, proxied, book, helpers)
            if hold >= 0 and hold in ready:
                try:
                    got = os.read(hold, 64)
                except OSError:
                    got = b""  # unreadable: as closed, never read again (it would spin)
                holdbuf += got or b"\n!"  # "!": the gate's end closed
                named_by, newline, _ = holdbuf.partition(b"\n")
                if newline and named_by.isdigit() and not grouped and int(named_by) != os.getpgrp():
                    grouped[:] = [pgroup.Group(int(named_by), holding)]  # the gate led it into its own
                # Each anywhere: the pid line is digits alone, so a line lost
                # can't leave the exit unseen, both sides waiting for good.
                if b"x" in holdbuf:
                    status = 0  # the command exited: held by the gate until `hold` closes
                    break
                if b"!" in holdbuf:
                    os.close(hold)  # the gate died: nothing is held (`holding`); its exit is seen below
                    hold = -1
            if wake_r in ready:
                with contextlib.suppress(OSError):
                    os.read(wake_r, 512)
            if r >= 0 and r in ready:
                failed = bool(os.read(r, 1))
                os.close(r)
                r = -1
            if left >= 0 and left in ready:
                estate, more, named = log.inherit(left, estate)
                command = named or command
                if own and named is not None:
                    helpers.add(named, outer=True)  # outside the command's namespace (`procns`)
                elif named is not None and named != pid and hold < 0 and not holdbuf:
                    # Behind a gate, which led it into a group of its own.
                    grouped[:] = grouped or pgroup.led(named, lambda: False)
                if not more:
                    os.close(left)
                    left = -1
            _hear(ear, book)
            _starting(way)
            log.flush()
            if full is not None:
                for helper, seconds in book.waits.items():
                    full.hear(helper, seconds)
                book.waits.clear()
                full.tick(*log.stuck(), pid, command, end=ending, ask=lambda: ending(tree.ask), scan=members)
            if ticker is not None:
                ticker.tick()
            if adopting is None:
                tree.reap(held)
            event = child.event()
            if event == "exit":
                # Seen, not reaped where it can be: held, its group can't
                # become another's while the run's programs are ended
                # (`pgroup`). Reaped last.
                status = 0
                break
            if event is not None and full is not None and full.killed:
                # hlyn is ending the run, and froze the command: its gate
                # stopped with it. Not the user's stop: wake the gate, which
                # then sees the command end, and don't stop too (T39).
                os.kill(pid, signal.SIGCONT)
                event = None
            while event is not None:
                # The command was stopped (Ctrl-Z) and its gate with it: stop
                # too, so the shell sees the job stop.
                os.kill(os.getpid(), signal.SIGSTOP)
                # Resumed. A shell continues the whole job, the gate in it,
                # which hands the command back its terminal and wakes it. Wake
                # the gate only if nothing did (a SIGCONT to this process
                # alone): sent anyway, it woke a command that had stopped again
                # meanwhile, and the shell never saw that stop (HL-87). A
                # command in a group of its own (no gate) is never woken by
                # the shell: hlyn does, giving it back the terminal.
                event = child.event(continued=True)
                if event is None:
                    pgroup.wake(pid, grouped[0] if grouped else None, tty)
                elif event != "stop":
                    event = None  # resumed by the shell; or it exited: seen above next time
        if r >= 0:
            # Its exit seen in the same pass as its word, before the word was
            # read: a start that failed writes before it exits, so the word is
            # there now (1 run in 20 on 3.14, 13 in 20 on 3.11 before: the
            # missing program got the "Allow it with" hint). Never blocks: the
            # writer has exited, and no exec inherits `w`.
            os.set_blocking(r, False)
            with contextlib.suppress(BlockingIOError):
                failed = bool(os.read(r, 1))
            os.close(r)
            r = -1
        if tty is not None:
            pgroup.give(tty, os.getpgrp())  # the terminal back, for the report and the shell
        while left >= 0:  # a command that ended before its last word was read
            estate, more, _ = log.inherit(left, estate)
            if not more:
                os.close(left)
                left = -1
        if heard >= 0:
            # The gate's word that it left a successor (Linux before 7.1,
            # programs outliving the command) is written before the gate
            # exits, so it is here now; read before what was left is
            # counted, the successor is hlyn's (`Helpers.hear`). Read after,
            # it was counted as the command's, listed by pid beside the group
            # (`setsid`) in the kill lines: 6 runs in 200 on the systemd bed,
            # once on GitHub's x86_64 (HL-113).
            proxied = _proxied(heard, proxied, book, helpers)
        before = None
        if not failed and not (full is not None and full.stopped is not None):
            # hlyn stopping the run ends these too (`full.finish`). Otherwise,
            # what the command left running: ended (SIGTERM, a grace, then the
            # stop), or with --keep-running left and named (T36).
            before = _left(adopting, helpers, marked, grants, ear.tag, way, kept=chosen.keep_running,
                           held=held, group=grouped[0] if grouped else None, cgroup=joined)
            book.leftovers = {**before, "kept": True} if chosen.keep_running else {
                **before, **_ended(ending(leftovers)), **_tier_said(adopting, joined, unended)}
        if estate:
            book.unlogged += 1  # its process died in the middle of handing it over
        for denial in ear.finish():
            _file(book, denial)
        if ear.source == "kernel" and ear.tag and not ear.why and not failed and command is not None \
                and command not in ear.heard:
            # Seatbelt reports every program's start (/dev/dtracehelper), so
            # nothing at all from the command means its reports were lost,
            # not that it was refused nothing (HL-109: a program just built).
            ear.why = (f"macOS reported nothing from {os.path.basename(cmd[0])}, not even its start, "
                       "so what it was refused may be missing (seen for a program just built)")
            book.unheard = True
        _settled(way)
        if heard >= 0:
            _proxied(heard, proxied, book, helpers)
        _starting(way, final=True)
        if full is not None:
            # hlyn stopped the run: what the command left goes too, after the
            # rest of the grace they were all given (a child may be saving).
            def rest(scan: Any, send: Any, named: Any, whole: tree.Whole | None = None,
                     exact: tree.Exact | None = None) -> tree.Ended:
                done = leftovers(scan, send, named, grace=full.left(), whole=whole, exact=exact)
                # One scan can miss a fork-and-exit chain between its links:
                # finding none is not enough after a stop, the procedure is.
                if done.ended or done.why:
                    return done
                return tree.stop(scan, send, named, whole=whole, exact=exact)

            full.finish(lambda: ending(rest))
        if adopting is None:
            tree.reap(held)
        if hold >= 0:  # the gate's release: it reaps the command and exits as it did
            os.close(hold)
            hold = -1
        status, used = child.reap()  # the run is over: its group may go (`pgroup`)
        if spent is not None:
            spent.ended(status, used)
            spent.failed = failed
            spent.left = book.leftovers or _left(adopting, helpers, marked, grants, ear.tag, way, held=held,
                                                 cgroup=joined)
            spent.left = {**spent.left, **_tier_said(adopting, joined, unended)}
        return failed, status
    finally:
        if hold >= 0:  # released however this ends: else the gate, and the command's zombie, wait on
            os.close(hold)
        if child is not None and child.held():  # an error on the way: not left a zombie
            with contextlib.suppress(ChildProcessError):
                os.waitpid(pid, os.WNOHANG)
        for fd in (r, left):
            if fd >= 0:
                os.close(fd)
        if heard >= 0:
            os.close(heard)
        if adopting is None:
            tree.subreaper(False)  # this process may go on to other work (a test, the library)
        if full is not None:  # the watchers started here end here, whatever limits they watch,
            full.close()  # and before the canary their scans tell the run's processes by
        if marked is not None:
            marked.remove()
        signal.set_wakeup_fd(old_wake)
        signal.signal(signal.SIGCHLD, old_chld)
        for sig, handler in restore.items():
            signal.signal(sig, handler)
        for fd in (wake_r, wake_w):
            os.close(fd)


def _tellable(adopting: str | None, marked: Any, grants: Policy, tag: str | None, way: Any,
              counting: bool = False) -> None:
    """Before the command starts: refuse the run when what it leaves can't be
    told apart from the user's other processes, and so can't be ended (macOS:
    no folder for the canary, or its self-test failed), or, `counting`, can't
    be counted for --processes with --keep-running. Linux tells them apart as
    a subreaper; one refused is said at the end, as before."""
    if sys.platform != "darwin":
        return
    why = adopting if marked is None else None
    if marked is not None:
        from .core import mac

        why = marked.selftest(mac.profile(grants, tag, jail._port(way) if way is not None else None))
        marked.tested.append(why)
    if why and counting:
        raise Error(f"can't tell this run's programs from your others, to count them (--processes, "
                    f"--memory).\n      Why: {why}.\n"
                    f"      Or run without them")
    if why:
        raise Error(f"can't tell this run's programs from your others, to end what it leaves.\n"
                    f"      Why: {why}.\n"
                    f"      Or run with --keep-running to leave them running")


def _ended(done: Any) -> dict[str, Any]:
    """`tree.Ended` from ending the leftovers, for the record and the report."""
    out: dict[str, Any] = {"ended": done.ended}
    if done.survivors:
        out["survivors"] = done.survivors
    if done.why:
        out["unended"] = done.why
    return out


def _tier_said(adopting: str | None, joined: Any, unended: str) -> dict[str, Any]:
    """Which tier ends the run's processes (HL-116.2), for the record and the
    report: `cgroup` (all of them, whatever they did) or `scans` (a chain that
    leaves the command's group can outrun them), and why there was no cgroup.
    Linux only, and none where they can't be told at all (`adopting`:
    `unended` says why, and the cgroup isn't asked either, `ending`)."""
    if sys.platform != "linux" or (adopting is not None and joined is None):
        return {}
    if joined is not None:
        return {"ended_by": "cgroup"}
    return {"ended_by": "scans", **({"cgroup_why": unended} if unended else {})}


def _left(adopting: str | None, helpers: Any, marked: Any = None, grants: Policy | None = None,
          tag: str | None = None, way: Any = None, kept: bool = False, *, held: Held,
          group: pgroup.Group | None = None, cgroup: Any = None) -> dict[str, Any]:
    """What the command left running when it ended, for the `usage` row: the
    run's processes still alive (`tree.members` on Linux, `canary` on macOS),
    or why they can't be told. Never raises: the count can't change how the
    run ends. `kept` (--keep-running): this count is all the report says of
    them, so one empty scan isn't believed (HL-89); otherwise `tree.end`'s
    own scans are, and a clean run pays for one look only. `held`: the
    launcher's own child, not yet reaped (`pgroup.Child`), never reaped here.
    `group`: the command's process group, if it leads one (`pgroup.led`)."""
    try:
        return _count(adopting, helpers, marked, grants, tag, jail._port(way) if way is not None else None,
                      kept, held=held, group=group, cgroup=cgroup)
    except (Error, OSError, ValueError) as exc:
        return {"off": f"couldn't count them: {exc}"}


_LOOKED = 50  # Linux: scans while an orphan is there and none is found (each well under a millisecond)


def _count(adopting: str | None, helpers: Any, marked: Any, grants: Policy | None, tag: str | None,
           port: int | None, kept: bool = False, *, held: Held,
           group: pgroup.Group | None = None, cgroup: Any = None) -> dict[str, Any]:
    from . import tree

    if marked is not None and grants is not None:
        from .core import mac

        profile = mac.profile(grants, tag, port)
        told = marked.members(profile)
        for _ in range(tree.LOOKS if kept else 0):  # one scan can pass between a chain's links (HL-89)
            if isinstance(told, str) or told:
                break
            told = marked.members(profile)
        if isinstance(told, str):
            return {"off": told}
        method = "this user's processes that may read the run's canary and not its twin (sandbox_check)"
        return {"value": len(told), "names": [who.name for _, who in told[:5]],
                **_stoppable([pid for pid, _ in told], group), "method": method}
    if adopting is not None:
        if cgroup is None:
            return {"off": adopting}
        told = cgroup.members()  # no subreaper: the run's cgroup tells them (HL-118)
        return {"value": len(told), "names": tree.names(told), **_stoppable([pid for pid, _ in told], group),
                "method": f"the processes in the run's cgroup (no subreaper: {adopting})"}
    found = tree.members(os.getpid(), helpers)
    # One scan can pass between a chain's links: an orphan says look again (HL-89).
    for _ in range(_LOOKED if kept else 0):
        if found or (tree.reap(held), not tree.adopted(helpers, held))[1]:
            break
        found = tree.members(os.getpid(), helpers)
    return {"value": len(found), "names": tree.names(found), **_stoppable([pid for pid, _ in found], group),
            "method": "hlyn's descendants, its own processes left out, found in /proc (a subreaper)"}


def _stoppable(pids: list[int], group: pgroup.Group | None) -> dict[str, Any]:
    """How the report's kill line reaches what was found: the command's
    process group while any of it runs (`pgroup.Group.live`), and by pid
    the first five that still run outside it. A fork-and-exit chain's pids
    are gone by the time anyone reads them, often before their group can be
    read from them; its group isn't (HL-113). One look can pass between the
    chain's links, as a scan can: up to `_LOOKED`. A member found in the
    group names it too: `live` sees only the launcher's own children, and
    each of those can be exiting while the link that runs is still below it
    (2 runs in ~93 on the systemd bed: the line named those pids alone, and
    the chain ran on). Only while the group is pinned: otherwise it may be
    another's. A group number, like a pid, can be another's once all of it
    has gone: the line is for now."""
    pinned = group is not None and group.pinned()
    live = pinned and group is not None and any(group.live() for _ in range(_LOOKED))
    outside, inside = [], False
    for pid in pids:
        with contextlib.suppress(OSError):
            if pinned and group is not None and os.getpgid(pid) == group.number:
                inside = True
            else:
                outside.append(pid)
    named = group is not None and (live or inside)
    return {"pids": outside[:5], **({"group": group.number} if named and group is not None else {})}


def _settled(way: Any, limit: float = 0.5) -> None:
    """Wait, briefly, for the proxy to finish and exit once the command has.

    It writes its last refusals and each repeat's total to the run's log on
    the way out, and the log is sealed after this: a record landing after the
    seal would leave the run's end unsealed (finding 12). It exits once no
    process holds its lifetime pipe; a background child of the command that
    still does keeps it serving, and its later records follow the seal, as
    they should: so the wait is short (an exiting proxy takes tens of ms), and
    a run that leaves a program behind returns at once (test_hostmode)."""
    if way is None:
        return
    end = time.monotonic() + limit
    while way.alive() and time.monotonic() < end:
        time.sleep(0.02)


def _starting(way: Any, final: bool = False) -> None:
    """Say, once, if the proxy `hlyn run` started without waiting for
    (`route.start(wait=False)`) stopped before it was ready."""
    if way is None:
        return
    trouble = way.problem(final=final)
    if trouble:
        print(f"hlyn: {trouble}", file=sys.stderr)


def _examples() -> list[str]:
    """Flags worth typing at the question, from this machine: a folder you
    have (the first of the usual ones), a host people commonly need, and a
    folder of this one to write."""
    home = [name for name in ("Documents", "Downloads", "Desktop", "Projects", "dev", "src")
            if os.path.isdir(os.path.expanduser(f"~/{name}"))]
    folder = f"~/{home[0]}" if home else "../other-project"
    return [f"--read {folder}", "--net github.com", "--write ./dist"]


def _ask(first: bool = True, name: str = "Claude Code") -> bool | list[str]:
    """Ask whether to start. True, False, or more flags to add (as typed).
    Only a y starts it; a bare Enter asks again. The question and its examples
    are printed with `first`; asking again after a mistake is only the prompt."""
    import shlex

    from .term import Paint

    paint = Paint(sys.stderr)
    keys = "y: start · n: stop"
    meaning = ("let it read that folder", "let it reach that host", "let it write there too")
    while True:
        if first:
            shown = [f"    {flag:<26}{paint(what, 'dim')}"
                     for flag, what in zip(_examples(), meaning, strict=True)]
            sys.stderr.write(f"\n  {paint(f'Start {name}?', 'bold')}  {keys}\n"
                             f"  {paint('Or give it more first by typing flags, for example:', 'dim')}\n"
                             + "\n".join(shown) + "\n")
            first = False
        sys.stderr.write("  > ")
        sys.stderr.flush()
        line = sys.stdin.readline()
        if not line:
            return False  # end of input: never start on a guess
        typed = line.strip()
        if not typed:
            # Enter alone is never a yes: starting takes a y, so a stray key can't start it.
            print("  hlyn: type y to start or n to stop.", file=sys.stderr)
            continue
        if typed.lower() in ("y", "yes"):
            return True
        if typed.lower() in ("n", "no", "q", "quit"):
            return False
        try:
            words = shlex.split(typed)
        except ValueError as exc:
            print(f"  hlyn: {exc}", file=sys.stderr)
            continue
        if words and words[0].startswith("-"):
            return words
        print(f"  hlyn: type y to start, n to stop, or flags such as {_examples()[0]}.", file=sys.stderr)


def _more(args: argparse.Namespace, words: list[str], prog: str = "hlyn claude") -> argparse.Namespace:
    """`args` with the flags typed at `_ask` added, parsed as `hlyn claude` parses them."""
    part = argparse.ArgumentParser(prog=prog, add_help=False, exit_on_error=False)
    for name in ("--read", "--write", "--exec", "--net", "--env"):
        part.add_argument(name, action="append", default=[])
    for name in ("--exec-any", "--net-any", "--env-any"):
        part.add_argument(name, action="store_true")
    try:
        extra, unknown = part.parse_known_args(words)
    except argparse.ArgumentError as exc:
        raise Error(f"{exc}. Use --read, --write, --exec, --net or --env, each with a value.") from None
    if unknown:
        raise Error(f"can't add {' '.join(unknown)} here: use --read, --write, --exec, --net or --env.")
    merged = argparse.Namespace(**vars(args))
    for field in ("read", "write", "exec", "net", "env"):
        setattr(merged, field, [*getattr(args, field), *getattr(extra, field)])
    for field in ("exec_any", "net_any", "env_any"):
        setattr(merged, field, getattr(args, field) or getattr(extra, field))
    return merged


def _agent(args: argparse.Namespace, cmd: list[str], kit: agents.Kit) -> int:
    """`hlyn claude` and `hlyn opencode`: the agent (`kit`, the module that
    knows it) with what it needs, shown to a person at a terminal, who says
    yes or adds flags first; then run with its own /proc on Linux and the
    compact report at the end. A script (or -y) gets the warnings instead."""
    if args.no_tmp:
        raise Error(kit.NOTMP)
    full = kit.command(cmd)
    done = kit.early(args, full)
    if done is not None:
        return done
    every = _every(args)
    go = kit.start(full, os.environ, tuple(args.env or ()))
    asking = not args.yes and sys.stdin.isatty() and sys.stderr.isatty()
    again = False  # the question again after a mistake: no table, no examples
    while True:
        plan = _policy(args, go.base)
        if not args.log and not args.no_log:
            # Not the terminal: the record would draw over the agent's screen.
            from .agents import record

            plan = plan.with_(log=record(plan.writes(), kit.NAME))
        if not (_exposed(plan, quiet=asking, known=go.known) and _reach(plan, quiet=asking)
                and _later(plan, go.known, quiet=asking) and _shm(plan, quiet=asking)):
            return 2
        if not asking:
            if go.note:
                print(go.note, file=sys.stderr)
            break
        from .later import found
        from .policy import under
        from .secret import exposed

        log_to = plan.log if isinstance(plan.log, str) else None
        # Secrets in the agent's own folders (its sign-in file, a plugin's
        # .npmrc) are left out for the reason `known` is.
        mine = [path for path in exposed(plan)
                if not any(under(os.path.realpath(path), os.path.realpath(k)) for k in go.known)]
        if not again:
            print(go.show(plan, mine, found(plan, go.known), log_to, sys.stderr), file=sys.stderr)
        answer = _ask(first=not again, name=kit.TITLE)
        again = False
        if answer is True:
            break
        if answer is False:
            print("hlyn: not started.", file=sys.stderr)
            return 0
        try:
            args = _more(args, answer, f"hlyn {kit.NAME}")
        except Error as exc:
            print(f"  hlyn: {exc}", file=sys.stderr)
            again = True
        print(file=sys.stderr)
    jail.unbuilt(plan)
    jail._ready(plan)
    if not args.no_report and isinstance(plan.tmp, str):
        from .report import BLOCKED

        full = kit.hinted(full, os.path.join(plan.tmp, BLOCKED), os.environ)
    brief = {"log": plan.log if isinstance(plan.log, str) else None, "hide": go.hide, "who": go.who,
             "name": kit.TITLE, "verb": f"hlyn {kit.NAME}"}
    return _launch(full, plan, args.no_report, args.json, own=True, brief=brief, every=every,
                   chosen=limits.read(args))


def _later(plan: Policy, known: tuple[str, ...] = (), quiet: bool = False) -> bool:
    """Warn, on stderr, when the policy lets the agent write a file something
    else runs later (`later.py`). Same filters and exit rule as `_exposed`:
    `-W error::hlyn.Runs` refuses the run, which is how a CI job keeps a
    policy that allows hook planting from shipping.
    """
    import warnings

    from .later import Runs, found, warning

    hits = found(plan, known)
    if not hits:
        return True
    text = warning(hits, cli=True)
    jail.options()
    try:
        with warnings.catch_warnings(record=True) as heard:
            warnings.warn(text, Runs, stacklevel=1)
    except Runs:
        print(text.replace("hlyn: warning:", "hlyn: refused:", 1).rsplit("\n  Meant it?", 1)[0],
              file=sys.stderr)
        print("  Refused because warnings are errors here (PYTHONWARNINGS / -W error).", file=sys.stderr)
        return False
    if heard and not quiet:
        print(text, file=sys.stderr)
    return True


def _shm(plan: Policy, quiet: bool = False) -> bool:
    """One line on stderr when `--shm` is on: what it opens, and that it is on."""
    if plan.shm and not quiet:
        where = ("POSIX shared memory and semaphores named /mp-* and /psm_* (what Python makes)"
                 if sys.platform == "darwin"
                 else "/dev/shm, so also your other programs' segments there")  # noqa: S108
        print(f"hlyn: --shm is on: the agent can use {where}.", file=sys.stderr)
    return True


def _no_stdin() -> None:
    """Standard input becomes /dev/null, for this process and so for the command."""
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    os.close(null)


def _fd_path(fd: int) -> str | None:
    """The path of the file open on `fd`, or None if it has none (a pipe, a
    terminal, a closed descriptor) or this system can't say."""
    try:
        if sys.platform == "linux":
            found = os.readlink(f"/proc/self/fd/{fd}")
            return found if found.startswith("/") else None
        if sys.platform == "darwin":
            import fcntl

            raw = fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024))
            return os.fsdecode(raw.split(b"\0", 1)[0]) or None
    except (OSError, AttributeError):
        pass
    return None


def _stdin(plan: Policy) -> None:
    """Say so when standard input is a file the policy doesn't grant.

    The command reads whatever is on its standard input, whatever `--read`
    says: it is a descriptor already open, not a path to be allowed. Usually
    that is a terminal or a pipe, and the person knows. A regular file is
    worth a line: `hlyn run -- agent < ~/.ssh/id_ed25519` hands over the key
    though no `--read` names it. A note, not a refusal: it may be meant.
    """
    import stat as stat_

    from .policy import under
    from .secret import secret_file

    try:
        if not stat_.S_ISREG(os.fstat(0).st_mode):
            return
    except OSError:
        return
    path = _fd_path(0)
    reads = plan.reads()
    if not path or reads is True or any(under(path, item) for item in reads):
        return
    what = "keys or tokens live there, and " if secret_file(os.path.realpath(path)) else ""
    print(f"hlyn: standard input is {path}; {what}the command can read it although no --read "
          f"names it. Add --no-stdin to give it /dev/null instead.", file=sys.stderr)


def _exposed(plan: Policy, quiet: bool = False, known: tuple[str, ...] = ()) -> bool:
    """Warn, on stderr, when the policy lets secrets out. By default the run
    goes ahead: the user may mean it, and the message says how to say so.

    Raised through `warnings`, so the standard filters apply: a user who has
    accepted it silences it with PYTHONWARNINGS=ignore::hlyn.Exposed, the same
    way as for the library. Printed by us, so it reads as a sentence rather
    than a file-and-line warning.

    Returns False when the filters make it an error
    (PYTHONWARNINGS=error::hlyn.Exposed, or -W error): the run is refused,
    which is how a CI job keeps a leaky policy from shipping. Paths under
    `known` (an agent's own folders, granted on purpose) are left out.
    """
    import warnings

    from .policy import under
    from .secret import Exposed, exposed, partial, warning

    found = [path for path in exposed(plan)
             if not any(under(os.path.realpath(path), os.path.realpath(k)) for k in known)]
    short = partial(found)
    if not found:
        if short and not quiet:
            print(short, file=sys.stderr)
        return True
    text = warning(found, cli=True) + (f"\n{short}" if short else "")
    jail.options()
    try:
        with warnings.catch_warnings(record=True) as heard:
            warnings.warn(text, Exposed, stacklevel=1)
    except Exposed:
        refused = text.replace("hlyn: warning:", "hlyn: refused:", 1).rsplit("\n  Meant it?", 1)[0]
        print(refused, file=sys.stderr)
        print("  Refused because warnings are errors here (PYTHONWARNINGS / -W error).", file=sys.stderr)
        return False
    if heard and not quiet:
        print(text, file=sys.stderr)
    return True


def _reach(plan: Policy, quiet: bool = False) -> bool:
    """Warn, on stderr, for each host entry that names a local service giving
    onward reach (design 6.7). Same filters and exit rule as `_exposed`."""
    import warnings

    from .hosts import Reach
    from .jail import reaches

    jail.options()
    for text in reaches(plan):
        try:
            with warnings.catch_warnings(record=True) as heard:
                warnings.warn(text, Reach, stacklevel=1)
        except Reach:
            print(text.replace("hlyn:", "hlyn: refused:", 1), file=sys.stderr)
            print("  Refused because warnings are errors here (PYTHONWARNINGS / -W error).", file=sys.stderr)
            return False
        if heard and not quiet:
            print(text, file=sys.stderr)
    return True


def _listener(quiet: bool) -> Any:
    """What will hear the command's refusals. Never raises: a run is never
    refused because its report could not be set up."""
    from . import report

    if quiet:
        return report.Quiet("turned off with --no-report")
    try:
        return jail.back().listen()
    except Exception as exc:  # noqa: BLE001 - the report is an aid, never a reason not to run
        return report.Quiet(f"listening failed ({exc})")


def _deaf(ear: Any, cmd: list[str]) -> str | None:
    """Why a listener that worked could still have heard nothing from `cmd`."""
    import shutil

    if ear.source != "program":
        return None
    from .core import preload

    where = shutil.which(cmd[0])
    why = preload.unheard(where) if where else None
    if why:
        return f"{os.path.basename(cmd[0])} is {why}, so hlyn cannot see inside it"
    return None


def _proxied(fd: int, rest: bytes, book: Any, helpers: Any = None) -> bytes:
    """Add the helpers' denials waiting on `fd` to the report; return any
    partial line. Not logged again here: the proxy and the gate log each one
    themselves. Lines that aren't their JSON are dropped.

    The gate's lines (Linux, 5.9) name the program and say how many times;
    its last line counts what it didn't keep. Both helpers sit outside the
    environment, but what they report comes from the agent (a host name, a
    path), so the report checks every flag it is handed."""
    from .report import Denial

    data = rest
    with contextlib.suppress(BlockingIOError):
        while chunk := os.read(fd, 65536):
            data += chunk
    *lines, rest = data.split(b"\n")
    for line in lines:
        try:
            event = json.loads(line)
            if event.get("kind") == "more":
                # Report lines the gate had no room for are refusals not
                # listed, as those past its cap are.
                book.more += int(event.get("count") or 0) + int(event.get("dropped") or 0)
                book.unlogged += int(event.get("unlogged") or 0)
                continue
            if event.get("kind") == "full":
                book.waits[str(event.get("by"))] = float(event.get("seconds") or 0)
                continue
            if event.get("kind") == "successor":
                if helpers is not None:
                    helpers.hear(event)  # the gate's, for programs that outlive the command
                continue
            source = "gate" if event.get("source") == "gate" else "proxy"
            denial = Denial("net", str(event["target"]), op=str(event["why"]), source=source,
                            by=str(event.get("by") or ""), count=int(event.get("count") or 1),
                            allow=str(event.get("allow") or ""))
        except (ValueError, KeyError, TypeError):
            continue
        entry = book.add(denial)
        if entry is not None and getattr(book, "blocked", None) is not None:
            book.blocked.add(entry)
    return rest[-4096:]


def _hear(ear: Any, book: Any) -> None:
    for denial in ear.read():
        _file(book, denial)


def _file(book: Any, denial: Any) -> None:
    """Add a refusal to the report, and to the log as it happens.

    The record is written by this process, which is unconfined: the agent can
    neither erase it nor, on macOS, forge it.
    """
    from . import log

    entry = book.add(denial)
    if entry is not None:
        if getattr(book, "blocked", None) is not None:
            book.blocked.add(entry)
        log.emit(
            "deny", what=entry.kind, target=entry.target, allow=entry.allow,
            credential=entry.credential, by=denial.by, pid=denial.pid,
            op=denial.op, count=denial.count, source=denial.source,
        )


def _verify(args: argparse.Namespace) -> int:
    """`hlyn log verify`: 0 when sealed and intact, 1 when edited, 3 when intact
    but records follow the last seal (a run that was killed)."""
    from . import seal

    try:
        out = seal.verify(args.file, args.anchor)
    except ValueError as exc:  # an anchor that can't be a kept hash
        print(f"hlyn: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"hlyn: can't read {args.file}: {exc.strerror or exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        mark = {"sealed": "intact", "unsealed": "not sealed to the end", "edited": "EDITED"}[out["state"]]
        print(f"{mark}  {out['intact']} of {out['seals']} seals match" + (
            f", {out['after_last_seal']} bytes after the last seal" if out["after_last_seal"] else ""))
        for problem in out["problems"]:
            print(f"  {problem}")
        if out["last"]:
            print(f"  last seal {out['last'][:16]}  keep it; check later with: "
                  f"hlyn log verify {args.file} --anchor {out['last'][:16]}")
    return {"sealed": 0, "unsealed": 3, "edited": 1}[out["state"]]


def _log(plan: Policy) -> None:
    """Point this process's log where the policy says, as the child does."""
    from . import log

    if plan.log is False:
        log.off()
    elif isinstance(plan.log, str):
        log.sink(plan.log, plan.writes())
    else:
        log.sink(True)


def main(argv: Sequence[str] | None = None) -> int:
    """The entry point. Every policy error reaches the user as a sentence.

    A malformed policy is the most likely thing to go wrong here -- a typo in a
    file, a host name in `net`, two starting points at once -- and a traceback
    is a poor way to report a document someone can fix in five seconds.
    """
    try:
        return _run(argv)
    except Error as exc:
        print(f"hlyn: {exc}", file=sys.stderr)
        return 2


def _run(argv: Sequence[str] | None = None) -> int:
    args = build().parse_args(list(sys.argv[1:] if argv is None else argv))

    if args.verb == "log":
        return _verify(args)

    if args.verb == "probe":
        out = jail.probe(tried=not args.quick)
        sys.stdout.write(json.dumps(out, indent=2) + "\n" if args.json else _machine(out))
        # Non-zero when the machine cannot enforce, so this is usable as a
        # preflight check in a pipeline rather than something to eyeball.
        return 0 if out.get("enforce") else 1

    if args.verb == "presets":
        if args.json:
            print(json.dumps({name: spec.shape(preset(name)) for name in sorted(presets)}, indent=2))
            return 0
        width = max(map(len, presets))
        for name in sorted(presets):
            print(f"{name:<{width}}  {_gist(preset(name))}")
        return 0

    if args.verb == "show":
        p = _policy(args)
        if not _exposed(p) or not _reach(p) or not _later(p):
            return 2
        if args.intent:
            # What was asked for, not what it becomes: this is the form a file
            # holds, so `hlyn show --intent > policy.toml` is how a set of
            # flags that works becomes a document someone can review.
            sys.stdout.write(spec.dumps(p) if args.json else _toml(spec.shape(p)))
            return 0
        # Resolved once each: `reads` walks the interpreter's own installation
        # to work out what the runtime needs, which is not something to do
        # twice per field just to render it.
        reads, writes, runs = p.reads(), p.writes(), p.runs()
        resolved: dict[str, object] = {
            "read": reads if isinstance(reads, bool) else list(reads),
            "write": writes if isinstance(writes, bool) else list(writes),
            "exec": runs if isinstance(runs, bool) else list(runs),
            "net": plain(p.net),
            "env": "all" if p.env is True else sorted(p.keep().keys()),
            "tmp": p.tmp,
            "log": p.log,  # where the record goes: true for stderr, false for none, or a file
            "shm": p.shm,
        }
        if p.hosts():
            # 4.7: where the agent's traffic goes, and what points it there.
            from . import route

            resolved["proxy"] = "127.0.0.1, a port chosen for each run"
            added = sorted(route.env(0))
            if isinstance(resolved["env"], list):
                resolved["env"] = sorted({*resolved["env"], *added})
        sys.stdout.write(json.dumps(resolved, indent=2) + "\n" if args.json else _toml(resolved))
        return 0

    # Only the separator argparse left at the front. Stripping every `--` would
    # rewrite the command being run -- `hlyn run -- git log -- src` would launch
    # `git log src`, which is a different command, silently.
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]

    if args.verb in ("claude", "opencode"):
        from . import claude, opencode

        kit: agents.Kit = claude if args.verb == "claude" else opencode
        return _agent(args, cmd, kit)

    if args.verb == "watch":
        if not cmd:
            print(
                "hlyn watch: give a command after --, e.g. hlyn watch -- python agent.py",
                file=sys.stderr,
            )
            return 2
        return _watch(cmd, args.json)

    if not cmd:
        print("hlyn run: give a command after --, e.g. hlyn run -- python agent.py", file=sys.stderr)
        return 2

    # Built here, before the fork, so a malformed policy is reported once, as
    # a sentence, with exit code 2 -- like every other command.
    plan = _policy(args)
    every = _every(args)
    if not _exposed(plan) or not _reach(plan) or not _later(plan) or not _shm(plan):
        return 2
    jail.unbuilt(plan)
    jail._ready(plan)
    from . import fds

    if args.no_stdin:
        _no_stdin()
    else:
        _stdin(plan)
    return _launch(cmd, plan, args.no_report, args.json, keep=fds.keeps(args.keep_fd), every=every,
                   chosen=limits.read(args))


if __name__ == "__main__":
    raise SystemExit(main())
