# SPDX-License-Identifier: Apache-2.0
"""Applying a policy to a process.

Confinement here is one-way. Landlock and seccomp cannot be lifted once set,
and neither can Seatbelt, so there is no `off()` and no context manager that
pretends to restore anything on exit. The three entry points differ only in
*which* process ends up confined:

    on(policy)          this one, permanently
    run(fn, policy)     a forked child, which runs fn and reports back
    spawn(cmd, policy)  this one, which then becomes cmd
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import sys
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from types import ModuleType
from typing import Any, NoReturn

from . import log
from .error import Error, Failed, Invalid, Sealed, Unsupported
from .policy import Policy, changed, preset, presets, scratch, trust_copy, under

__all__ = ["back", "on", "probe", "run", "sealed", "spawn"]

# Given the environment the scrub kept, the variables to add to it.
Extra = Callable[[Mapping[str, str]], Mapping[str, str]]


_sealed = False


def back() -> ModuleType:
    """The enforcement backend for this machine.

    Imported lazily so that a Linux-only or macOS-only module is never loaded
    on the other platform, and an unsupported platform still gets the refusing
    backend rather than an ImportError.
    """
    if sys.platform == "linux":
        from .core import linux

        return linux
    if sys.platform == "darwin":
        from .core import mac

        return mac
    from .core import none

    return none


def sealed() -> bool:
    """True once this process has been confined."""
    return _sealed


def probe(tried: bool = False) -> dict[str, object]:
    """What this machine can enforce. Changes nothing in this process.

    Worth calling before shipping: it is the difference between believing a
    boundary exists and knowing it does.

    The answer is read from the kernel's version and libraries. `tried=True`
    also confines a throwaway child and checks it reads what it was granted and
    is refused the rest (`tried()` in the answer): a machine that looks able and
    isn't (a container profile that blocks a call the seal needs) says no here.
    The `hlyn probe` command does this unless given `--quick`.
    """
    out: dict[str, object] = back().probe()
    if out.get("platform") == "linux":
        from . import cgroup

        out.update(cgroup.probe(tried))
    if tried:
        out["tried"] = _tried(out)
        if out["tried"]["ok"] is False and out.get("enforce"):  # type: ignore[index]
            out["enforce"] = False
            out["why"] = "a test program could not be confined here: " + str(out["tried"]["why"])  # type: ignore[index]
    return out


def _tried(known: Mapping[str, object]) -> dict[str, object]:
    """Seal a throwaway child and see what it can read: `{"ok": True}` when it
    read its grant and was refused the rest, `{"ok": False, "why": ...}` when it
    could not be confined or was not refused, `{"ok": None, ...}` when this
    machine is already known not to enforce (nothing to try)."""
    if not known.get("enforce"):
        return {"ok": None, "why": "not tried: this machine cannot enforce"}
    with tempfile.TemporaryDirectory(prefix="hlyn-probe-") as root:
        granted, outside = os.path.join(root, "granted"), os.path.join(root, "outside")
        for folder in (granted, outside):
            os.mkdir(folder)
            with open(os.path.join(folder, "note"), "w", encoding="utf-8") as handle:
                handle.write("x")
        mine, other = os.path.join(granted, "note"), os.path.join(outside, "note")

        def attempt() -> dict[str, str]:
            got = {}
            for name, path in (("granted", mine), ("refused", other)):
                try:
                    with open(path, encoding="utf-8") as handle:
                        handle.read()
                    got[name] = "read"
                except OSError as exc:
                    got[name] = f"errno {exc.errno}"
            return got

        try:
            seen = run(attempt, read=[os.path.realpath(granted)], write=False, exec=False, net=False,
                       tmp=False, log=False)
        except Error as exc:
            return {"ok": False, "why": str(exc)[:300]}
        except Exception as exc:  # noqa: BLE001 - a probe reports, it does not raise
            # Tried, and the confined child failed in a way nobody planned for:
            # enforcement is not shown, so it can't be said (finding 30).
            return {"ok": False, "why": f"the confined test failed: {type(exc).__name__}: {exc}"[:300]}
    if seen.get("granted") != "read":
        return {"ok": False, "why": f"the confined test program could not read what it was granted ({seen})"}
    if seen.get("refused") == "read":
        return {"ok": False, "why": "the confined test program read a file it was not granted"}
    return {"ok": True, "why": None}


def _plan(policy: object, edits: Mapping[str, Any]) -> Policy:
    """Resolve everything a caller may pass into a single Policy.

    Accepts nothing at all, a preset name, a policy file, a Policy, or plain
    keywords, so the one-line and the fully-specified forms are the same call.
    """
    if policy is None:
        base = Policy()
    elif isinstance(policy, Policy):
        base = policy
    elif isinstance(policy, str):
        # A preset name and a filename are both strings, so one has to be
        # tried first. Presets win: they are a closed, known set, and a file
        # called `coder` with no extension is not something to guess at.
        base = preset(policy) if policy in presets else _read(policy)
    elif isinstance(policy, os.PathLike):
        base = _read(policy)
    elif isinstance(policy, Mapping):
        base = Policy(**policy)
    else:
        raise Invalid(
            f"expected a preset name, a policy file, a Policy, or keywords, got "
            f"{type(policy).__name__}. Try hlyn.on(), hlyn.on(\"coder\"), "
            f'hlyn.on("policy.toml"), or hlyn.on(read=["/src"]).'
        )
    return base.with_(**edits) if edits else base


def _read(path: object) -> Policy:
    """Load a policy file, or explain that it was neither a preset nor a file."""
    from .spec import load

    try:
        return load(path)  # type: ignore[arg-type]
    except Invalid as exc:
        known = ", ".join(sorted(presets))
        raise Invalid(f"{exc} (not a known preset either; those are: {known})") from None


def _scratch(policy: Policy) -> tuple[Policy, str | None]:
    """Give the agent a private scratch directory, if it asked for one.

    A fresh empty directory grants no access to anything that already exists,
    which is why it can be on by default without weakening deny-by-default.
    """
    if policy.tmp is True:
        made = policy.with_(tmp=tempfile.mkdtemp(prefix="hlyn-"))
        return made, str(made.tmp)  # by real path, as the policy stores it
    if isinstance(policy.tmp, str):
        # Checked as the folder it is now: created private if missing, refused
        # if shared, someone else's, or a home or key folder (`policy.scratch`).
        return policy, scratch(policy.tmp)
    return policy, None


def on(policy: object = None, **edits: Any) -> dict[str, object]:
    """Confine this process. Permanently.

        import hlyn; hlyn.on()                     # deny all but the runtime
        hlyn.on("coder")                           # a preset
        hlyn.on(read=["/src"], net=["api.openai.com"])  # named grants

    Returns what was applied. Raises rather than return if the kernel could
    not apply it, because a caller that believes it is confined and is not is
    the worst outcome this package has.

    No child processes, unless `net` names hosts (DESIGN-host-allowlisting.md
    5.8): then two detached helpers start before the seal and live as long as
    this process -- a local proxy, and on Linux a gate that makes it the only
    way out. On Linux before 7.1 a gate starts for the other limited modes
    too (`net=False`, ports), to check unix sockets, which Landlock can't
    there (`watched`). The seal record names them (`"helpers"`), and the proxy
    variables (`HTTPS_PROXY` and the rest) are set in `os.environ`, so a
    client created before this call misses them: create it after.

    A log file is sealed when this process exits normally (`log.seal_at_exit`),
    through the descriptor opened before the seal; a process killed hard
    leaves it unsealed.
    """
    if _sealed:
        raise Sealed(
            "this process is already confined, and confinement cannot be "
            "changed once applied. Build the full policy before calling on()."
        )
    plan = _plan(policy, edits)
    unbuilt(plan)
    _ready(plan)
    from . import route

    open_ = _loose(plan)
    if open_:
        raise Unsupported(
            f"{len(open_)} network connection{'s are' if len(open_) > 1 else ' is'} already open "
            f"({route.describe(open_)}) that this policy's net wouldn't allow. "
            f"{'They' if len(open_) > 1 else 'It'} would keep working after the seal, whatever its "
            f"destination. Close them first (for example session.close()), call hlyn.on() before "
            f"creating network clients, or use hlyn.run(fn), which closes them in its child."
        )
    _handed(plan)
    found = _warn(plan)
    if not plan.hosts():
        if not watched(plan):
            return _seal(plan, found=found)
        # Unix sockets before Linux 7.1 (`watched`): a gate without a proxy,
        # started and exempted from Yama as host mode's is, below.
        from . import gate

        with _denials(plan) as fd:
            _ptracer(gate.detached(log=fd))
        try:
            return _seal(plan, found=found)
        except BaseException:
            gate.drop()
            raise

    # Host mode (DESIGN-host-allowlisting.md 5.2, 5.8): a proxy started now,
    # before the seal, and held alive by this process for the rest of its
    # life -- the lifetime pipe survives exec too.
    with _denials(plan) as fd:
        way = route.start(plan.hosts(), log=fd, inherit=True, gate=gated())
        try:
            if gated():
                # The calling process can't gain a parent, so its gate runs
                # detached, and is exempted from Yama's ancestors-only rule so
                # it may read this process's memory (5.2). Children of this
                # process aren't covered by the exemption: they get reduced
                # mode where Yama is at 1 (5.3). Its refusals go to the log.
                from . import gate

                _ptracer(gate.detached(log=fd))
        except BaseException:
            way.close()
            raise
    try:
        return _seal(plan, _proxied(_port(way)), found=found, proxy=(_port(way), way.pid))
    except BaseException:
        way.close()
        if gated():
            from . import gate

            gate.drop()
        raise


def watched(plan: Policy) -> bool:
    """Whether sealing `plan` here starts a gate for unix sockets although it
    names no hosts (Linux before 7.1: `core/linux.watched`)."""
    check = getattr(back(), "watched", None)
    return bool(check is not None and check(plan))


def gated() -> bool:
    """Whether host mode on this platform puts the gate in front of the proxy
    (Linux, 5.3): the proxy then expects the gate's header first."""
    return bool(getattr(back(), "GATE", False))


def _ptracer(pid: int) -> None:
    """`prctl(PR_SET_PTRACER, pid)`: let `pid` read this process's memory
    under Yama's `ptrace_scope` 1. A no-op without Yama (EINVAL)."""
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl(0x59616D61, ctypes.c_ulong(pid), 0, 0, 0)


def unbuilt(plan: Policy) -> None:
    """Refuse to seal a policy that names hosts on a backend that can't
    enforce them, before any helper starts.

    Linux and macOS both enforce host names; the backend for every other
    platform (`core/none.py`) enforces nothing. Sealing with hosts quietly
    treated as ports, or as open, would be the one thing a containment layer
    must never do, so every entry point refuses here first, before anything
    is changed -- including the proxy it would otherwise start.
    """
    named = plan.hosts()
    if named and not getattr(back(), "HOSTS", False):
        shown = ", ".join(str(rule) for rule in named[:3]) + (" ..." if len(named) > 3 else "")
        raise Unsupported(
            f"net names hosts ({shown}), and this platform can't enforce them. Nothing was "
            f"sealed. hlyn enforces host names on Linux and macOS."
        )


def _loose(plan: Policy) -> list[Any]:
    """Network sockets this process holds that `plan` wouldn't let it open.

    Landlock, seccomp and Seatbelt all act when a connection is made, so one
    made before the seal keeps working after it, to wherever it goes. With
    `net=True` nothing is loose. With ports, a TCP connection to a listed
    port is one the policy would allow anyway, so it stays usable; anything
    else -- listeners, UDP, other ports -- is loose. With hosts or
    `net=False`, every socket is: the proxy is the only way out.
    """
    if plan.net is True:
        return []
    from . import route

    found = route.sockets()
    if plan.hosts() or not isinstance(plan.net, tuple):
        return found
    listed = {port for port in plan.net if isinstance(port, int)}

    def allowed(item: Any) -> bool:
        if item.kind != "TCP" or not item.peer:
            return False
        port = item.peer.rpartition(":")[2]
        return port.isdigit() and int(port) in listed

    return [item for item in found if not allowed(item)]


def _neutral(plan: Policy) -> int:
    """In a child about to seal: put the loose sockets out of use (5.2)."""
    from . import route

    return route.neutralise(_loose(plan))


def _handed(plan: Policy) -> None:
    """In `on()`: warn about open descriptors that point outside the grants
    (fds.py). `on()` can't close them: the caller still needs them. A Python
    warning, so it can be filtered or made an error like the others."""
    import warnings

    from . import fds

    options()
    found = fds.outside(plan)
    if found:
        warnings.warn(fds.warning(found), fds.Inherited, stacklevel=3)


def _ready(plan: Policy) -> None:
    """Refuse a host policy this machine or this process can't take (Linux:
    libseccomp too old, or already inside a listener), before any helper
    starts. The backend asks again when it seals."""
    check = getattr(back(), "ready_hosts", None)
    if plan.hosts() and check is not None:
        check()


@contextlib.contextmanager
def _denials(plan: Policy) -> Iterator[int | None]:
    """The descriptor host mode's helpers write `deny` records to (4.6), for
    as long as it takes to hand them their own copy.

    None when there is nowhere they can write: the log is off, or it is an
    in-memory stream another process can't reach (warned about once). A log
    path is opened here in append mode, so records from several processes
    never interleave within a line, and closed again on the way out.
    """
    if plan.log is False:
        yield None
        return
    if isinstance(plan.log, str):
        # A copy of the one descriptor `log.record` opened and checked, so the
        # helpers write the same file as this process, never one found by name.
        opened = os.dup(log.record(plan.log, plan.writes()))
        try:
            yield opened
        finally:
            os.close(opened)
        return
    fd: int | None
    try:
        fd = log.fileno()
    except ValueError:
        global _memory
        if not _memory:
            import warnings

            warnings.warn(
                "hlyn: network denials can't reach an in-memory log; pass a file path or "
                "stderr to hlyn.log.sink()", RuntimeWarning, stacklevel=4,
            )
            _memory = True
        fd = None
    yield fd


# Whether the in-memory-log warning has been given in this process.
_memory = False


def _port(way: object) -> int:
    """A started proxy's port. A proxy started for one run always has one."""
    port = getattr(way, "port", None)
    if not isinstance(port, int):
        raise Failed("the proxy started without a port. Nothing was sealed.")
    return port


def _proxied(port: int) -> Extra:
    """The environment hook that points the agent at the proxy (5.7)."""
    from . import route

    return lambda keep: route.env(port, keep)


def _both(one: Extra | None, two: Extra) -> Extra:
    """Two environment hooks, applied in order."""
    if one is None:
        return two
    return lambda keep: {**one(keep), **two(keep)}


def reaches(plan: Policy) -> list[str]:
    """Warnings for a policy that reaches further than it reads (6.7): a
    host entry naming a local service with onward reach, and, on Linux, a
    write grant holding a socket that runs things for its caller (the
    resolver, D-Bus, a container runtime) where nothing refuses it. With
    hosts, and before Linux 7.1 with any limited network, the gate refuses
    those race-free (guard's pinned swap); from 7.1, ports and `net=False`
    have no gate, and Landlock allows every socket in a write-granted folder."""
    from .hosts import warn

    named = plan.hosts()
    out = [said for said in (warn(rule) for rule in named) if said]
    if named or plan.net is True or sys.platform != "linux":
        return out
    from .core import landlock

    if landlock.abi() < 9:
        return out
    from .core.guard import granted

    writes = plan.writes()
    for path in granted(writes):
        if writes is True:
            where = "The policy grants writing everywhere, which covers"
        else:
            folder = max((item for item in writes if under(path, os.path.realpath(item))), key=len)
            where = f"--write {folder} covers"
        out.append(
            f"hlyn: {where} {path}, a socket whose program acts for its caller (it can run "
            f"things outside the environment). Linux lets a confined program connect to any socket "
            f"in a write-granted folder. Grant a narrower folder unless you mean it."
        )
    return out


_OPTIONS = False  # whether `options()` has run


def options() -> None:
    """Apply the `-W` / `PYTHONWARNINGS` entries that name hlyn's warnings
    (`error::hlyn.Exposed`, `ignore::hlyn.Reach`), once, before hlyn first
    warns.

    Python reads those options at startup, before site-packages is on its
    path, so for an installed hlyn it can't import the category: it prints
    "Invalid -W option ignored" and drops the entry. Here each such entry is
    applied with Python's own parser, in the order given -- unless a filter
    for that warning exists already: then Python applied it (hlyn was on
    PYTHONPATH), or the program set its own, which should win as it would
    have over an entry applied at startup."""
    global _OPTIONS
    if _OPTIONS:
        return
    _OPTIONS = True
    import warnings

    from .fds import Inherited
    from .hosts import Reach
    from .later import Runs
    from .secret import Exposed, Partial

    ours: dict[str, type[Warning]] = {
        "hlyn.Exposed": Exposed, "hlyn.secret.Exposed": Exposed,
        "hlyn.Partial": Partial, "hlyn.secret.Partial": Partial,
        "hlyn.Reach": Reach, "hlyn.hosts.Reach": Reach,
        "hlyn.Runs": Runs, "hlyn.later.Runs": Runs,
        "hlyn.Inherited": Inherited, "hlyn.fds.Inherited": Inherited,
    }
    have = {item[2] for item in warnings.filters}
    for option in sys.warnoptions:
        fields = option.split(":")
        category = ours.get(fields[2].strip()) if len(fields) > 2 else None
        if category is None or category in have:
            continue
        with contextlib.suppress(Exception):  # malformed: Python has said so already
            warnings._setoption(option)  # type: ignore[attr-defined]  # Python's own -W parser, 3.9-3.14


def _warn(plan: Policy) -> list[str]:
    """Say, before sealing, if the policy lets secrets out. See `secret.py`.

    A Python warning, so it can be filtered like any other; a scan that
    stopped early with nothing found is a `Partial` warning. Made an error
    (`warnings.simplefilter("error", hlyn.Exposed)`, or `-W error`), it is
    raised here -- before the seal, so the process is left untouched, and a
    test suite can use it to keep leaky policies out. Returns what was found,
    for the log record `_seal` writes once the log is pointed where the
    policy says.
    """
    import warnings

    from . import later
    from .hosts import Reach
    from .secret import Exposed, Partial, exposed, partial, warning

    options()
    for said in reaches(plan):
        warnings.warn(said, Reach, stacklevel=3)
    runs = later.found(plan)
    if runs:
        warnings.warn(later.warning(runs, cli=False), later.Runs, stacklevel=3)
    found = exposed(plan)
    short = partial(found)
    if found:
        warnings.warn(warning(found, cli=False) + (f"\n{short}" if short else ""), Exposed, stacklevel=3)
    elif short:
        # Nothing found, but not everything looked at: said, as the CLI says
        # it, in a category of its own (`Partial`).
        warnings.warn(short, Partial, stacklevel=3)
    return found


def _seal(
    plan: Policy,
    extra: Extra | None = None,
    tag: str | None = None,
    found: list[str] | None = None,
    proxy: tuple[int, int] | None = None,
    closed: int = 0,
    execs: bool = False,
) -> dict[str, object]:
    """`on`, for callers that also shape the environment or tag the seal.
    `execs`: the sealed process execs a command next (`_spawn`), so hlyn's own
    code won't run in it again (root's openat2 is refused then: seccomp.setid).

    `extra` returns variables to add after the environment is scrubbed, given
    what the scrub kept; `tag` marks the backend's refusal reports. Both exist
    for `hlyn run`, which uses them to hear what the command is refused.
    `proxy` is `(port, pid)` of the proxy a host policy goes through, and
    `closed` how many inherited sockets were put out of use (5.2); both go
    into the seal record.
    """
    global _sealed
    if _sealed:
        raise Sealed(
            "this process is already confined, and confinement cannot be "
            "changed once applied. Build the full policy before calling on()."
        )

    unbuilt(plan)
    plan, box = _scratch(plan)

    # Find the backend's libraries before the environment is scrubbed. The
    # Landlock shim can be pointed at by HLYN_SHIM, which is not in the safe
    # list, so resolving it any later looks for a variable that is already
    # gone -- `hlyn probe` would honour the override and `hlyn.on()` would not,
    # on the same machine. `ready` reports rather than raises; the real refusal
    # still comes from `load` below, with its own message.
    back().ready()

    # Scrub before sealing, not after: if the seal fails halfway, the secrets
    # are already gone rather than left sitting in a half-confined process.
    keep = plan.keep()
    if box:
        keep["TMPDIR"] = box
    # A custom trust store becomes a checked copy in the scratch folder, never
    # a grant on the user's folder (`policy.trust_copy`). Before the scrub, so
    # a refusal leaves the environment as it was.
    keep = trust_copy(keep, box)
    if extra is not None:
        keep.update(extra(keep))
    os.environ.clear()
    os.environ.update(keep)
    tempfile.tempdir = box

    if plan.log is False:
        log.off()
    elif isinstance(plan.log, str):
        log.sink(plan.log, plan.writes())
        # Sealed when this process exits normally (`hlyn.on()`). A child that
        # execs the command (`hlyn run`) or ends with os._exit (`hlyn.run(fn)`)
        # never runs it: its parent seals instead.
        log.seal_at_exit(plan.log, plan.writes())
    if found:
        log.emit("exposed", paths=found[:20])

    more: dict[str, object] = {}
    _unchanged(plan)
    # Root's capabilities go once sealed, on every path (caps.py, HL-104); the
    # C library is loaded now, as nothing can be read once sealed.
    from . import caps

    lib = caps.libc() if sys.platform == "linux" else None
    # root: its exec takes the bounding set whole, and only it is refused openat2 (seccomp.setid)
    rooted = lib if lib is not None and os.geteuid() == 0 else None
    # Root always (its exec would take the bounding set whole); any other
    # user holding a capability too: an ambient one survives exec (HL-111).
    powered = lib if rooted is not None or (lib is not None and caps.holds(lib)) else None
    # A gate without a proxy (`watched`), about to be handed this seal.
    minder = sys.modules.get(__name__.rpartition(".")[0] + ".gate")
    watcher = getattr(minder, "pid", None) if getattr(minder, "_handoff", None) is not None else None
    if proxy is not None:
        from . import gate

        port, pid = proxy
        helpers = [pid] if gate.pid is None else [gate.pid, pid]
        level = back().load(plan, tag, port)
        # `net` is in the record already, as the rules' text.
        more = {"proxy": f"127.0.0.1:{port}", "helpers": helpers, "closed": closed}
    else:
        level = back().load(plan, tag) if tag else back().load(plan)
        if watcher is not None:
            more = {"helpers": [watcher]}
        if closed:
            more["closed"] = closed

    if powered is not None and caps.kept is not None:  # None: --root-any, the command keeps its powers
        # Before anything the gate must read: it can't read a process holding
        # capabilities it lacks (the kernel's subset rule), and hlyn.run(fn) and
        # hlyn.on() never reach an exec to lose them (407 failed on Docker's
        # stock root, 2026-11-29).
        caps.drop(powered, keep=caps.kept)
    if sys.platform == "linux":
        from .core import seccomp

        # Last: no set-ID file is made, the seal's own opens done (HL-104);
        # openat2 refused to root only where hlyn's code won't run again.
        seccomp.setid(openat2=rooted is not None and execs)
    _sealed = True
    log.seal(plan, back().__name__, level, box, **more)

    return {"policy": plan, "tmp": box, "level": level, "backend": back().__name__, **more}


def _unchanged(plan: Policy) -> None:
    """Refuse if a grant (read, write, exec or tmp) stopped being the path that was checked.

    Grants are stored by real path when the policy is built (`policy.real`),
    which is what `hlyn show` and `hlyn claude`'s table display. Between that
    and the seal a component could be swapped for a link, and the kernel would
    grant wherever the link points. Checked again here, the last step before
    the kernel is told, so what was shown is what is sealed.
    """
    tmp = (plan.tmp,) if isinstance(plan.tmp, str) else ()
    for field in (plan.read, plan.write, plan.exec, tmp):
        for item in field if isinstance(field, tuple) else ():
            if os.path.lexists(item) and os.path.realpath(item) != item:
                raise Invalid(
                    f"{item} now leads somewhere else ({os.path.realpath(item)}) than when the policy was "
                    f"checked, so hlyn won't seal it. Check what changed it, then run again."
                )
            if changed(item):
                raise Invalid(
                    f"{item} is now a different folder than the one the policy checked (it was replaced), "
                    f"so hlyn won't seal it. Check what changed it, then run again."
                )


def run(fn: Callable[[], Any], policy: object = None, *, keep_fds: Sequence[int] = (), **edits: Any) -> Any:
    """Run `fn` in a confined child and return its result.

    For work that needs a tighter boundary than the caller wants to live with
    for the rest of its life: a single tool call, a single untrusted document.
    The parent is untouched.

    One hazard worth knowing about, because this is also the documented way to
    seal from a process that has threads. `fork` copies the calling thread and
    no others, but it copies every lock in whatever state it was in, so a child
    that needs a lock another thread was holding waits forever. The libraries
    are loaded in the parent below for exactly that reason -- `dlopen` in the
    child would take the loader lock, which is the one most likely to be held.

    When `net` names hosts, the child forks once more (DESIGN-host-allowlisting.md
    5.2): the grandchild is sealed and runs `fn`, and the child becomes its
    gate. The proxy is shared by every call with the same hosts, for the life
    of this process, and each call gets its own port on it (5.8).

    Every descriptor above 2 this process holds is put out of use in the
    child (a file outside the grants, a connected unix socket), because
    Landlock and Seatbelt don't check a descriptor that is already open.
    `keep_fds=[9]` leaves those numbers open on purpose.
    """
    from . import fds

    plan = _plan(policy, edits)
    unbuilt(plan)  # in the parent, so the refusal is an exception, not a dead child
    kept = fds.keeps(keep_fds)
    _ready(plan)
    # Before the fork, never after: see the note above.
    back().ready()
    named = plan.hosts()
    watch = not named and watched(plan)
    share = None
    port = 0
    alone = False
    told: int | None = None
    left = -1
    unwritten = 0
    found: list[str] = []
    if watch:
        # Unix sockets before Linux 7.1: the child becomes a gate, as in host
        # mode, with no proxy (`watched`).
        from . import gate

        with _denials(plan) as fd:
            told = os.dup(fd) if fd is not None else None  # the gate's copy
    if named:
        # Imported here, before the fork: the child must not take the
        # import lock another thread might have been holding.
        from . import gate, route

        found = _warn(plan)
        share = route.shared(named, gate=gated())
        with _denials(plan) as fd:
            port = share.lease(fd)
            told = os.dup(fd) if fd is not None and gated() else None  # the gate's copy
    if (named or watch) and sys.platform == "linux":
        # A caller with one thread can have its gate serve in the forked
        # child with no interpreter start (gate.become, `fresh`).
        from .core.landlock import crowd

        alone = len(crowd()) <= 1
        if alone:
            gate.prepare()
    try:
        read, write = os.pipe()
        left, leave = os.pipe()  # what the child's log had no room for (`log.leave`)
        os.set_blocking(leave, False)  # this process reads the result first
        _flush()
        kid = os.fork()
        if kid == 0:  # child
            os.close(read)
            os.close(left)
            log.fresh()
            log.bequeath(leave)
            if share is None:
                def plain() -> None:
                    closed = _neutral(plan)
                    fds.shut((write, leave, *kept, *_gate_fds(), *_usable()), everything=True)
                    _seal(plan, found=_warn(plan), closed=closed)

                if not watch:
                    _own_group()
                    _child(fn, plain, write, plan.log)
                gate.become(lambda: _child(fn, plain, write, plan.log), forward=gate.DUTY, isolate=False,
                            group=gate.DUTY, close=[write, leave], fresh=not alone, log=told)
            pid = share.route.pid

            def sealed() -> None:
                closed = _neutral(plan)
                fds.shut((write, leave, *kept, *_gate_fds(), *_usable()), everything=True)
                _seal(plan, _proxied(port), found=found, proxy=(port, pid), closed=closed)

            # On Linux the sealed child gets its own process group, away from
            # the gate and this caller (5.2), and the gate passes on what is
            # sent to this group (Ctrl-C). Not the terminal: a caller with
            # threads may be reading it. macOS's gate only waits (gate.DUTY).
            gate.become(lambda: _child(fn, sealed, write, plan.log), forward=gate.DUTY, isolate=False,
                        group=gate.DUTY, close=[write, leave], fresh=not alone, log=told)

        os.close(write)
        os.close(leave)
        if told is not None:
            os.close(told)
            told = None
        alone_in_group = sys.platform == "linux" and share is None and not watch  # as `_own_group`
        if alone_in_group:
            with contextlib.suppress(OSError):
                os.setpgid(kid, kid)  # both sides set it, so neither order loses
        try:
            body, over = _collect(read)
            if over:
                _stop(kid, alone_in_group)
                raise Failed(
                    f"the confined child's result went over the {_LIMIT >> 20} MiB size limit, "
                    f"so hlyn stopped it. "
                    f"Write big results to a file the policy grants (--write) and return its name."
                )
            _, status = os.waitpid(kid, 0)
            rows = _left(left)
        except BaseException as stopped:
            # A caller that is interrupted (or fails) ends the run: the child, or its
            # gate, which passes the signal on. Out of the caller's group, the child
            # no longer gets the terminal's Ctrl-C with it, so Ctrl-C is passed on
            # first, as the terminal would have, and the child may finish itself.
            import signal

            if not isinstance(stopped, KeyboardInterrupt):
                order: tuple[int, ...] = (signal.SIGTERM, signal.SIGKILL)
            elif alone_in_group:
                order = (signal.SIGINT, signal.SIGTERM, signal.SIGKILL)
            else:
                # A gate stands between: the terminal's Ctrl-C reached it too, and it
                # passes it on. Give it two seconds before ending the run ourselves.
                order = (0, signal.SIGTERM, signal.SIGKILL)
            with contextlib.suppress(ChildProcessError, ProcessLookupError):
                _stop(kid, alone_in_group, order)
            raise
    finally:
        if share is not None:
            unwritten = share.release(port)
        if told is not None:
            os.close(told)
        if left >= 0:
            os.close(left)

    if isinstance(plan.log, str):
        # This process stayed unconfined: it writes what the child couldn't,
        # and seals what it recorded.
        lost = 0
        try:
            lost = log.settle(plan.log, rows, unwritten, plan.writes())
            log.seal_file(plan.log, plan.writes())
        except (OSError, ValueError) as exc:
            print(f"hlyn: the log {plan.log} could not be sealed: {exc}", file=sys.stderr)
        if lost:
            import warnings

            warnings.warn(f"hlyn: {lost} record{'s were' if lost > 1 else ' was'} not written to the log "
                          f"{plan.log}. Make room there, or name a log on another disk.",
                          log.Unrecorded, stacklevel=2)
    if not body:
        if os.WIFSIGNALED(status):
            hurt = os.WTERMSIG(status)
            raise Failed(
                f"the confined child was killed by signal {hurt}"
                + (" (SIGSYS: it attempted a refused syscall)" if hurt == 31 else "")
            )
        raise Failed(f"the confined child returned nothing (exit {os.WEXITSTATUS(status)})")

    return _decode(body)


def _left(fd: int) -> bytes:
    """What the confined child left on `fd` (`log.leave`), now that it has
    gone. Never waited for: another run's process, forked meanwhile, may hold
    the other end. The child closed its own before any agent code ran."""
    data = b""
    os.set_blocking(fd, False)
    with contextlib.suppress(BlockingIOError):
        while block := os.read(fd, 65536):
            data += block
    return data


def _usable() -> list[int]:
    """The network sockets still open once `_neutral` has run: the ones the
    policy would let this process open anyway (a connection to a listed port,
    or any with `net=True`). They stay, whatever else is dropped."""
    from . import route

    return [item.fd for item in route.sockets()]


def _gate_fds() -> list[int]:  # read at the seal: `gate.become` sets it in the child
    """The descriptor a sealed child hands its seal to the gate over, if
    there is a gate (`gate.hand`): hlyn's own, kept when the rest go."""
    minder = sys.modules.get(__name__.rpartition(".")[0] + ".gate")
    chan = getattr(minder, "_handoff", None)
    return [chan.fileno()] if chan is not None else []


# What a confined child may send back, and how much. The child is the code hlyn
# exists to confine, so what it writes to this pipe is untrusted input: plain
# data only (JSON, which can't carry code), never pickle, and never more than
# `_LIMIT` bytes in the unconfined parent's memory.
_LIMIT = 16 << 20
_DEPTH = 64


def _collect(fd: int) -> tuple[bytes, bool]:
    """Everything the child writes to `fd`, up to `_LIMIT` bytes; the flag says
    it wrote more. Closes `fd`."""
    chunks: list[bytes] = []
    size = 0
    try:
        while True:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                return b"".join(chunks), False
            size += len(chunk)
            if size > _LIMIT:
                return b"", True
            chunks.append(chunk)
    finally:
        os.close(fd)


def _own_group() -> None:
    """In the confined child, when nothing sits between it and its caller: its
    own process group (Linux). Before Linux 7.2 a confined program can send
    SIGIO to a group it shares with the unconfined caller, past Landlock's
    signal scope (`F_SETOWN`); in a group of its own there is nobody else to
    reach. `run` ends the group if the caller is interrupted."""
    if sys.platform == "linux":
        with contextlib.suppress(OSError):
            os.setpgid(0, 0)


def _stop(pid: int, group: bool = False, order: tuple[int, ...] | None = None) -> None:
    """End a child that wrote too much, or whose caller was interrupted, and
    reap it: ask (a gate passes it on to the confined program), then insist.
    `group`: the child leads a process group of its own; end all of it.
    `order`: the signals to try, each given two seconds (0: only wait)."""
    import signal
    import time

    for sig in order or (signal.SIGTERM, signal.SIGKILL):
        with contextlib.suppress(ProcessLookupError):
            try:
                if sig == 0:
                    pass  # only wait: someone else was sent the signal
                elif group:
                    os.killpg(pid, sig)
                else:
                    os.kill(pid, sig)
            except PermissionError:
                os.kill(pid, sig)  # a group already gone (a zombie leader): the child alone
        end = time.monotonic() + 2
        while time.monotonic() < end:
            if os.waitpid(pid, os.WNOHANG)[0]:
                return
            time.sleep(0.01)
    os.waitpid(pid, 0)


def _plain(value: object, depth: int = 0) -> None:
    """Raise TypeError unless `value` is plain data: None, bool, int, finite
    float, str, list or tuple of those (a tuple comes back as a list), or a
    dict with str keys."""
    if depth > _DEPTH:
        raise TypeError("nested too deeply")
    if value is None or isinstance(value, (bool, int, str)):
        return
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise TypeError("a float that is NaN or infinite")
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _plain(item, depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"a dict key of type {type(key).__name__}, not str")
            _plain(item, depth + 1)
        return
    raise TypeError(f"a {type(value).__name__}")


def _exceptions() -> dict[str, type[BaseException]]:
    """The exception classes a child's failure may come back as, by name: the
    built-in ones and hlyn's own. Nothing else is ever built from the child's
    words."""
    import builtins

    from . import error

    table: dict[str, type[BaseException]] = {
        name: cls for name, cls in vars(builtins).items()
        if isinstance(cls, type) and issubclass(cls, Exception)
    }
    table.update({name: getattr(error, name) for name in error.__all__})
    return table


def _encode(out: tuple[str, Any]) -> bytes:
    kind, value = out
    if kind == "ok":
        _plain(value)
        return json.dumps({"ok": value}, allow_nan=False).encode()
    code = getattr(value, "errno", None)
    text = str(value)
    if isinstance(value, OSError) and type(code) is int and isinstance(value.strerror, str):
        text = value.strerror + (f": {value.filename!r}" if value.filename is not None else "")
    return json.dumps({
        "no": {"type": type(value).__name__, "message": text[:4096],
               "errno": code if type(code) is int else None},
    }).encode()


def _decode(body: bytes) -> Any:
    """The child's result, or its exception raised. `body` is untrusted: it is
    parsed as JSON and checked, and an exception is rebuilt only from a name in
    a fixed table and one string."""
    try:
        got = json.loads(body.decode("utf-8"), parse_constant=_nonfinite)
    except (ValueError, RecursionError):
        got = None
    if not isinstance(got, dict) or len(got) != 1:
        raise Failed("the confined child sent back something that is not a result, so hlyn dropped it")
    if "ok" in got:
        return got["ok"]
    info = got.get("no")
    if not (isinstance(info, dict) and isinstance(info.get("type"), str)
            and isinstance(info.get("message"), str)):
        raise Failed("the confined child sent back something that is not a result, so hlyn dropped it")
    cls = _exceptions().get(info["type"])
    if cls is None:
        raise Failed(f"{info['type']}: {info['message']}")
    code = info.get("errno")
    try:
        if issubclass(cls, OSError) and type(code) is int:
            raise cls(code, info["message"])
        raise cls(info["message"])
    except TypeError:  # a class that takes more than one message
        raise Failed(f"{info['type']}: {info['message']}") from None


def _nonfinite(name: str) -> float:
    raise ValueError(name)


def _flush() -> None:
    """Write out what Python holds for stdout and stderr, as `multiprocessing`
    does around a fork. Before a fork, so the child can't write the parent's
    pending output a second time; before `os._exit` or an exec, which skip the
    interpreter's own flush, so nothing printed into a pipe is lost."""
    for stream in (sys.stdout, sys.stderr):
        if stream is not None:
            with contextlib.suppress(Exception):  # closed, or replaced by something odd
                stream.flush()


def _child(fn: Callable[[], Any], seal: Callable[[], object], write: int,
           where: object = None) -> NoReturn:
    """In the confined child: seal, run `fn`, send back its result or its
    exception, and exit."""
    code = 0
    try:
        seal()
        if isinstance(where, str):
            log.leave(where)  # now: agent code never holds that pipe
        out: tuple[str, Any] = ("ok", fn())
    except BaseException as exc:  # noqa: BLE001 - report it rather than die silently
        out, code = ("no", exc), 1
    try:
        body = _encode(out)
    except (TypeError, ValueError, RecursionError) as bad:
        # A result that is not plain data must not look like a crash, which
        # is what an empty pipe would mean.
        code = 1
        body = _encode(("no", Failed(
            f"the result could not be returned ({bad}). hlyn.run returns None, bool, int, float, "
            f"str, list and dict with str keys."
        )))
    try:
        with os.fdopen(write, "wb") as fh:
            fh.write(body)
    finally:
        _flush()
        os._exit(code)


def spawn(cmd: Sequence[str], policy: object = None, *, keep_fds: Sequence[int] = (), **edits: Any) -> None:
    """Confine this process, then become `cmd`. Does not return.

    Used by the command line wrapper. The program being launched is granted
    execute on itself: asking to run something and forbidding it in the same
    breath is a contradiction, not a policy.

    When `net` names hosts (DESIGN-host-allowlisting.md 5.2), this process
    forks once: the child is sealed and becomes `cmd`, and this process
    becomes its gate -- it passes on every signal it is sent and exits with
    `cmd`'s status, as the container inits `tini` and `dumb-init` do. From
    outside it still "becomes `cmd`": same PID, same signals, same exit
    status. A proxy runs beside it for as long as `cmd` and what it starts.

    Descriptors above 2 that were left open for this process (a file outside
    the grants, a connected unix socket) are closed before `cmd` starts,
    because Landlock and Seatbelt don't check one that is already open.
    `keep_fds=[9]` passes those numbers on on purpose.
    """
    from . import fds

    plan = _plan(policy, edits)
    unbuilt(plan)
    _ready(plan)
    kept = fds.keeps(keep_fds)
    found = _warn(plan)
    if not plan.hosts():
        if not watched(plan):
            _spawn(cmd, plan, found=found, keep=kept)
            return
        # Unix sockets before Linux 7.1: this process becomes the command's
        # gate, as in host mode, with no proxy (`watched`).
        from . import gate

        _prepare(cmd, plan)  # here, so a bad command is an exception
        with _denials(plan) as fd:
            told = os.dup(fd) if fd is not None else None  # the gate's copy
        _flush()
        gate.become(lambda: _spawn(cmd, plan, found=found, keep=kept), forward=True, isolate=True,
                    log=told)

    from . import gate, route

    run, argv, plan = _prepare(cmd, plan)  # in this process, so a bad command is an exception
    with _denials(plan) as fd:
        way = route.start(plan.hosts(), log=fd, inherit=True, gate=gated())
        told = os.dup(fd) if fd is not None and gated() else None  # the gate's copy
    port = _port(way)

    def body() -> None:
        closed = _neutral(plan)
        fds.shut((*kept, way.life, *_usable()))  # the lifetime pipe is hlyn's own (macOS)
        _seal(plan, _proxied(port), found=found, proxy=(port, way.pid), closed=closed)
        _flush()
        if isinstance(plan.log, str):
            log.leave(plan.log)
        os.execv(run, argv)  # noqa: S606 - see _spawn

    _flush()
    gate.become(body, forward=True, isolate=True, close=[way.life], log=told)


def _prepare(cmd: Sequence[str] | str, plan: Policy) -> tuple[str, list[str], Policy]:
    """What `spawn` executes, with what arguments, and the policy widened to
    let it run. Raises `Invalid` for a command that can't be found."""
    if isinstance(cmd, str):
        cmd = [cmd]
    if not cmd:
        raise Invalid("spawn needs a command to run.")

    named = shutil.which(cmd[0])
    if not named:
        raise Invalid(f"{cmd[0]!r} was not found on PATH, so it cannot be run.")
    # Granted by its real path, which is what the kernel checks; run by the
    # path it was found at. The difference matters for a virtualenv: its
    # python is a link, and executing the link's target directly starts the
    # base interpreter without the venv.
    named = os.path.abspath(named)
    where = os.path.realpath(named)

    # A Python other than hlyn's own needs its own files granted, and a
    # launcher (Apple's /usr/bin/python3, pyenv's shims) needs the interpreter
    # it would start. See interpreter.py. The command itself is always granted
    # execute: asking to run it and forbidding it is a contradiction.
    from . import interpreter

    plan, run = interpreter.grants(interpreter.ask(cmd[0], where), plan, where)
    # The same goes for the script a Python command runs: `hlyn run -- python
    # agent.py` asks for agent.py to run, so it may be read. That file only.
    source = interpreter.runs(cmd) if interpreter.python(cmd[0], where) else None
    if source and plan.read is not True:
        plan = plan.with_(read=[*(plan.read or ()), source])
    if run != where:
        return run, [run, *cmd[1:]], plan  # a launcher, followed: see interpreter.py
    line = interpreter.shebang(where)
    if line is not None:
        return _script(plan, list(cmd), named, where, *line)
    return named, list(cmd), plan


def _script(
    plan: Policy, cmd: list[str], named: str, where: str, program: str, args: list[str]
) -> tuple[str, list[str], Policy]:
    """How to run the script `where`, and `plan` widened to let it. The
    kernel would start the interpreter its first line names, which then
    reads the script: asking to run the script asks for both, as a binary's
    execute permission comes with asking to run it. `#!/usr/bin/env NAME` is
    followed to the NAME it starts.

    A Python interpreter is handled as a Python command is (interpreter.py):
    asked where its files are, followed past a launcher (Apple's
    `/usr/bin/python3`, pyenv's shims), and run directly with the script, as
    the kernel would have started it. Anything else is started by the kernel
    from the script, with its interpreter allowed to run.

    Raises `Invalid`, before anything is sealed, when the interpreter the
    line names doesn't exist."""
    from . import interpreter
    from .policy import companion

    typed = cmd[0]
    if not os.path.isfile(program):
        raise Invalid(
            f"can't start {typed}: its first line names {program}, which doesn't exist. Fix that line, "
            f"or name the interpreter yourself: hlyn run -- INTERPRETER {typed}"
        )
    if plan.read is not True:
        plan = plan.with_(read=[*(plan.read or ()), where])
    target, words = program, list(args)
    if os.path.basename(program) == "env":
        command = interpreter.env_command(args)
        found = shutil.which(command[0]) if command else None
        if command and found:
            target, words = os.path.abspath(found), command[1:]
    real = os.path.realpath(target)
    if interpreter.python(target, real):
        plan, run = interpreter.grants(interpreter.ask(target, real), plan, real)
        # By the path the line names, as `_prepare` runs a Python command,
        # unless a launcher was followed: a venv's python is a link, and only
        # through the link does the interpreter know it is in the venv.
        run = run if run != real else target
        options = [word for arg in words for word in arg.split()]
        return run, [run, *options, named, *cmd[1:]], plan
    runs: list[str] = []
    for item in (program, os.path.realpath(program), target, real, companion(real)):
        if item and item not in runs:
            runs.append(item)
    if plan.exec is not True:
        granted = list(plan.exec) if isinstance(plan.exec, tuple) else []
        plan = plan.with_(exec=[*granted, *(item for item in runs if item not in granted)])
    return named, cmd, plan


def _spawn(
    cmd: Sequence[str] | str,
    plan: Policy,
    extra: Extra | None = None,
    tag: str | None = None,
    found: list[str] | None = None,
    proxy: tuple[int, int] | None = None,
    keep: Sequence[int] = (),
    last: Callable[[], object] | None = None,
) -> None:
    """`spawn`, with the same additions as `_seal`. In host mode (`proxy`
    given) the caller has already arranged the gate; this is the child.
    `keep` lists descriptors to pass on (fds.py); the caller adds its own.
    `last` runs after the seal, just before exec: the run's rlimits, which
    sealing itself must not be held to (it opens files)."""
    from . import fds

    run, argv, plan = _prepare(cmd, plan)
    closed = _neutral(plan)
    fds.shut((*keep, *_usable()))
    _seal(plan, extra, tag, found, proxy=proxy, closed=closed, execs=True)
    _flush()
    if isinstance(plan.log, str):
        log.leave(plan.log)
    if last is not None:
        last()
    # No shell, deliberately: the command is executed as given, so nothing in
    # it is ever interpreted as shell syntax.
    os.execv(run, argv)  # noqa: S606
