# SPDX-License-Identifier: Apache-2.0
"""Linux: the run's own cgroup, through the user's systemd (HL-17.25; tier C,
DESIGN-resource-limits.md §4b).

A cgroup is the only place Linux caps a whole run's memory and processes and
ends all of it at once. An ordinary user may not make one; systemd makes one
for them: `systemd-run --user --scope -p Delegate=yes CMD` starts CMD in a
new scope (a group of its own) and gives the user that group to divide. hlyn
runs `systemd-run` rather than speaking D-Bus itself (it is the same call,
battle-tested, 13 ms measured) and checks what it got, as runc and crun do,
before relying on it:
- a user manager is there: `$XDG_RUNTIME_DIR/systemd/private` is a socket
  (runc looks for `$XDG_RUNTIME_DIR/bus`, a different socket that proves less);
- inside, `/proc/self/cgroup` names a scope (cgroup v2), the scope's folder is
  this user's (delegated), and `cgroup.controllers` lists what was really
  delegated (crun re-reads it rather than trusting the request).
Where any of this fails, the reason is said and hlyn falls back to the next
tier (the run's namespaces, or a subreaper: `tree.py`).
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Callable, Mapping

ROOT = "/sys/fs/cgroup"
WANTED = ("memory", "pids")  # what the run's limits need of a delegated group
WAIT = 15  # seconds `systemd-run` may take to answer (13 ms measured)


def manager(env: Mapping[str, str] = os.environ,
            which: Callable[[str], str | None] = shutil.which) -> str | None:
    """Why the user's systemd can't make a scope here, or None when it can
    be asked: `systemd-run` is installed and a user manager listens."""
    if sys.platform != "linux":
        return "cgroups are Linux's"
    if which("systemd-run") is None:
        return "systemd-run is not installed"
    runtime = env.get("XDG_RUNTIME_DIR")
    if not runtime:
        return "no user session: $XDG_RUNTIME_DIR is not set"
    private = os.path.join(runtime, "systemd", "private")
    try:
        if stat.S_ISSOCK(os.stat(private).st_mode):
            return None
    except OSError:
        pass
    return f"no user manager: {private} is not there (systemd --user is not running for this user)"


def wrap(argv: list[str]) -> list[str]:
    """`argv` started in a new delegated scope of its own."""
    return ["systemd-run", "--user", "--scope", "--quiet", "--property=Delegate=yes", "--", *argv]


def here(proc: str = "/proc/self/cgroup", root: str = ROOT) -> dict[str, object]:
    """This process's group, as `wrap` should have made it: `{"ok": True,
    "path", "controllers"}` when it is a scope delegated to this user, else
    `{"ok": False, "why"}`."""
    try:
        with open(proc, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        return {"ok": False, "why": f"can't read {proc}: {exc.strerror}"}
    path = next((line[3:] for line in lines if line.startswith("0::")), None)
    if path is None:
        return {"ok": False, "why": "this machine's cgroups are not version 2, which hlyn needs"}
    if not path.endswith(".scope"):
        return {"ok": False, "why": f"not in a scope of its own: {path}"}
    folder = root + path
    try:
        owner = os.stat(folder).st_uid
        with open(os.path.join(folder, "cgroup.controllers"), encoding="utf-8") as fh:
            controllers = fh.read().split()
    except OSError as exc:
        return {"ok": False, "why": f"can't read the scope {folder}: {exc.strerror}"}
    if owner != os.getuid() or not os.access(folder, os.W_OK):
        return {"ok": False, "why": f"the scope {path} was not delegated to this user"}
    return {"ok": True, "path": path, "controllers": controllers}


def probe(tried: bool = True) -> dict[str, object]:
    """For `hlyn probe`: whether runs can have a cgroup of their own here
    (`cgroup`), why not (`cgroup_why`), and what it can limit
    (`cgroup_controllers`). `tried` asks systemd for a scope and checks it
    from inside; otherwise only the user manager is looked for."""
    why = manager()
    if why is not None:
        return {"cgroup": False, "cgroup_why": why}
    if not tried:
        return {"cgroup": True, "cgroup_why": "a user manager is there; not tried (--quick)"}
    src = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code = f"import sys; sys.path.insert(0, {src!r}); from hlyn import cgroup; cgroup.main()"
    try:
        done = subprocess.run(  # noqa: S603 - fixed programs: systemd-run, this Python, hlyn's own code
            wrap([sys.executable, "-I", "-c", code]), capture_output=True, text=True,
            timeout=WAIT, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"cgroup": False, "cgroup_why": f"systemd-run did not answer: {exc}"}
    try:
        got = json.loads(done.stdout)
    except ValueError:
        said = done.stderr.strip().splitlines()
        return {"cgroup": False, "cgroup_why": f"systemd-run could not make a scope: "
                                               f"{said[-1] if said else f'exit {done.returncode}'}"}
    if not got.get("ok"):
        return {"cgroup": False, "cgroup_why": str(got.get("why"))}
    controllers = [str(name) for name in got.get("controllers", [])]
    missing = [name for name in WANTED if name not in controllers]
    out: dict[str, object] = {"cgroup": not missing, "cgroup_controllers": controllers}
    if missing:
        out["cgroup_why"] = f"the scope was delegated without {', '.join(missing)}"
    return out


def main() -> None:
    """Inside a scope `wrap` made: what `here` sees, as JSON (for `probe`)."""
    print(json.dumps(here()))
