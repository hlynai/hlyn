# SPDX-License-Identifier: Apache-2.0
"""Shared machinery for tests that actually apply confinement.

Confinement is one-way, so nothing may be applied in the test process itself:
a single `load()` would confine the whole run, and a KILL action would take
pytest down with it. Every such test therefore runs in a fresh interpreter and
is judged by how that interpreter died.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import textwrap

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")

SYS = 31  # SIGSYS, raised when seccomp kills a process for a refused syscall

# `landlock.load` raises exactly these two messages when the running kernel's
# own ABI is below what it asked for -- never for a genuine escape, since an
# escape means the seal *succeeded* and something got past it. Matched on the
# message body alone, not a traceback prefix: a bare `python -c` body raises it
# as `hlyn.error.Failed: <message>`, while `hlyn run`/`hlyn.on()` through the
# CLI catch it and print a plain `hlyn: <message>` sentence instead. Both need
# to be recognised, from every test file that spawns either shape of process.
#
# Found on real hardware below hlyn's floor (ABI 4): every confinement test
# failed with a message like "the home directory was readable", which was a
# lie -- the read was never attempted, because sealing itself was refused
# first. A test that cannot tell "this kernel cannot be tested" from "the
# boundary broke" is not trustworthy on exactly the machines most likely to
# hit the first case.
TOO_OLD = re.compile(
    r"(?:the kernel enforced only part of this policy|"
    r"this kernel applied no Landlock restrictions at all)[^\n]*"
)


def skip_if_too_old(done: subprocess.CompletedProcess) -> None:
    """Skip, rather than fail, when `done` shows this kernel refused to seal
    at all -- see `TOO_OLD`. Every helper that runs hlyn in a subprocess
    calls this before handing `done` to the test's own assertions."""
    found = TOO_OLD.search(done.stderr)
    if found:
        pytest.skip(f"this kernel cannot fully seal (see `hlyn probe`): {found.group()}")


def enforces() -> bool:
    """True if this exact machine can apply a full seal right now.

    The same fact `hlyn probe` reports, read straight from the real backend
    rather than reimplemented, so it can never quietly drift out of step with
    the thing it is meant to describe. A real backend being *present* is not
    the same question: on Linux, ABI 1-5 has genuine Landlock and still
    refuses every seal, since `landlock.load` always asks for ABI 6's signal
    and abstract-socket scoping. Tests that assert hlyn *succeeds* -- as
    opposed to tests of the refusal path itself -- gate on this, not merely on
    the platform, because every environment this suite had ever run on before
    happened to clear the floor, which hid the difference until real hardware
    below it did not.
    """
    if sys.platform not in ("linux", "darwin"):
        return feature("seal", "not Linux or macOS")
    from hlyn.jail import back

    return feature("seal", None if back().probe().get("enforce") else "hlyn probe says it can't seal")


# What this test bed has, as it says (HLYN_BED_HAS, comma-separated: seal,
# cgroup, nproc, namespaces; and quiet: nothing else loads it, so timed
# bounds hold, which no shared CI runner can say). Where a bed says it has a
# feature, hlyn finding it missing fails the run instead of skipping its
# tests: a change that broke hlyn's own finding of it would otherwise pass as
# tests skipped (HL-17.52: nproc's mutants that broke `nproc.possible()`
# "survived" by skipping every test of the namespace count). Unset (a
# developer's machine), tests skip.
BED = frozenset(word for word in os.environ.get("HLYN_BED_HAS", "").split(",") if word)
FEATURES = frozenset({"seal", "cgroup", "nproc", "namespaces", "quiet"})
if not BED <= FEATURES:
    raise RuntimeError(f"HLYN_BED_HAS names {sorted(BED - FEATURES)}: the features are {sorted(FEATURES)}")


def has_cap(bit: int, field: str = "CapEff") -> bool:
    """Linux: whether this process holds capability `bit` in `field` (CapEff,
    CapBnd) of /proc/self/status. Docker's stock root lacks CAP_SYS_ADMIN (21)
    and CAP_SYS_RESOURCE (24); its privileged root has both."""
    try:
        with open("/proc/self/status", encoding="ascii") as fh:
            for line in fh:
                if line.startswith(field + ":"):
                    return bool(int(line.split()[1], 16) >> bit & 1)
    except OSError:
        pass
    return False


def nested_refused_as_root(said: str) -> bool:
    """A seal inside a confined run, as root: refused (seccomp.setid refuses
    openat2 to a root run, which a nested seal opens its grants with) and
    said what to do. True when this is that case and the refusal was right;
    an ordinary user's nested seal goes on to be checked (HL-104, HL-105)."""
    if os.geteuid() != 0:
        return False
    assert "inner: SEALED" not in said
    assert "run the outer hlyn as an ordinary user" in said
    return True


def outer_seccomp() -> bool:
    """Linux: whether a seccomp filter already holds this process (Docker's
    stock profile: Seccomp 2), which may answer calls the kernel has."""
    try:
        with open("/proc/self/status", encoding="ascii") as fh:
            return any(line.split() == ["Seccomp:", "2"] for line in fh)
    except OSError:
        return False


def feature(name: str, why: str | None) -> bool:
    """Whether a feature the tests need is here (`why` None), else why not.
    On a bed that says it has `name`, its absence fails the run."""
    if why is not None and name in BED:
        pytest.fail(f"this test bed has {name} (HLYN_BED_HAS), and hlyn finds it missing: {why}",
                    pytrace=False)
    return why is None


def cgroup_ok() -> bool:
    """The run's own cgroup can be had here (the user's systemd)."""
    from hlyn import cgroup

    return feature("cgroup", cgroup.manager())


def nproc_ok() -> bool:
    """--processes can be counted in a user namespace of the run's own here."""
    from hlyn import nproc

    return feature("nproc", nproc.possible())


def namespaces_ok() -> bool:
    """The run can have pid, user and mount namespaces of its own here."""
    from hlyn import procns

    return feature("namespaces", None if procns.possible() else "procns.possible() says no")


def jail(
    body: str,
    policy: str = "Policy()",
    before: str = "",
    seal: str = "seccomp.load",
) -> subprocess.CompletedProcess:
    """Run `body` in a new interpreter, confined by `policy`.

    `before` runs while still unconfined, which is where a test resolves
    syscall numbers or stages files it will later try to reach.
    """
    src = "\n".join(
        [
            "import sys",
            f"sys.path.insert(0, {SRC!r})",
            "from hlyn.policy import Policy",
            "from hlyn.core import landlock, seccomp",
            "from hlyn.core import landlock" if sys.platform == "linux" else "",
            "from hlyn.core import mac" if sys.platform == "darwin" else "",
            textwrap.dedent(before),
            f"{seal}({policy})",
            textwrap.dedent(body),
        ]
    )
    done = subprocess.run(
        [sys.executable, "-c", src],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    # A test whose body never compiled proves nothing, but it exits non-zero
    # and so reads exactly like a successfully blocked escape. Fail loudly
    # instead of letting a broken test masquerade as a passing one.
    for fault in ("SyntaxError", "IndentationError", "ModuleNotFoundError", "NameError"):
        if fault in done.stderr:
            raise AssertionError(f"the test body is broken, not the environment:\n{done.stderr}")
    skip_if_too_old(done)
    return done


def boot(code: str) -> subprocess.CompletedProcess:
    """Run `code` in a new interpreter that can import the package.

    Nothing is confined up front, so the code under test decides when and how
    to seal itself. Used for the public entry points, which do their own
    policy resolution.
    """
    src = "\n".join(["import sys", f"sys.path.insert(0, {SRC!r})", textwrap.dedent(code)])
    done = subprocess.run(
        [sys.executable, "-c", src],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    for fault in ("SyntaxError", "IndentationError", "ModuleNotFoundError", "NameError"):
        if fault in done.stderr:
            raise AssertionError(f"the test body is broken, not the environment:\n{done.stderr}")
    skip_if_too_old(done)
    return done


def killed(done: subprocess.CompletedProcess) -> bool:
    """True if the kernel killed the process for attempting a refused syscall."""
    return done.returncode == -SYS
