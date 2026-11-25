# SPDX-License-Identifier: Apache-2.0
"""Runtime containment layer for AI agents.

Confinement is applied by the kernel, is scoped to the calling process, and
cannot be lifted once set. There is deliberately no way to turn it off.
"""

from __future__ import annotations

from .error import Error, Failed, Invalid, Sealed, Unsupported
from .fds import Inherited
from .helpers import helper
from .hosts import Reach
from .jail import on, probe, run, sealed, spawn
from .later import Runs
from .log import Unrecorded
from .policy import SAFE, Policy, preset, presets, register, runtime
from .secret import Exposed, Partial, exposed
from .spec import load

__version__ = "0.4.3"

__all__ = [
    "SAFE",
    "Error",
    "Exposed",
    "Failed",
    "Inherited",
    "Invalid",
    "Partial",
    "Policy",
    "Reach",
    "Runs",
    "Sealed",
    "Unrecorded",
    "Unsupported",
    "__version__",
    "exposed",
    "helper",
    "load",
    "on",
    "preset",
    "presets",
    "probe",
    "register",
    "run",
    "runtime",
    "sealed",
    "spawn",
]
