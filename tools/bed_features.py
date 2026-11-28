# SPDX-License-Identifier: Apache-2.0
"""Codemod (2026-11-28, HL-17.52): tests that skip on hlyn's own finding of a
feature ask conftest's helpers instead, which fail the run on a bed that says
it has the feature (HLYN_BED_HAS). Rewrites the conditions, adds the imports;
leaves the tests of the finding itself, reasons and prints alone. Prints each
change.

    python3 tools/bed_features.py tests/test_*.py
"""

from __future__ import annotations

import re
import sys

SWAPS = [
    (r"cgroup\.manager\(\) is not None", "not cgroup_ok()", "cgroup_ok"),
    (r"cgroup\.manager\(\) is None", "cgroup_ok()", "cgroup_ok"),
    (r"nproc\.possible\(\) is not None", "not nproc_ok()", "nproc_ok"),
    (r"nproc\.possible\(\) is None", "nproc_ok()", "nproc_ok"),
    (r"not procns\.possible\(\)", "not namespaces_ok()", "namespaces_ok"),
    (r"(?<=if )procns\.possible\(\)(?=:)", "namespaces_ok()", "namespaces_ok"),
]


def main(paths: list[str]) -> int:
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        needed: set[str] = set()
        lines = text.split("\n")
        for number, line in enumerate(lines):
            if line.lstrip().startswith(("print(", "assert ")) or "reason=" in line:
                continue
            new = line
            for pattern, swap, name in SWAPS:
                new, count = re.subn(pattern, swap, new)
                if count:
                    needed.add(name)
            if new != line:
                print(f"{path}:{number + 1}: {line.strip()}\n{' ' * (len(path) + 4)}-> {new.strip()}")
                lines[number] = new
        if not needed:
            continue
        text = "\n".join(lines)
        found = re.search(r"^from conftest import (.+)$", text, re.MULTILINE)
        if found:
            names = sorted({*(n.strip() for n in found.group(1).split(",")), *needed})
            text = text[:found.start(1)] + ", ".join(names) + text[found.end(1):]
        else:
            line = f"from conftest import {', '.join(sorted(needed))}\n"
            text = re.sub(r"^(import pytest\n)", lambda m, line=line: m.group(1) + line, text, count=1,
                          flags=re.MULTILINE)
        print(f"{path}: imports {sorted(needed)}")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
