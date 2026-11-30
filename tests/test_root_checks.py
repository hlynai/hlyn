# SPDX-License-Identifier: Apache-2.0
"""Whether a process is dangerous is the capabilities it holds, not whether
it runs as root. Twice a protection was keyed on root alone: Docker's stock
root kept what a full root lost (HL-104), and an ordinary user holding an
ambient capability kept it under hlyn run (HL-111). So every check of the
effective user against 0 in hlyn says, on its line or the one above, in a
`# root:` comment, why being root is the question there (the kernel keys
that behaviour on uid 0, or the words are for root alone)."""

from __future__ import annotations

import glob
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src", "hlyn")
CHECK = re.compile(r"geteuid\(\)\s*[!=]=\s*0\b"  # os.geteuid() == 0, != 0
                   r"|\b0\s*[!=]=\s*(os\.)?geteuid\(\)"  # 0 == os.geteuid()
                   r"|\bnot\s+(os\.)?geteuid\(\)")  # not os.geteuid()
REASON = re.compile(r"#\s*root:\s*\S")


def unsaid(path: str) -> list[str]:
    """Each root check in `path` with no `# root:` reason on its line or the one above."""
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    return [f"{os.path.relpath(path, SRC)}:{n + 1}: {line.strip()}" for n, line in enumerate(lines)
            if CHECK.search(line) and not REASON.search(line) and not (n and REASON.search(lines[n - 1]))]


def checks(path: str) -> int:
    with open(path, encoding="utf-8") as fh:
        return sum(bool(CHECK.search(line)) for line in fh)


def test_every_root_check_says_why_root_is_the_question():
    files = sorted(glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True))
    found = [hit for path in files for hit in unsaid(path)]
    seen = sum(checks(path) for path in files)
    print(f"{len(files)} modules scanned; {seen} root checks; without a reason: {found}")
    assert len(files) >= 50  # the scan reads the package, so it can't pass by reading nothing
    assert seen >= 6  # the six known checks are found, so the pattern still matches them
    assert not found, ("a check for root: is it the capabilities held that matter (caps.holds, caps.taken)? "
                       "If root itself is the question, say why in a `# root:` comment (HL-111):\n  "
                       + "\n  ".join(found))


def test_the_scan_catches_an_unsaid_root_check(tmp_path):
    """The twin: an unexplained check is found in each spelling; one with a
    reason on its line or the line above isn't, nor a check of another uid."""
    cases = {"if os.geteuid() == 0:\n": 1, "if os.geteuid() != 0:\n": 1, "root = 0 == os.geteuid()\n": 1,
             "if not os.geteuid():\n": 1, "if os.geteuid()==0:\n": 1,
             "if os.geteuid() == 0:  # root: the kernel keys it on uid 0\n": 0,
             "# root: only root's words\nif os.geteuid() == 0:\n": 0,
             "mine = st.st_uid == os.geteuid()\n": 0, "if os.geteuid() == 1000:\n": 0}
    for n, (text, want) in enumerate(cases.items()):
        path = tmp_path / f"m{n}.py"
        path.write_text(text)
        got = unsaid(str(path))
        print(repr(text), got)
        assert len(got) == want
