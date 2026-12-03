# SPDX-License-Identifier: Apache-2.0
"""What CI's plants run covered, from every job's summary (tools/plant.py --summary).

    python3 tools/plantcover.py SUMMARY.json ...

One row per plant: its verdict on each bed. Then the plants no bed here ran
(`elsewhere` on every one): those are checked only on the beds their
plants file names (tools/sdtest.sh, root, a quiet machine), by hand, and
are listed so the gap is seen, not assumed covered. Exit 1 if any plant was
missed, broken or refused on any bed, or a summary can't be read.
"""

from __future__ import annotations

import json
import sys

MARK = {"passes": "ok", "caught": "ok", "missed": "MISSED", "broken": "BROKEN", "refused": "REFUSED",
        "elsewhere": "-"}


def main(paths: list[str]) -> int:
    seen: dict[tuple[str, str], dict[str, str]] = {}
    beds: list[str] = []
    bad = 0
    for path in paths:
        try:
            with open(path) as fh:
                got = json.load(fh)
        except (OSError, ValueError) as exc:
            print(f"BROKEN   {path}: {exc}")
            bad += 1
            continue
        where = f"{got['system']}[{','.join(got['bed'])}]"
        if where not in beds:
            beds.append(where)
        for result in got["results"]:
            if result["name"] == "no plant":
                continue
            seen.setdefault((got["file"], result["name"]), {})[where] = result["verdict"]
            bad += result["verdict"] in ("missed", "broken", "refused")
    print("  ".join(beds))
    for (file, name), verdicts in sorted(seen.items()):
        print(f"{'  '.join(f'{MARK[verdicts[b]]:7}' if b in verdicts else '       ' for b in beds)}  "
              f"{file}: {name}")
    nowhere = [key for key, verdicts in sorted(seen.items()) if set(verdicts.values()) == {"elsewhere"}]
    caught = sum(1 for verdicts in seen.values() if "caught" in verdicts.values())
    print(f"\n{caught} of {len(seen)} plants caught on a bed here; {len(nowhere)} run on none of them:")
    for file, name in nowhere:
        print(f"  -  {file}: {name}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
