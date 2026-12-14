"""Compare two study folders row by row: the same outcome, or the rows that differ.

    python -m scripts.compare_runs artifacts/study/test/baseline_reference_unsafe \
        artifacts/study/mac/baseline_reference_unsafe

The baseline, the reference repairs and the unsafe repairs involve no model, so two hosts
must agree on every row; the command exits 1 if they do not. Model rows may differ between
GPU back ends, and the differing cases are listed so they can be reported.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

Key = tuple[str, str, str]


def outcomes(folder: Path) -> dict[Key, tuple[str, str | None]]:
    """(arm, case, unsafe class) -> (outcome, reason) for every row of one study."""
    found = {}
    for line in (folder / "rows.jsonl").read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        found[(row["arm"], row["slug"], row.get("unsafe_class") or "")] = (
            row["outcome"], row.get("reason_code"))
    return found


def compare(first: Path, second: Path) -> tuple[int, list[str]]:
    """How many rows agree, and one line per row that differs or exists on one side only.

    Only the methods both runs contain are compared: a repeat made without the controls is
    compared with the scored run on the model rows alone.
    """
    a, b = outcomes(first), outcomes(second)
    shared = {key[0] for key in a} & {key[0] for key in b}
    keys = {key for key in a.keys() | b.keys() if key[0] in shared}
    differing = sorted(key for key in keys if a.get(key) != b.get(key))
    lines = [f"{' '.join(part for part in key if part)}: {a.get(key)} vs {b.get(key)}"
             for key in differing]
    return len(keys) - len(differing), lines


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    agree, differing = compare(Path(sys.argv[1]), Path(sys.argv[2]))
    print(f"{agree} rows agree, {len(differing)} differ (methods present in both runs)")
    print("\n".join(differing))
    return 1 if differing else 0


if __name__ == "__main__":
    raise SystemExit(main())
