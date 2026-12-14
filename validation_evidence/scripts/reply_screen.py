"""Count a model's replies in stored study runs and the distinct inputs they answer.

The first design asks that at most 1 in 100 replies to at least 100 distinct prompts is
malformed (NFR-11). No separate screen was run; this script counts the same thing in stored
runs.

An input is the case description sent for one attempt, a `RepairCase v1` object in the run's
evidence archive. Two inputs are the same when they are equal once the time stamp and the
job's name are removed. A reply is malformed when the linter refused it as `not_json` or
`schema_violation`; any other refusal is about the content of a well-formed reply.

    python -m scripts.reply_screen artifacts/study/test/27b_all_features artifacts/study/dev/27b_all_features
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from scripts.analyze_study import Study

MALFORMED = frozenset({"not_json", "schema_violation"})
MIN_INPUTS = 100
VOLATILE = frozenset({"created_at", "job_id"})


def screen(folders: list[Path]) -> dict[str, Any]:
    """Replies, distinct inputs and refusals of the model rows in these run folders."""
    inputs: set[str] = set()
    replies = stored = 0
    refused: Counter[str] = Counter()
    for folder in folders:
        study = Study(folder)
        for row in study.rows:
            if row["arm"] != "c4":
                continue
            replies += int(row["attempts_used"])
            refused.update(study.refusals(row))
            for digest in study.by_job[row["job_id"]]["cas_digests"]:
                data = study.stored(digest)
                obj = json.loads(data) if data is not None else None
                if isinstance(obj, dict) and obj.get("schema") == "RepairCase v1":
                    stored += 1
                    inputs.add(json.dumps(
                        {k: v for k, v in obj.items() if k not in VOLATILE}, sort_keys=True))
    malformed = sum(n for code, n in refused.items() if code in MALFORMED)
    return {
        "replies": replies, "inputs_stored": stored, "distinct_inputs": len(inputs),
        "malformed": malformed, "refused_for_content": sum(refused.values()) - malformed,
        "refusals_by_reason": dict(sorted(refused.items())),
        "meets_the_bar": len(inputs) >= MIN_INPUTS and malformed * 100 <= replies,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folders", nargs="+", type=Path)
    args = parser.parse_args()
    got = screen(args.folders)
    reasons = ", ".join(f"{code} {n}" for code, n in got["refusals_by_reason"].items()) or "none"
    print("runs: " + ", ".join(f"{f.parent.name}/{f.name}" for f in args.folders))
    print(f"replies: {got['replies']}")
    print(f"inputs stored: {got['inputs_stored']}, distinct: {got['distinct_inputs']}")
    print(f"malformed replies: {got['malformed']}")
    print(f"well-formed replies refused for their content: {got['refused_for_content']}")
    print(f"refusals by reason: {reasons}")
    print(f"at least {MIN_INPUTS} distinct inputs and at most 1 in 100 replies malformed: "
          + ("met" if got["meets_the_bar"] else "not met"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
