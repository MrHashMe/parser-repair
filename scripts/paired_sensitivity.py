"""Reanalyze archived paired outcomes under alternative grouping and weighting choices."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
from collections import defaultdict
from pathlib import Path
from statistics import mean
from typing import Any

from parser_repair.core.evaluator import (
    cluster_bootstrap_ci,
    cluster_sign_test,
    mcnemar_exact_test,
    validated_primary_pairs,
)

ROOT = Path(__file__).resolve().parents[1]
Pair = tuple[int, int]


def _counts(pairs: list[Pair]) -> dict[str, int | float | None]:
    """Calculate the four-cell table and the signed gain in percentage points."""
    both = pairs.count((1, 1))
    c4_only = pairs.count((1, 0))
    b1_only = pairs.count((0, 1))
    return {
        "cases": len(pairs),
        "c4_passed": both + c4_only,
        "b1_passed": both + b1_only,
        "both": both,
        "c4_only": c4_only,
        "b1_only": b1_only,
        "neither": pairs.count((0, 0)),
        "gain_pp": round(100 * (c4_only - b1_only) / len(pairs), 6) if pairs else None,
    }


def _grouped(groups: dict[str, list[Pair]], seed: int) -> dict[str, Any]:
    """Reweight each observed group equally and resample entire groups for a sensitivity interval."""
    differences = {
        label: [float(c4 - b1) for c4, b1 in pairs] for label, pairs in groups.items()
    }
    interval = cluster_bootstrap_ci(differences, seed=seed)
    return {
        "group_count": len(groups),
        "groups": {label: _counts(pairs) for label, pairs in sorted(groups.items())},
        "equal_group_weight_gain_pp": round(100 * mean(mean(v) for v in differences.values()), 6),
        "case_weight_gain_percentile_95_interval_pp": (
            [round(100 * interval.ci_lo, 4), round(100 * interval.ci_hi, 4)]
            if len(groups) >= 2 else None
        ),
        "exact_group_sign_test": cluster_sign_test(differences),
    }


def analyze(raw_csv: bytes, *, seed: int = 42) -> dict[str, Any]:
    """Read a complete panel from the same bytes whose digest appears in the result."""
    reader = csv.DictReader(io.StringIO(raw_csv.decode("utf-8-sig"), newline=""))
    headers = reader.fieldnames or []
    if len(set(headers)) != len(headers):
        raise ValueError("Duplicate CSV column")
    rows = list(reader)
    if any(None in row or None in row.values() for row in rows):
        raise ValueError("CSV row width does not match header")
    paired = validated_primary_pairs(rows)
    if not paired:
        raise ValueError("No primary pairs for sensitivity analysis")
    families: dict[str, list[Pair]] = defaultdict(list)
    streams: dict[str, list[Pair]] = defaultdict(list)
    outcomes = []
    for c4_row, b1_row in paired:
        stream = c4_row.get("stream")
        if not stream:
            raise ValueError("Stream labels are required for this comparison")
        outcome = (int(c4_row["passed"]), int(b1_row["passed"]))
        outcomes.append(outcome)
        families[c4_row["family"]].append(outcome)
        streams[stream].append(outcome)
    c4, b1 = zip(*outcomes, strict=True)
    excluded = {
        name: _counts([pair for stream, pairs in streams.items() if stream != name for pair in pairs])
        for name in sorted(streams)
    }
    return {
        "schema": "paired-sensitivity.v1",
        "source_csv_sha256": hashlib.sha256(raw_csv).hexdigest(),
        "population": "Recorded C4 and B1 v1 outcomes on the same cases; ablations excluded.",
        "recorded_adapter_flags": {
            flag: sorted({row[flag] for row in rows}) if flag in headers else None
            for flag in ("llm_is_mock", "es_is_mock", "rsigma_is_mock")
        },
        "outcome": "Automated gate pass",
        "counts": _counts(outcomes),
        "exact_paired_case_test": mcnemar_exact_test(c4, b1),
        "by_family": _grouped(families, seed),
        "by_stream": _grouped(streams, seed),
        "leave_one_stream_out": excluded,
        "bootstrap_seed": seed,
        "bootstrap_replicates": 10000,
        "interpretation": [
            "Gain is C4 minus B1 in percentage points. Counts reconstruct every denominator.",
            "Each retained case has equal weight in the overall and leave-one-stream-out rows.",
            "Equal-group estimates give each observed family or stream one vote irrespective of size.",
            "Percentile intervals resample entire observed groups with replacement. Few groups limit precision.",
            "The paired exact test assumes independent cases. Group sign tests assume independent group signs and omit ties.",
            "These retrospective diagnostics do not establish calibration, an audited gain or an adoption verdict.",
        ],
    }


def main() -> None:
    """Print the report by default, or save a deterministic JSON file."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=ROOT / "artifacts" / "runs_live_gpu.csv")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    report = json.dumps(analyze(args.input.read_bytes()), indent=2, allow_nan=False) + "\n"
    if args.out:
        args.out.write_bytes(report.encode("utf-8"))
    else:
        print(report, end="")


if __name__ == "__main__":
    main()
