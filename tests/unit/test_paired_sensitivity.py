"""Preserve one case per arm and test the denominator and clustering calculations."""

import json
from pathlib import Path

import pytest

from parser_repair.core.evaluator import (
    _aggregate_paired_stats,
    _load_benchmark_cases,
    mcnemar_exact_test,
    validated_primary_pairs,
)
from scripts.paired_sensitivity import analyze

ROOT = Path(__file__).resolve().parents[2]


def _rows() -> list[dict]:
    return [
        {"case_id": case, "family": "common", "stream": stream, "arm": arm, "passed": value}
        for case, stream, outcomes in [("a", "asa", (1, "0")), ("b", "pan", (False, 1.0))]
        for arm, value in zip(("c4", "b1_v1"), outcomes, strict=True)
    ]


def test_accepts_unordered_complete_primary_rows_and_legacy_rows_without_stream() -> None:
    rows = _rows()
    for row in rows:
        del row["stream"]
    pairs = validated_primary_pairs(rows[::-1])
    assert [left["case_id"] for left, right in pairs] == ["a", "b"]
    c4, b1, gain, _, _, count, test, _ = _aggregate_paired_stats(rows, seed=42)
    assert (c4.point, b1.point, gain.point, count) == (0.5, 0.5, 0, 2)
    assert test == {"b_c4_only": 1, "c_b1_only": 1, "p_value": 1.0}


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("duplicate", "Duplicate"),
        ("omit", "Incomplete"),
        ("extra_ablation", "Incomplete"),
        ("missing_ablation", "Incomplete"),
        ("family", "disagree"),
        ("stream", "disagree"),
        ("absent_stream", "disagree"),
        ("missing_family", "requires a family"),
    ],
)
def test_rejects_malformed_panel_at_aggregation(change: str, reason: str) -> None:
    rows = _rows()
    arms = None
    if change == "duplicate":
        rows.append(rows[0].copy())
    elif change == "omit":
        rows.pop()
    elif change == "extra_ablation":
        rows.append({**rows[0], "arm": "c4_no_c3"})
    elif change == "missing_ablation":
        arms = ["c4", "b1_v1", "c4_no_retry"]
    elif change == "absent_stream":
        del rows[1]["stream"]
    elif change == "missing_family":
        del rows[1]["family"]
    else:
        rows[1][change] = "other"
    with pytest.raises(ValueError, match=reason):
        _aggregate_paired_stats(rows, seed=42, arms=arms)


@pytest.mark.parametrize("value", [2, -1, None, "", "False", 0.5, float("nan"), float("inf")])
def test_rejects_nonbinary_values_at_aggregation_and_public_test(value: object) -> None:
    rows = _rows()
    rows[1]["passed"] = value
    with pytest.raises(ValueError, match="binary"):
        _aggregate_paired_stats(rows, seed=42)
    with pytest.raises(ValueError, match="binary"):
        mcnemar_exact_test([1], [value])


def test_missing_manifest_case_cannot_fall_back_to_remaining_files(tmp_path: Path) -> None:
    manifest = {"total_cases": 1, "cases": [{"file": "absent.json"}]}
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="missing"):
        _load_benchmark_cases(tmp_path, seed=42)
    manifest["total_cases"] = 2
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="count"):
        _load_benchmark_cases(tmp_path, seed=42)


def test_macro_and_leave_one_out_use_the_correct_denominators() -> None:
    raw = b"""case_id,stream,family,arm,passed
a,x,i,c4,1
a,x,i,b1_v1,0
b,x,i,c4,1
b,x,i,b1_v1,0
c,y,j,c4,0
c,y,j,b1_v1,1
"""
    result = analyze(raw)
    assert result["counts"]["gain_pp"] == pytest.approx(100 / 3)
    assert result["by_stream"]["equal_group_weight_gain_pp"] == 0
    assert result["by_stream"]["exact_group_sign_test"]["p_value"] == 1
    assert result["leave_one_stream_out"]["x"]["cases"] == 1
    assert result["leave_one_stream_out"]["x"]["gain_pp"] == -100
    assert result["leave_one_stream_out"]["y"]["cases"] == 2
    assert result["leave_one_stream_out"]["y"]["gain_pp"] == 100
    assert result["recorded_adapter_flags"]["es_is_mock"] is None
    single_stream = analyze(raw.split(b"c,y,j")[0])
    assert single_stream["by_stream"]["case_weight_gain_percentile_95_interval_pp"] is None
    assert single_stream["leave_one_stream_out"]["x"]["gain_pp"] is None


def test_archived_result_recomputes_from_the_distributed_csv() -> None:
    observed = analyze((ROOT / "artifacts" / "runs_live_gpu.csv").read_bytes())
    archived = json.loads((ROOT / "artifacts" / "paired_sensitivity.json").read_bytes())
    assert observed == archived
    assert observed["counts"]["cases"] == 32
    assert observed["counts"]["c4_passed"] == 7
    assert observed["counts"]["b1_passed"] == 16
    assert observed["by_stream"]["group_count"] == 5
    assert observed["by_family"]["group_count"] == 14
    assert observed["by_stream"]["exact_group_sign_test"]["p_value"] == 0.5
    assert all(entry["gain_pp"] < 0 for entry in observed["leave_one_stream_out"].values())
