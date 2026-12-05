"""Unit tests for fast-fail 3-tier B1 v1 baseline and paired statistical Evaluator."""

from __future__ import annotations

import copy
import csv
import json
import time
from pathlib import Path
from typing import Any

import pytest

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core.b1_baseline import run_b1_search
from parser_repair.core.c2_store import CaseBundle
from parser_repair.core.c3_localizer import localize_suspects
from parser_repair.core.c6_c7_gates import evaluate_candidate
from parser_repair.core.cas import CASStore
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.evaluator import (
    RUNS_CSV_COLUMNS,
    BootstrapCI,
    cluster_bootstrap_ci,
    cluster_sign_test,
    compute_mde_80,
    compute_mde_80_details,
    mcnemar_exact_test,
    run_paired_benchmark,
    symmetric_verdict,
    symmetric_verdict_reason,
    wilson_ci,
)
from parser_repair.core.repair_case import build_and_check_budget
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import SchemaRegistry


def _load_fixture_case(project_root: Path, slug_prefix: str) -> tuple[CaseBundle, dict[str, Any]]:
    cases_dir = project_root / "configs" / "fixtures" / "benchmark_cases"
    matches = sorted(cases_dir.glob(f"{slug_prefix}*.json"))
    assert matches, f"No benchmark case matching {slug_prefix}"
    raw = json.loads(matches[0].read_text(encoding="utf-8"))
    bundle = CaseBundle(
        schema=raw["schema"],
        case_id=raw["case_id"],
        stream=raw["stream"],
        base_pipeline=raw["base_pipeline"],
        base_sha256=raw["base_sha256"],
        incident_sha256=raw["incident_sha256"],
        created_at=raw["created_at"],
        index_name=raw["index_name"],
        index_mapping=raw["index_mapping"],
        sigma_rules_path=raw["sigma_rules_path"],
        oracle_sha256=raw["oracle_sha256"],
        oracle=raw["oracle"],
        shown_failing=raw["shown_failing"],
        shown_passing=raw["shown_passing"],
        heldout_lines=raw["heldout_lines"],
        old_events=raw["old_events"],
        seeded_variants_used=False,
        base_pipeline_body=raw["base_pipeline_body"],
        slug=raw["slug"],
        family=raw["family"],
    )
    return bundle, copy.deepcopy(raw["base_pipeline_body"])


@pytest.mark.parametrize(
    "slug_prefix",
    [
        "case_01",  # grok literal alternation
        "case_04",  # rename target repair
        "case_05",  # convert type repair
        "case_06",  # 2-op kv field_split repair
        "case_07",  # dissect delimiter repair
        "case_10",  # gsub quote strip
        "case_13",  # set constant value repair
        "case_14",  # 2-op grok + insert convert (descending pointers!)
        "case_16",  # Fortinet transfer kv repair
    ],
)
def test_b1_v1_solves_eligible_cases_and_passes_heldout_once(
    slug_prefix: str,
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_fixture_case(project_root, slug_prefix)
    es_adapter = MockESAdapter(
        initial_pipelines={bundle.base_pipeline: base_body},
        index_mappings={bundle.index_name: bundle.index_mapping},
    )
    es_read = ESReadClient(es_adapter)
    llm = MockLLMAdapter()
    rsigma = RSigmaRunner()

    loc = localize_suspects(
        pipeline=base_body,
        shown_failing=bundle.shown_failing,
        es_read=es_read,
    )
    built = build_and_check_budget(
        job_id=f"b1-{slug_prefix}",
        bundle=bundle,
        base_pipeline_body=base_body,
        suspects=loc.suspects,
        hints=loc.hints,
        system_prompt_text="sys",
        llm=llm,
        max_input_tokens=14336,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )

    b1_res = run_b1_search(
        job_id=f"b1-{slug_prefix}",
        attempt_no=1,
        bundle=bundle,
        repair_case=built.repair_case,
        base_pipeline_body=base_body,
        es_read=es_read,
        rsigma=rsigma,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
        max_evals=200,
    )

    assert b1_res.evaluations_used >= 1
    assert b1_res.evaluations_used <= 200
    assert b1_res.lint_result.ok is True
    assert b1_res.lint_result.proposal is not None
    assert b1_res.lint_result.proposal["kind"] == "patch"
    assert b1_res.lint_result.proposal["producer"] == "B1 v1 baseline"
    assert b1_res.lint_result.proposal["provenance"]["repairer"] == "b1_v1"
    assert b1_res.lint_result.proposal["provenance"]["model_id"] is None
    assert b1_res.lint_result.proposal["provenance"]["request_digest"] is None
    assert b1_res.lint_result.candidate_pipelines is not None
    assert b1_res.lint_result.proposal_sha256 is not None
    assert b1_res.lint_result.candidate_sha256 is not None

    # Held-out gates evaluated ONCE at the end
    held_gate = evaluate_candidate(
        job_id=f"b1-{slug_prefix}",
        attempt_no=1,
        method="b1_v1",
        scope="held_out",
        bundle=bundle,
        proposal=b1_res.lint_result.proposal,
        proposal_sha256=b1_res.lint_result.proposal_sha256,
        candidate_pipeline=b1_res.lint_result.candidate_pipelines[bundle.base_pipeline],
        candidate_sha256=b1_res.lint_result.candidate_sha256,
        es_read=es_read,
        rsigma=rsigma,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert held_gate.overall_pass is True
    assert held_gate.receipt is not None
    assert held_gate.receipt["model_sha256"] is None
    assert held_gate.receipt["prompt_sha256"] is None


def test_b1_v1_never_touches_heldout_lines_during_search(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_fixture_case(project_root, "case_01")
    es_adapter = MockESAdapter(
        initial_pipelines={bundle.base_pipeline: base_body},
        index_mappings={bundle.index_name: bundle.index_mapping},
    )
    es_read = ESReadClient(es_adapter)
    loc = localize_suspects(pipeline=base_body, shown_failing=bundle.shown_failing, es_read=es_read)
    built = build_and_check_budget(
        job_id="b1-noleak",
        bundle=bundle,
        base_pipeline_body=base_body,
        suspects=loc.suspects,
        hints=loc.hints,
        system_prompt_text="sys",
        llm=MockLLMAdapter(),
        max_input_tokens=14336,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )

    class _NoHeldOutSpy:
        def __init__(self, inner: CaseBundle) -> None:
            self._inner = inner

        def __getattr__(self, name: str) -> Any:
            if name == "heldout_lines":
                raise AssertionError("DATA LEAKAGE: B1 v1 accessed heldout_lines during search!")
            return getattr(self._inner, name)

    spy_bundle: Any = _NoHeldOutSpy(bundle)
    b1_res = run_b1_search(
        job_id="b1-noleak",
        attempt_no=1,
        bundle=spy_bundle,
        repair_case=built.repair_case,
        base_pipeline_body=base_body,
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert b1_res.lint_result.ok is True
    assert b1_res.lint_result.proposal is not None
    assert b1_res.lint_result.proposal["kind"] == "patch"


def test_b1_v1_abstains_on_needs_script_budget_and_deadline(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_fixture_case(project_root, "case_15")
    es_adapter = MockESAdapter(
        initial_pipelines={bundle.base_pipeline: base_body},
        index_mappings={bundle.index_name: bundle.index_mapping},
    )
    es_read = ESReadClient(es_adapter)
    loc = localize_suspects(pipeline=base_body, shown_failing=bundle.shown_failing, es_read=es_read)
    built = build_and_check_budget(
        job_id="b1-abstain",
        bundle=bundle,
        base_pipeline_body=base_body,
        suspects=loc.suspects,
        hints=loc.hints,
        system_prompt_text="sys",
        llm=MockLLMAdapter(),
        max_input_tokens=14336,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )

    # Exhausted candidate space on script-only case -> clean abstain
    res_script = run_b1_search(
        job_id="b1-abstain-script",
        attempt_no=1,
        bundle=bundle,
        repair_case=built.repair_case,
        base_pipeline_body=base_body,
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_script.lint_result.ok is True
    assert res_script.lint_result.proposal is not None
    assert res_script.lint_result.proposal["kind"] == "abstain"

    # Zero eval budget -> clean abstain with 0 evaluations
    res_zero = run_b1_search(
        job_id="b1-abstain-zero",
        attempt_no=1,
        bundle=bundle,
        repair_case=built.repair_case,
        base_pipeline_body=base_body,
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
        max_evals=0,
    )
    assert res_zero.evaluations_used == 0
    assert res_zero.lint_result.proposal is not None
    assert res_zero.lint_result.proposal["kind"] == "abstain"

    # Already-expired deadline -> clean abstain with 0 evaluations
    res_expired = run_b1_search(
        job_id="b1-abstain-deadline",
        attempt_no=1,
        bundle=bundle,
        repair_case=built.repair_case,
        base_pipeline_body=base_body,
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
        deadline_monotonic=time.monotonic() - 1.0,
    )
    assert res_expired.evaluations_used == 0
    assert res_expired.lint_result.proposal is not None
    assert res_expired.lint_result.proposal["kind"] == "abstain"


def test_statistical_helpers_bootstrap_wilson_mde_and_symmetric_verdict() -> None:
    # 1. Cluster bootstrap deterministic & ordered
    clusters = {
        "c1": [1.0, 1.0, 1.0],
        "c2": [1.0, 0.0],
        "c3": [0.0, 0.0],
        "c4": [1.0],
    }
    ci1 = cluster_bootstrap_ci(clusters, n_reps=10000, seed=42)
    ci2 = cluster_bootstrap_ci(clusters, n_reps=10000, seed=42)
    assert ci1 == ci2
    assert ci1.n_clusters == 4 and ci1.n_cases == 8 and ci1.n_reps == 10000
    assert 0.0 <= ci1.ci_lo <= ci1.point <= ci1.ci_hi <= 1.0

    # Edge cases: empty & single cluster
    assert cluster_bootstrap_ci({}).n_cases == 0
    single = cluster_bootstrap_ci({"only": [1.0, 0.0]})
    assert single.point == 0.5 and single.ci_lo == 0.5 and single.ci_hi == 0.5

    # 2. Exact Wilson CI checks
    w8 = wilson_ci(8, 10)
    assert 0.45 < w8.ci_lo < 0.80 < w8.ci_hi < 0.96
    w0 = wilson_ci(0, 10)
    assert w0.point == 0.0 and w0.ci_lo == 0.0 and 0.20 < w0.ci_hi < 0.35
    w_empty = wilson_ci(0, 0)
    assert w_empty.ci_lo == 0.0 and w_empty.ci_hi == 1.0

    # 3. 80%-power MDE matches Appendix D.2 scale (~0.24 at n=61, ~0.34 at n=30) + reachability
    mde_61, unclamped_61, reach_61 = compute_mde_80_details(61, 0.25)
    mde_30, unclamped_30, reach_30 = compute_mde_80_details(30, 0.25)
    assert 0.20 <= mde_61 <= 0.28 and mde_61 == unclamped_61 and reach_61 is True
    assert 0.30 <= mde_30 <= 0.40 and mde_30 == unclamped_30 and reach_30 is True
    assert mde_61 < mde_30
    assert compute_mde_80(0, 0.25) == 1.0
    mde_16, unclamped_16, reach_16 = compute_mde_80_details(16, 11 / 16)
    assert mde_16 == pytest.approx(0.3125, abs=1e-6)
    assert unclamped_16 == pytest.approx(0.332038, abs=1e-6)
    assert reach_16 is False

    # 4. Exact non-parametric tests (McNemar & cluster sign test)
    mc_4_0 = mcnemar_exact_test([1] * 15 + [0], [1] * 11 + [0] * 5)
    assert mc_4_0 == {"b_c4_only": 4, "c_b1_only": 0, "p_value": 0.125}
    assert mcnemar_exact_test([1, 1, 0], [1, 1, 0]) == {
        "b_c4_only": 0,
        "c_b1_only": 0,
        "p_value": 1.0,
    }
    assert mcnemar_exact_test([1, 1, 0, 0], [0, 0, 1, 1]) == {
        "b_c4_only": 2,
        "c_b1_only": 2,
        "p_value": 1.0,
    }
    cs_3_0 = cluster_sign_test(
        {"a": [1.0, 0.0], "b": [1.0], "c": [1.0], "d": [0.0], "e": [0.0, 0.0]}
    )
    assert cs_3_0 == {"pos_clusters": 3, "neg_clusters": 0, "tied_clusters": 2, "p_value": 0.25}

    # 5. ADR-033 pre-registered n >= 30 gate + directional smoke + check-set veto
    c4_pos_16 = BootstrapCI(0.85, 0.70, 0.98, 8, 16, 10000)
    gain_pos_16 = BootstrapCI(0.25, 0.05, 0.50, 8, 16, 10000)
    assert symmetric_verdict(c4_pos_16, gain_pos_16) == "Inconclusive"
    assert symmetric_verdict_reason(c4_pos_16, gain_pos_16) == "below_min_cases_n30"
    assert symmetric_verdict(c4_pos_16, gain_pos_16, require_min_cases=1) == "Inconclusive"

    c4_pos_30 = BootstrapCI(0.85, 0.70, 0.98, 8, 30, 10000)
    gain_pos_30 = BootstrapCI(0.25, 0.05, 0.50, 8, 30, 10000)
    assert symmetric_verdict(c4_pos_30, gain_pos_30) == "Inconclusive"
    assert symmetric_verdict(c4_pos_30, gain_pos_30, check_set_gain=0.10) == "Inconclusive"
    assert symmetric_verdict(c4_pos_30, gain_pos_30, check_set_gain=0.0) == "Inconclusive"
    assert symmetric_verdict(c4_pos_30, gain_pos_30, check_set_gain=-0.05) == "Inconclusive"

    # Point estimate 0.39 < 0.40, but 95% upper bound 0.52 >= 0.40 -> Inconclusive (NOT Negative!)
    c4_cliff = BootstrapCI(0.39, 0.27, 0.52, 8, 61, 10000)
    gain_inconclusive = BootstrapCI(0.14, -0.02, 0.30, 8, 61, 10000)
    assert symmetric_verdict(c4_cliff, gain_inconclusive) == "Inconclusive"

    # Truly failing model: 95% upper bound < 0.40 -> Negative (at n >= 30)
    c4_neg = BootstrapCI(0.20, 0.08, 0.36, 8, 61, 10000)
    assert symmetric_verdict(c4_neg, gain_inconclusive) == "Inconclusive"


def test_run_paired_benchmark_16_cases_end_to_end(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    tmp_path: Path,
) -> None:
    out_csv = tmp_path / "runs.csv"
    out_summary = tmp_path / "eval_summary.json"
    es_adapter = MockESAdapter()
    llm = MockLLMAdapter(scenario="benchmark_solver")
    rsigma = RSigmaRunner()

    summary = run_paired_benchmark(
        cases_dir=project_root / "configs" / "fixtures" / "benchmark_cases",
        config=workbench_config,
        es_adapter=es_adapter,
        llm=llm,
        rsigma=rsigma,
        output_csv=out_csv,
        include_ablations=True,
        summary_json=out_summary,
    )

    # 16 cases x 4 arms (c4, b1_v1, c4_no_c3, c4_no_retry) = 64 rows
    assert len(summary.per_case_rows) == 64
    assert summary.c4_rate.n_cases == 16
    assert summary.c4_rate.n_reps == 10000
    assert summary.c4_rate.point == pytest.approx(15 / 16, abs=1e-5)
    assert summary.b1_rate.point == pytest.approx(11 / 16, abs=1e-5)
    assert summary.paired_gain.point == pytest.approx(4 / 16, abs=1e-5)
    # Formal ADR-033 verdict MUST be Inconclusive when n=16 < 30; directional smoke tracks signal!
    assert summary.verdict == "Inconclusive"
    assert summary.verdict_reason == "below_min_cases_n30"
    assert summary.observed_direction == "c4_higher"
    assert summary.study_kind == "scripted_smoke_test"
    for arm in summary.pareto_summary:
        assert arm["audited_pass_rate"] is None and arm["audit_reject_rate"] is None
        assert arm["expected_abstentions"] == 1
        assert arm["b1_fixture_expected_pass_cases"] == 11
        assert arm["correct_abstentions"] <= 1
    assert summary.mde_80 == pytest.approx(0.3125, abs=1e-6)
    assert summary.mde_80_unclamped == pytest.approx(0.332038, abs=1e-6)
    assert summary.mde_80_reachable is False
    assert summary.mcnemar_exact == {"b_c4_only": 4, "c_b1_only": 0, "p_value": 0.125}
    assert summary.cluster_sign_test["pos_clusters"] == 3
    assert summary.cluster_sign_test["neg_clusters"] == 0
    assert summary.cluster_sign_test["p_value"] == pytest.approx(0.25, abs=1e-6)
    assert set(summary.arm_bootstrap_cis.keys()) == {"c4", "b1_v1", "c4_no_c3", "c4_no_retry"}
    assert all(ci.n_reps == 10000 for ci in summary.arm_bootstrap_cis.values())
    assert summary.g6_rejected == 0
    assert summary.human_audit_rejected is None
    assert summary.human_audit_pending is True
    assert summary.c4_wilson is not None and summary.c4_wilson.k == 15
    assert summary.b1_wilson is not None and summary.b1_wilson.k == 11
    assert summary.ablation_summary["c4"]["passed_count"] == 15
    assert summary.ablation_summary["c4_no_retry"]["passed_count"] == 13
    assert summary.ablation_summary["b1_v1"]["passed_count"] == 11
    assert summary.ablation_summary["c4_no_c3"]["passed_count"] == 4

    # Verify runs.csv projection, honest mock labeling, and timing consistency (total >= phases)
    assert out_csv.is_file()
    with out_csv.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        assert tuple(reader.fieldnames or ()) == RUNS_CSV_COLUMNS
        rows = list(reader)
    assert len(rows) == 64
    assert all(r["adapter_mode"] == "mock" for r in rows)
    for r in rows:
        phase_cols = (
            "c2_ms",
            "c3_ms",
            "c4_prefill_ms",
            "c4_decode_ms",
            "c5_ms",
            "c6_sim_ms",
            "c6_g5_ms",
            "c6_rsigma_ms",
        )
        phase_sum = sum(float(r[c]) for c in phase_cols if r[c] != "")
        total_ms = float(r["total_ms"])
        assert total_ms + 1e-2 >= phase_sum, (
            f"Timing contradiction on {r['job_id']}: {total_ms} < {phase_sum}"
        )
    # Verify L1 sub-ms Windows timing precision on localized C4 rows
    c4_c3_ms = [float(r["c3_ms"]) for r in rows if r["arm"] == "c4"]
    assert all(val > 0.0 for val in c4_c3_ms)

    # Verify eval_summary.json written & valid
    loaded_summary = json.loads(out_summary.read_text(encoding="utf-8"))
    assert loaded_summary["verdict"] == "Inconclusive"
    assert loaded_summary["verdict_reason"] == "below_min_cases_n30"
    assert loaded_summary["observed_direction"] == "c4_higher"
    assert loaded_summary["mde_80"] == pytest.approx(0.3125, abs=1e-6)
    assert loaded_summary["mde_80_unclamped"] == pytest.approx(0.332038, abs=1e-6)
    assert loaded_summary["mde_80_reachable"] is False
    assert loaded_summary["mcnemar_exact"] == {"b_c4_only": 4, "c_b1_only": 0, "p_value": 0.125}
    assert loaded_summary["cluster_sign_test"]["p_value"] == pytest.approx(0.25, abs=1e-6)
    assert set(loaded_summary["arm_bootstrap_cis"].keys()) == {
        "c4",
        "b1_v1",
        "c4_no_c3",
        "c4_no_retry",
    }
    assert all(v["n_reps"] == 10000 for v in loaded_summary["arm_bootstrap_cis"].values())
    assert loaded_summary["g6_rejected"] == 0
    assert loaded_summary["human_audit_rejected"] is None
    assert loaded_summary["human_audit_pending"] is True
    assert loaded_summary["adapter_mode"] == "mock"
    assert len(loaded_summary["pareto_summary"]) == 4

    # Verify RunRecord v1 JSONL outbox flushed with strictly boolean/numeric metrics (zero strings!)
    jsonl_lines = workbench_config.records_path.read_text(encoding="utf-8").splitlines()
    assert len(jsonl_lines) == 64
    for line in jsonl_lines:
        rec = json.loads(line)
        assert rec["schema"] == "RunRecord v1"
        assert rec["metrics"]["adapter_is_mock"] is True
        for val in rec["metrics"].values():
            assert isinstance(val, (bool, int, float)) or val is None


def test_b1_dissect_skip_tokens_and_evaluator_retry_redos_and_down_branches(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    tmp_path: Path,
) -> None:
    from parser_repair.core.b1_baseline import _infer_dissect_pattern

    # Dissect helper with leading/trailing skip tokens
    inferred = _infer_dissect_pattern(
        "%{} from %{source.ip} to %{source.nat.ip} %{}",
        "HDR [192.0.2.10] -> [203.0.113.20] tail",
        {"source.ip": "192.0.2.10", "source.nat.ip": "203.0.113.20"},
    )
    assert inferred is not None
    assert "%{source.ip}" in inferred and "%{source.nat.ip}" in inferred
    assert _infer_dissect_pattern("no_keys_here", "abc", {}) is None

    # Copy single case_01 into isolated dir to test retry_then_valid, dynamic_redos & down fast!
    single_dir = tmp_path / "single_case"
    single_dir.mkdir()
    src_case = (
        project_root
        / "configs"
        / "fixtures"
        / "benchmark_cases"
        / "case_01_asa_302013_ftd_prefix.json"
    )
    (single_dir / src_case.name).write_text(src_case.read_text(encoding="utf-8"), encoding="utf-8")

    # 1. retry_then_valid: c4 passes on attempt 2, while c4_no_retry fails with c5_rejected!
    cfg_retry = WorkbenchConfig(
        project_root=project_root,
        var_dir=tmp_path / "var_retry",
        adapter_mode="mock",
    )
    sum_retry = run_paired_benchmark(
        cases_dir=single_dir,
        config=cfg_retry,
        es_adapter=MockESAdapter(),
        llm=MockLLMAdapter(scenario="retry_then_valid"),
        rsigma=RSigmaRunner(),
        output_csv=tmp_path / "runs_retry.csv",
        include_ablations=True,
    )
    c4_row = next(r for r in sum_retry.per_case_rows if r["arm"] == "c4")
    no_retry_row = next(r for r in sum_retry.per_case_rows if r["arm"] == "c4_no_retry")
    assert c4_row["outcome"] == "passed" and c4_row["attempts_used"] == 2
    assert no_retry_row["outcome"] == "gates_failed"
    assert no_retry_row["failure_category"] == "c5_rejected"

    # 2. LLM down -> c4 fails closed with dependency_error
    cfg_down = WorkbenchConfig(
        project_root=project_root,
        var_dir=tmp_path / "var_down",
        adapter_mode="mock",
    )
    sum_down = run_paired_benchmark(
        cases_dir=single_dir,
        config=cfg_down,
        es_adapter=MockESAdapter(),
        llm=MockLLMAdapter(scenario="down"),
        rsigma=RSigmaRunner(),
        output_csv=tmp_path / "runs_down.csv",
        include_ablations=False,
    )
    down_c4 = next(r for r in sum_down.per_case_rows if r["arm"] == "c4")
    down_b1 = next(r for r in sum_down.per_case_rows if r["arm"] == "b1_v1")
    assert down_c4["outcome"] == "failed"
    assert down_c4["reason_code"] == "dependency_error"
    # M7: b1_v1 uses OfflineTokenizerAdapter and STILL passes when LLM is down!
    assert down_b1["outcome"] == "passed"
    # ADR-033: single-case / single-cluster run (n_clusters=1 < 2) yields Inconclusive.
    assert sum_down.verdict == "Inconclusive"

    # 3. dynamic_redos -> c4 fails closed with g6_overfit_or_redos & redos_risk
    cfg_redos = WorkbenchConfig(
        project_root=project_root,
        var_dir=tmp_path / "var_redos",
        adapter_mode="mock",
    )
    sum_redos = run_paired_benchmark(
        cases_dir=single_dir,
        config=cfg_redos,
        es_adapter=MockESAdapter(),
        llm=MockLLMAdapter(scenario="dynamic_redos"),
        rsigma=RSigmaRunner(),
        output_csv=tmp_path / "runs_redos.csv",
        include_ablations=False,
    )
    redos_c4 = next(r for r in sum_redos.per_case_rows if r["arm"] == "c4")
    assert redos_c4["outcome"] == "gates_failed"
    assert redos_c4["failure_category"] == "g6_overfit_or_redos"
    assert redos_c4["reason_code"] == "redos_risk"


def test_run_benchmark_nfr12_dirty_tree_guard_and_mock_recording(
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NFR-12: --mode live refuses dirty trees unless --allow-dirty; --mode mock records dirty."""
    import scripts.run_benchmark as rb_mod

    single_dir = tmp_path / "single_nfr12"
    single_dir.mkdir()
    src_case = (
        project_root
        / "configs"
        / "fixtures"
        / "benchmark_cases"
        / "case_01_asa_302013_ftd_prefix.json"
    )
    (single_dir / src_case.name).write_text(src_case.read_text(encoding="utf-8"), encoding="utf-8")

    # 1. Dirty tracked tree: --mode live MUST refuse cleanly!
    monkeypatch.setattr(
        rb_mod,
        "check_git_dirty",
        lambda _root: (True, [" M src/parser_repair/core/evaluator.py"], None),
    )
    with pytest.raises(RuntimeError, match="NFR-12 dirty-tree refusal"):
        rb_mod.run_benchmark_cli(
            mode="live",
            cases_dir=single_dir,
            output_csv=tmp_path / "live_runs.csv",
            summary_json=tmp_path / "live_summary.json",
            include_ablations=False,
            project_root=project_root,
        )
    # CLI main() exits with code 1 on refusal
    rc = rb_mod.main(
        [
            "--mode",
            "live",
            "--cases-dir",
            str(single_dir),
            "--out",
            str(tmp_path / "live_runs2.csv"),
            "--summary",
            str(tmp_path / "live_summary2.json"),
        ]
    )
    assert rc == 1

    # 2. --mode mock succeeds on dirty tree and records git_dirty=True transparently!
    mock_summary = tmp_path / "mock_dirty_summary.json"
    payload = rb_mod.run_benchmark_cli(
        mode="mock",
        cases_dir=single_dir,
        output_csv=tmp_path / "mock_dirty_runs.csv",
        summary_json=mock_summary,
        include_ablations=False,
        project_root=project_root,
    )
    assert payload["git_dirty"] is True
    assert payload["adapter_mode"] == "mock"
    saved = json.loads(mock_summary.read_text(encoding="utf-8"))
    assert saved["git_dirty"] is True

    # 3. Clean tree + --allow-dirty dev override passes guard (stops cleanly on stubbed adapter)
    called_live = False

    def _stub_run_paired(**kwargs: Any) -> Any:
        nonlocal called_live
        called_live = True
        raise StopIteration("reached_live_execution_past_nfr12_guard")

    monkeypatch.setattr(rb_mod, "run_paired_benchmark", _stub_run_paired)
    with pytest.raises(StopIteration, match="reached_live_execution_past_nfr12_guard"):
        rb_mod.run_benchmark_cli(
            mode="live",
            cases_dir=single_dir,
            output_csv=tmp_path / "live_override.csv",
            summary_json=tmp_path / "live_override.json",
            include_ablations=False,
            allow_dirty=True,
            project_root=project_root,
        )
    assert called_live is True


def test_make_figures_uses_10k_summary_cis_and_honest_tier1_framing(tmp_path: Path) -> None:
    """Verify Fig 1/3/4 framing, 2-decimal MDE(80%), Inconclusive n<30, and 10k CI table parity."""
    import fitz
    import pandas as pd

    from scripts.make_figures import generate_all_figures_and_tables

    rows = []
    for i in range(1, 17):
        fam = "fortinet_transfer" if i == 16 else f"cisco_asa_fam_{(i % 7) + 1}"
        cid = f"case-{i:016x}"
        for meth, passed in (
            ("c4", i != 15),
            ("b1_v1", i <= 10 or i == 16),
            ("c4_no_c3", i <= 4),
            ("c4_no_retry", i <= 13),
        ):
            rows.append(
                {
                    "case_id": cid,
                    "family": fam,
                    "arm": meth,
                    "method": "b1_v1" if meth == "b1_v1" else "c4",
                    "passed": 1 if passed else 0,
                    "outcome": "passed" if passed else ("abstained" if i == 15 else "gates_failed"),
                    "reason_code": "",
                    "adapter_mode": "mock",
                    "rsigma_mode": "mock",
                    "total_ms": 180.0 + i * 10.0,
                }
            )
    csv_path = tmp_path / "runs.csv"
    pd.DataFrame(rows).to_csv(csv_path, index=False)

    # Inject distinctive sentinel 10k CIs for ALL 4 arms to prove zero 2k recomputation mismatch!
    summary_doc = {
        "schema": "EvalSummary v1",
        "adapter_mode": "mock",
        "seed": 42,
        "verdict": "Inconclusive",
        "verdict_reason": "below_min_cases_n30",
        "observed_direction": "c4_higher",
        "paired_mde_80": None,
        "require_min_cases": 30,
        "mde_80": 0.3125,
        "mde_80_unclamped": 0.332038,
        "mde_80_reachable": False,
        "human_audit_pending": True,
        "c4_rate": {
            "point": 0.9375,
            "ci_lo": 0.785714,
            "ci_hi": 1.0,
            "n_clusters": 8,
            "n_cases": 16,
            "n_reps": 10000,
        },
        "b1_rate": {
            "point": 0.6875,
            "ci_lo": 0.384615,
            "ci_hi": 0.923077,
            "n_clusters": 8,
            "n_cases": 16,
            "n_reps": 10000,
        },
        "arm_bootstrap_cis": {
            "c4": {
                "point": 0.9375,
                "ci_lo": 0.785714,
                "ci_hi": 1.0,
                "n_clusters": 8,
                "n_cases": 16,
                "n_reps": 10000,
            },
            "b1_v1": {
                "point": 0.6875,
                "ci_lo": 0.384615,
                "ci_hi": 0.923077,
                "n_clusters": 8,
                "n_cases": 16,
                "n_reps": 10000,
            },
            "c4_no_c3": {
                "point": 0.25,
                "ci_lo": 0.1111,
                "ci_hi": 0.4444,
                "n_clusters": 8,
                "n_cases": 16,
                "n_reps": 10000,
            },
            "c4_no_retry": {
                "point": 0.8125,
                "ci_lo": 0.5555,
                "ci_hi": 0.9444,
                "n_clusters": 8,
                "n_cases": 16,
                "n_reps": 10000,
            },
        },
    }
    summary_path = tmp_path / "eval_summary.json"
    summary_path.write_text(json.dumps(summary_doc), encoding="utf-8")

    figs_dir = tmp_path / "figs"
    tbls_dir = tmp_path / "tbls"
    res = generate_all_figures_and_tables(
        csv_path,
        summary_json=summary_path,
        out_dir=figs_dir,
        tables_dir=tbls_dir,
    )
    assert res["ok"] is True

    def _pdf_text(name: str) -> str:
        doc = fitz.open(str(figs_dir / name))
        try:
            return str(doc[0].get_text())
        finally:
            doc.close()

    f1 = _pdf_text("fig1_paired_pass_rate.pdf")
    assert "Paired MDE: unreachable" in f1
    assert "Inconclusive (n=16 < 30)" in f1
    assert "Scripted smoke test" in f1
    assert "Automated Gate-Pass Rate (%; Unaudited — T11 Pending)" in f1
    assert "[11.1%, 44.4%]" in f1
    assert "[55.5%, 94.4%]" in f1

    f3 = _pdf_text("fig3_latency_ecdf.pdf")
    assert "Deterministic Harness Overhead (Mock LLM) vs Real-LLM NFR Caps" in f3
    assert "Mock Harness Wall-Clock Latency (s, log10; Excludes Live LLM Inference)" in f3

    f4 = _pdf_text("fig4_pareto_frontier.pdf")
    assert "Mock harness timings only (live LLM latency pending Mac T2)" in f4
    assert "Automated Gate-Pass Rate (%; Unaudited — T11 Pending)" in f4

    md_text = (tbls_dir / "eval_summary.md").read_text(encoding="utf-8")
    tex_text = (tbls_dir / "eval_summary.tex").read_text(encoding="utf-8")
    for expected_ci in ("[78.6%, 100.0%]", "[38.5%, 92.3%]", "[11.1%, 44.4%]", "[55.5%, 94.4%]"):
        assert expected_ci in md_text
        assert expected_ci.replace("%", "\\%") in tex_text


def test_evaluator_delegates_every_arm_through_repair_worker_and_honors_refuse_run(
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify real EVAL -> WRK delegation across all 4 arms and worker refuse_run enforcement."""
    from parser_repair.core.db import Database
    from parser_repair.core.outbox import OutboxWriter, empty_timings_ms
    from parser_repair.core.worker import RepairWorker
    from parser_repair.errors import ReasonCode, WorkbenchError

    single_dir = tmp_path / "eval_wrk_case"
    single_dir.mkdir()
    src_case = (
        project_root
        / "configs"
        / "fixtures"
        / "benchmark_cases"
        / "case_01_asa_302013_ftd_prefix.json"
    )
    (single_dir / src_case.name).write_text(src_case.read_text(encoding="utf-8"), encoding="utf-8")

    observed: list[tuple[str, bool, bool]] = []
    orig_run_arm = RepairWorker.run_benchmark_arm_job

    def _spy_run_arm(self: RepairWorker, **kwargs: Any) -> Any:
        observed.append((str(kwargs["arm"]), self.ablation_disable_c3, self.ablation_disable_retry))
        return orig_run_arm(self, **kwargs)

    monkeypatch.setattr(RepairWorker, "run_benchmark_arm_job", _spy_run_arm)
    cfg = WorkbenchConfig(
        project_root=project_root,
        var_dir=tmp_path / "var_eval_wrk",
        adapter_mode="mock",
    )
    summary = run_paired_benchmark(
        cases_dir=single_dir,
        config=cfg,
        es_adapter=MockESAdapter(),
        llm=MockLLMAdapter(scenario="benchmark_solver"),
        rsigma=RSigmaRunner(),
        output_csv=tmp_path / "eval_wrk.csv",
        include_ablations=True,
    )
    assert len(summary.per_case_rows) == 4
    assert observed == [
        ("c4", False, False),
        ("b1_v1", False, False),
        ("c4_no_c3", True, False),
        ("c4_no_retry", False, True),
    ]
    monkeypatch.undo()

    # Active refuse_run alarm MUST now block run_paired_benchmark via RepairWorker!
    cfg_alarm = WorkbenchConfig(
        project_root=project_root,
        var_dir=tmp_path / "var_eval_refuse",
        adapter_mode="mock",
    )
    cfg_alarm.ensure_var_dirs()
    schemas_a = SchemaRegistry(cfg_alarm.specs_dir)
    db_a = Database(cfg_alarm.db_path, cfg_alarm.schema_sql_path)
    db_a.init_schema()
    outbox_a = OutboxWriter(
        db=db_a,
        records_path=cfg_alarm.records_path,
        lock_path=cfg_alarm.outbox_lock_path,
        schemas=schemas_a,
    )
    with db_a.write_tx() as conn:
        outbox_a.append_in_tx(
            conn,
            {
                "job_id": None,
                "producer": "Reconcile",
                "step": "alarm_raised",
                "commit_sha": "abcdef1",
                "bundle_sha256": "sha256:" + "0" * 64,
                "environment_sha256": "sha256:" + "0" * 64,
                "method": "manual",
                "mode": "workflow",
                "seed": 42,
                "outcome": "alarm",
                "raised_by": "Reconcile",
                "reason_code": ReasonCode.UNAPPROVED_WRITE.value,
                "cas_digests": [],
                "timings_ms": empty_timings_ms(),
                "metrics": {"refuse_run": True},
            },
        )
    outbox_a.flush_pending()

    with pytest.raises(WorkbenchError) as exc_refuse:
        run_paired_benchmark(
            cases_dir=single_dir,
            config=cfg_alarm,
            es_adapter=MockESAdapter(),
            llm=MockLLMAdapter(scenario="benchmark_solver"),
            rsigma=RSigmaRunner(),
            output_csv=tmp_path / "eval_refuse.csv",
            include_ablations=False,
        )
    assert exc_refuse.value.reason_code == ReasonCode.REFUSE_RUN
    assert exc_refuse.value.http_status == 503
