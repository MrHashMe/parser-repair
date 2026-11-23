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
    compute_mde_80,
    run_paired_benchmark,
    symmetric_verdict,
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

    # 3. 80%-power MDE matches Appendix D.2 scale (~0.24 at n=61, ~0.34 at n=30)
    mde_61 = compute_mde_80(61, 0.25)
    mde_30 = compute_mde_80(30, 0.25)
    assert 0.20 <= mde_61 <= 0.28
    assert 0.30 <= mde_30 <= 0.40
    assert mde_61 < mde_30
    assert compute_mde_80(0, 0.25) == 1.0

    # 4. Symmetric Negative rule eliminates 51.39% false-Negative cliff at p=0.40
    c4_pos = BootstrapCI(0.85, 0.70, 0.98, 8, 16, 10000)
    gain_pos = BootstrapCI(0.25, 0.05, 0.50, 8, 16, 10000)
    assert symmetric_verdict(c4_pos, gain_pos) == "Positive"

    # Point estimate 0.39 < 0.40, but 95% upper bound 0.52 >= 0.40 -> Inconclusive (NOT Negative!)
    c4_cliff = BootstrapCI(0.39, 0.27, 0.52, 8, 61, 10000)
    gain_inconclusive = BootstrapCI(0.14, -0.02, 0.30, 8, 61, 10000)
    assert symmetric_verdict(c4_cliff, gain_inconclusive) == "Inconclusive"

    # Truly failing model: 95% upper bound < 0.40 -> Negative
    c4_neg = BootstrapCI(0.20, 0.08, 0.36, 8, 61, 10000)
    assert symmetric_verdict(c4_neg, gain_inconclusive) == "Negative"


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
    assert summary.verdict == "Positive"
    assert summary.c4_wilson is not None and summary.c4_wilson.k == 15
    assert summary.b1_wilson is not None and summary.b1_wilson.k == 11
    assert summary.ablation_summary["c4"]["passed_count"] == 15
    assert summary.ablation_summary["c4_no_retry"]["passed_count"] == 13
    assert summary.ablation_summary["b1_v1"]["passed_count"] == 11
    assert summary.ablation_summary["c4_no_c3"]["passed_count"] == 4

    # Verify runs.csv projection, honest mock labeling, and C3 timing consistency (total_ms >= sum(phases))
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
        assert total_ms + 1e-2 >= phase_sum, f"Timing contradiction on {r['job_id']}: {total_ms} < {phase_sum}"
    # Verify L1 sub-ms Windows timing precision on localized C4 rows
    c4_c3_ms = [float(r["c3_ms"]) for r in rows if r["arm"] == "c4"]
    assert all(val > 0.0 for val in c4_c3_ms)

    # Verify eval_summary.json written & valid
    loaded_summary = json.loads(out_summary.read_text(encoding="utf-8"))
    assert loaded_summary["verdict"] == "Positive"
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

    # Copy single case_01 into isolated dir to test retry_then_valid, dynamic_redos & down arms fast!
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
