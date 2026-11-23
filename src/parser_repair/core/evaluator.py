"""Layer 4 paired C4 vs. B1 v1 benchmark evaluator, cluster bootstrap & MDE engine.

Executes all benchmark cases in deterministic seeded order across primary arms
(`c4`, `b1_v1`) and optional dev ablations (`c4_no_c3`, `c4_no_retry`), persists
schema-valid `RunRecord v1` entries (boolean/numeric metrics only) through the
SQLite transactional outbox, projects flat `runs.csv` (with string `adapter_mode`
and `rsigma_mode`), and computes 10,000-replicate package-cluster bootstrap 95%
CIs, exact Wilson intervals, 80%-power MDE, symmetric Negative verdict, failure
taxonomy, and 3-axis Pareto frontier summary (`eval_summary.json`).
"""

from __future__ import annotations

import copy
import csv
import json
import math
import random
import statistics
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.adapters.base import ESAdapter, LLMAdapter, LLMCompletionResult
from parser_repair.config import WorkbenchConfig
from parser_repair.core.b1_baseline import run_b1_search
from parser_repair.core.c2_store import CaseBundle
from parser_repair.core.c3_localizer import localize_suspects
from parser_repair.core.c4_adapter import C4CallOutcome, invoke_c4
from parser_repair.core.c5_linter import C5LintResult, lint_raw_reply
from parser_repair.core.c6_c7_gates import (
    GateEvalResult,
    compute_bundle_sha256,
    evaluate_candidate,
    resolve_environment_sha256,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter, empty_timings_ms
from parser_repair.core.repair_case import build_and_check_budget
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import (
    SchemaRegistry,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
    utc_now_iso,
)
from parser_repair.core.worker import OfflineTokenizerAdapter
from parser_repair.errors import ReasonCode, WorkbenchError

RUNS_CSV_COLUMNS: tuple[str, ...] = (
    "run_order",
    "job_id",
    "case_id",
    "slug",
    "family",
    "stream",
    "drift_kind",
    "arm",
    "method",
    "mode",
    "seed",
    "adapter_mode",
    "rsigma_mode",
    "outcome",
    "passed",
    "abstained",
    "audit_rejected",
    "failure_category",
    "reason_code",
    "attempts_used",
    "b1_evals_used",
    "g1_status",
    "g2_status",
    "g3_status",
    "g4_status",
    "g5_status",
    "g6_status",
    "field_f1",
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "ttft_ms",
    "itl_ms",
    "c2_ms",
    "c3_ms",
    "c4_prefill_ms",
    "c4_decode_ms",
    "c5_ms",
    "c6_sim_ms",
    "c6_g5_ms",
    "c6_rsigma_ms",
    "c9_ms",
    "total_ms",
)


@dataclass(frozen=True)
class BootstrapCI:
    """Package-cluster bootstrap point estimate and 95% percentile confidence interval."""

    point: float
    ci_lo: float
    ci_hi: float
    n_clusters: int
    n_cases: int
    n_reps: int


@dataclass(frozen=True)
class WilsonCI:
    """Exact Wilson score confidence interval for binomial proportions."""

    k: int
    n: int
    point: float
    ci_lo: float
    ci_hi: float
    confidence: float


@dataclass(frozen=True)
class PairedEvalSummary:
    """Estimation-first paired benchmark evaluation summary with 3-axis Pareto & taxonomy."""

    c4_rate: BootstrapCI
    b1_rate: BootstrapCI
    paired_gain: BootstrapCI
    mde_80: float
    verdict: Literal["Positive", "Inconclusive", "Negative"]
    per_case_rows: list[dict[str, Any]]
    c4_wilson: WilsonCI | None = None
    b1_wilson: WilsonCI | None = None
    failure_taxonomy: dict[str, dict[str, int]] = field(default_factory=dict)
    pareto_summary: list[dict[str, Any]] = field(default_factory=list)
    ablation_summary: dict[str, dict[str, Any]] = field(default_factory=dict)
    adapter_mode: str = "mock"
    rsigma_mode: str = "mock"
    seed: int = 42

    def to_summary_dict(self) -> dict[str, Any]:
        """Serialize complete estimation-first summary for `artifacts/eval_summary.json`."""
        return {
            "schema": "EvalSummary v1",
            "created_at": utc_now_iso(),
            "adapter_mode": self.adapter_mode,
            "rsigma_mode": self.rsigma_mode,
            "seed": self.seed,
            "verdict": self.verdict,
            "mde_80": self.mde_80,
            "c4_rate": {
                "point": self.c4_rate.point,
                "ci_lo": self.c4_rate.ci_lo,
                "ci_hi": self.c4_rate.ci_hi,
                "n_clusters": self.c4_rate.n_clusters,
                "n_cases": self.c4_rate.n_cases,
                "n_reps": self.c4_rate.n_reps,
            },
            "b1_rate": {
                "point": self.b1_rate.point,
                "ci_lo": self.b1_rate.ci_lo,
                "ci_hi": self.b1_rate.ci_hi,
                "n_clusters": self.b1_rate.n_clusters,
                "n_cases": self.b1_rate.n_cases,
                "n_reps": self.b1_rate.n_reps,
            },
            "paired_gain": {
                "point": self.paired_gain.point,
                "ci_lo": self.paired_gain.ci_lo,
                "ci_hi": self.paired_gain.ci_hi,
                "n_clusters": self.paired_gain.n_clusters,
                "n_cases": self.paired_gain.n_cases,
                "n_reps": self.paired_gain.n_reps,
            },
            "c4_wilson": (
                {
                    "k": self.c4_wilson.k,
                    "n": self.c4_wilson.n,
                    "point": self.c4_wilson.point,
                    "ci_lo": self.c4_wilson.ci_lo,
                    "ci_hi": self.c4_wilson.ci_hi,
                    "confidence": self.c4_wilson.confidence,
                }
                if self.c4_wilson is not None
                else None
            ),
            "b1_wilson": (
                {
                    "k": self.b1_wilson.k,
                    "n": self.b1_wilson.n,
                    "point": self.b1_wilson.point,
                    "ci_lo": self.b1_wilson.ci_lo,
                    "ci_hi": self.b1_wilson.ci_hi,
                    "confidence": self.b1_wilson.confidence,
                }
                if self.b1_wilson is not None
                else None
            ),
            "failure_taxonomy": self.failure_taxonomy,
            "pareto_summary": self.pareto_summary,
            "ablation_summary": self.ablation_summary,
            "total_rows": len(self.per_case_rows),
        }


def wilson_ci(k: int, n: int, *, confidence: float = 0.95) -> WilsonCI:
    """Compute exact Wilson score confidence interval for `k` successes in `n` trials."""
    if n <= 0:
        return WilsonCI(k=0, n=0, point=0.0, ci_lo=0.0, ci_hi=1.0, confidence=confidence)
    k_clamped = max(0, min(int(k), int(n)))
    p_hat = k_clamped / n
    z = statistics.NormalDist().inv_cdf(0.5 + confidence / 2.0)
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p_hat + z2 / (2.0 * n)) / denom
    margin = (z * math.sqrt((p_hat * (1.0 - p_hat)) / n + z2 / (4.0 * n * n))) / denom
    lo = max(0.0, center - margin)
    hi = min(1.0, center + margin)
    return WilsonCI(
        k=k_clamped,
        n=int(n),
        point=round(p_hat, 6),
        ci_lo=round(lo, 6),
        ci_hi=round(hi, 6),
        confidence=confidence,
    )


def _percentile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = q * (len(sorted_vals) - 1)
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return sorted_vals[lo]
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def cluster_bootstrap_ci(
    values_by_cluster: dict[str, list[float]],
    *,
    n_reps: int = 10000,
    seed: int = 42,
) -> BootstrapCI:
    """Compute deterministic 10,000-replicate package-cluster bootstrap 95% CI."""
    clusters = [
        (cid, [float(v) for v in values_by_cluster[cid]])
        for cid in sorted(values_by_cluster.keys())
        if values_by_cluster[cid]
    ]
    n_clusters = len(clusters)
    all_vals = [v for _, vs in clusters for v in vs]
    n_cases = len(all_vals)
    if n_cases == 0 or n_clusters == 0:
        return BootstrapCI(
            point=0.0,
            ci_lo=0.0,
            ci_hi=0.0,
            n_clusters=0,
            n_cases=0,
            n_reps=n_reps,
        )

    point = sum(all_vals) / n_cases
    if n_clusters == 1 or n_reps <= 0:
        return BootstrapCI(
            point=round(point, 6),
            ci_lo=round(point, 6),
            ci_hi=round(point, 6),
            n_clusters=n_clusters,
            n_cases=n_cases,
            n_reps=n_reps,
        )

    cluster_sums = [sum(vs) for _, vs in clusters]
    cluster_lens = [len(vs) for _, vs in clusters]

    rng = random.Random(seed)  # noqa: S311
    reps: list[float] = []
    for _ in range(n_reps):
        tot_sum = 0.0
        tot_len = 0
        for _ in range(n_clusters):
            pick = rng.randrange(n_clusters)
            tot_sum += cluster_sums[pick]
            tot_len += cluster_lens[pick]
        reps.append(tot_sum / tot_len if tot_len > 0 else 0.0)

    reps.sort()
    ci_lo = _percentile(reps, 0.025)
    ci_hi = _percentile(reps, 0.975)
    return BootstrapCI(
        point=round(point, 6),
        ci_lo=round(ci_lo, 6),
        ci_hi=round(ci_hi, 6),
        n_clusters=n_clusters,
        n_cases=n_cases,
        n_reps=n_reps,
    )


def compute_mde_80(n_cases: int, baseline_rate: float) -> float:
    """Compute two-sided 80%-power Minimum Detectable Effect (alpha=0.05) at `n_cases`.

    Clamps the returned MDE cleanly to `[0.0, max(0.0, 1.0 - p0)]` for `n_cases > 0`
    so `p0 + mde_80` never exceeds `1.0`.
    """
    if n_cases <= 0:
        return 1.0
    raw_rate = float(baseline_rate)
    if not math.isfinite(raw_rate):
        return 1.0
    raw_p0 = min(max(raw_rate, 0.0), 1.0)
    max_feasible = max(0.0, 1.0 - raw_p0)
    if max_feasible <= 0.0:
        return 0.0

    p0 = min(max(raw_p0, 0.05), 0.95)
    z_alpha = statistics.NormalDist().inv_cdf(0.975)
    z_beta = statistics.NormalDist().inv_cdf(0.80)
    z_sum = z_alpha + z_beta

    delta = min(1.0, z_sum * math.sqrt((2.0 * p0 * (1.0 - p0)) / n_cases))
    for _ in range(25):
        p1 = min(0.99, max(0.01, p0 + delta))
        se = math.sqrt((p0 * (1.0 - p0) + p1 * (1.0 - p1)) / n_cases)
        next_delta = min(1.0, z_sum * se)
        if abs(next_delta - delta) < 1e-9:
            delta = next_delta
            break
        delta = next_delta
    clamped = min(max(delta, 0.0), max_feasible)
    return round(clamped, 6)


def symmetric_verdict(
    c4_ci: BootstrapCI,
    gain_ci: BootstrapCI,
) -> Literal["Positive", "Inconclusive", "Negative"]:
    """ADR-033 symmetric 3-way decision rule (`PROPOSAL_FIXED.md §13.2` / `Table 21`).

    - Unmet cluster/case prerequisites (`n_cases <= 0` or `n_clusters < 2`) -> `"Inconclusive"`.
    - `"Negative"` iff `c4_ci.ci_hi < 0.40 or gain_ci.ci_hi < 0.15`.
    - `"Positive"` iff `c4_ci.point >= 0.40 and gain_ci.point >= 0.15 and gain_ci.ci_lo > 0.0`.
    - Otherwise `"Inconclusive"`.
    """
    if (
        c4_ci.n_cases <= 0
        or c4_ci.n_clusters < 2
        or gain_ci.n_cases <= 0
        or gain_ci.n_clusters < 2
    ):
        return "Inconclusive"
    if c4_ci.ci_hi < 0.40 or gain_ci.ci_hi < 0.15:
        return "Negative"
    if c4_ci.point >= 0.40 and gain_ci.point >= 0.15 and gain_ci.ci_lo > 0.0:
        return "Positive"
    return "Inconclusive"


def write_eval_summary_json(summary: PairedEvalSummary, output_path: Path) -> Path:
    """Write `eval_summary.json` deterministically in UTF-8."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(summary.to_summary_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return output_path


def _load_model_profile(config: WorkbenchConfig) -> dict[str, Any]:
    if config.model_lock_path.is_file():
        data = json.loads(config.model_lock_path.read_text(encoding="utf-8"))
        profiles = data.get("profiles", {}) if isinstance(data, dict) else {}
        prof = profiles.get(config.llm_model_profile) or profiles.get(
            data.get("default_profile", "")
        )
        if isinstance(prof, dict):
            return dict(prof)
    return {
        "model_id": "Qwen3.8-27B-Q4_K_M",
        "model_sha256": "sha256:" + "0" * 64,
        "max_input_tokens": 14336,
        "max_tokens": 2048,
        "temperature": 0,
        "seed": config.global_seed,
    }


def _load_benchmark_cases(cases_dir: Path, *, seed: int) -> list[tuple[dict[str, Any], CaseBundle]]:
    """Load all benchmark case bundles from `cases_dir` in deterministic seeded order."""
    manifest_path = cases_dir / "manifest.json"
    case_files: list[Path] = []
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for entry in manifest.get("cases", []):
            fname = entry.get("file")
            if isinstance(fname, str):
                fp = cases_dir / fname
                if fp.is_file():
                    case_files.append(fp)
    if not case_files:
        case_files = sorted(cases_dir.glob("case_*.json"))

    loaded: list[tuple[dict[str, Any], CaseBundle]] = []
    for fp in case_files:
        raw = json.loads(fp.read_text(encoding="utf-8"))
        bundle = CaseBundle(
            schema=str(raw.get("schema", "CaseBundle v1")),
            case_id=str(raw["case_id"]),
            stream=str(raw["stream"]),
            base_pipeline=str(raw["base_pipeline"]),
            base_sha256=str(raw["base_sha256"]),
            incident_sha256=str(raw["incident_sha256"]),
            created_at=str(raw.get("created_at") or utc_now_iso()),
            index_name=str(raw.get("index_name") or raw["base_pipeline"]),
            index_mapping=dict(raw.get("index_mapping") or {}),
            sigma_rules_path=str(raw.get("sigma_rules_path") or ""),
            oracle_sha256=str(raw["oracle_sha256"]),
            oracle=dict(raw.get("oracle") or {}),
            shown_failing=list(raw.get("shown_failing") or []),
            shown_passing=list(raw.get("shown_passing") or []),
            heldout_lines=list(raw.get("heldout_lines") or []),
            old_events=list(raw.get("old_events") or []),
            seeded_variants_used=bool(raw.get("seeded_variants_used", False)),
            base_pipeline_body=copy.deepcopy(raw.get("base_pipeline_body")),
            slug=str(raw.get("slug") or fp.stem),
            family=str(raw.get("family") or raw.get("stream") or "default"),
            drift_kind=str(raw.get("drift_kind") or ""),
            expected_c4_outcome=raw.get("expected_c4_outcome"),
            expected_b1_outcome=raw.get("expected_b1_outcome"),
            expected_sigma_hits=list(raw.get("expected_sigma_hits") or []),
        )
        loaded.append((raw, bundle))

    rng = random.Random(seed)  # noqa: S311
    rng.shuffle(loaded)
    return loaded


def _classify_failure_category(
    *,
    outcome: str,
    gate_res: GateEvalResult | None,
    c5_failed: bool,
    reason_code: str | None,
) -> str:
    if outcome == "passed":
        return "passed"
    if outcome == "abstained":
        return "abstained"
    if outcome == "failed":
        return reason_code or "infra_error"
    if c5_failed and gate_res is None:
        return "c5_rejected"
    if gate_res is not None:
        gates = gate_res.gate_report.get("gates", {})
        if gates.get("g6", {}).get("status") == "False":
            return "g6_overfit_or_redos"
        if gates.get("g1", {}).get("status") == "False":
            return "g1_regression"
        if gates.get("g5", {}).get("status") == "False":
            return "g5_mapping"
        if gates.get("g4", {}).get("status") == "False":
            return "g4_sigma"
        if gates.get("g2", {}).get("status") in ("False", "Inconclusive"):
            return "g2_heldout"
    return "gates_failed"


def _seed_adapter_for_case(es_adapter: ESAdapter, bundle: CaseBundle, base_pipeline_body: dict[str, Any]) -> None:
    """Seed mock ES adapter with per-case pipeline & index mapping when running Tier-1 simulator."""
    seed_fn = getattr(es_adapter, "seed_pipeline", None)
    if callable(seed_fn):
        seed_fn("eval-es", bundle.base_pipeline, base_pipeline_body)
        seed_fn("sandbox-es", bundle.base_pipeline, base_pipeline_body)
    map_fn = getattr(es_adapter, "set_index_mapping", None)
    if callable(map_fn) and bundle.index_mapping:
        map_fn(bundle.index_name, bundle.index_mapping)


def _execute_single_arm(
    *,
    run_order: int,
    arm: str,
    bundle: CaseBundle,
    base_pipeline_body: dict[str, Any],
    es_adapter: ESAdapter,
    es_read: ESReadClient,
    llm: LLMAdapter,
    rsigma: RSigmaRunner,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
    model_profile: dict[str, Any],
    system_prompt: str,
    commit_sha: str,
    env_sha256: str,
    bundle_sha256: str,
) -> dict[str, Any]:
    """Execute one benchmark arm (`c4`, `b1_v1`, `c4_no_c3`, `c4_no_retry`) for one case."""
    method: Literal["c4", "b1_v1"] = "b1_v1" if arm == "b1_v1" else "c4"
    slug = bundle.slug or bundle.case_id
    job_id = f"bench-{arm}-{slug}-{run_order:02d}"

    t_job_start = time.perf_counter()
    c2_start = time.perf_counter()
    _seed_adapter_for_case(es_adapter, bundle, base_pipeline_body)
    cleaned_base = strip_es_pipeline_timestamps(base_pipeline_body)
    cas.put_json(cleaned_base)
    c2_ms = round((time.perf_counter() - c2_start) * 1000.0, 3)

    db.enqueue_job(
        job_id=job_id,
        stream=bundle.stream,
        case_id=bundle.case_id,
        method=method,
        mode="benchmark",
    )
    db.transition_job(job_id, "queued", "running")

    # Localization (C3) — disabled for `c4_no_c3` ablation (blind /processors/0 guess)
    if arm == "c4_no_c3":
        suspects: list[dict[str, Any]] = [
            {"rank": 1, "pointer": "/processors/0", "divergence_kind": "pipeline_error"}
        ]
        hints: list[str] = []
        c3_ms = 0.0
    else:
        raw_crit = bundle.oracle.get("critical_fields") if isinstance(bundle.oracle, dict) else None
        crit_fields = [str(f) for f in raw_crit] if isinstance(raw_crit, list) else None
        loc = localize_suspects(
            pipeline=cleaned_base,
            shown_failing=bundle.shown_failing,
            es_read=es_read,
            critical_fields=crit_fields,
        )
        suspects = loc.suspects
        hints = loc.hints
        c3_ms = loc.elapsed_ms

    max_input_tokens = int(model_profile.get("max_input_tokens", 14336))
    c4_prefill_ms: float | None = None
    c4_decode_ms: float | None = None
    c5_ms = 0.0
    c6_sim_ms: float | None = None
    c6_g5_ms: float | None = None
    c6_rsigma_ms: float | None = None
    prompt_tokens = 0
    completion_tokens = 0
    total_tokens = 0
    attempts_used = 0
    b1_evals_used = 0

    outcome = "gates_failed"
    final_job_state = "gates_failed"
    reason_code: str | None = None
    c5_failed = False
    gate_res: GateEvalResult | None = None
    rsigma_is_mock = True
    cas_digests: list[str] = []
    model_sha_used: str | None = (
        str(model_profile.get("model_sha256")) if method == "c4" else None
    )

    try:
        if method == "b1_v1":
            built = build_and_check_budget(
                job_id=job_id,
                bundle=bundle,
                base_pipeline_body=cleaned_base,
                suspects=suspects,
                hints=hints,
                system_prompt_text=system_prompt,
                llm=OfflineTokenizerAdapter(),
                max_input_tokens=max_input_tokens,
                schemas=schemas,
                cas=cas,
                config=config,
                raise_on_exceeded=False,
            )
            cas_digests.append(built.repair_case_sha256)
            attempts_used = 1
            db.charge_attempt(job_id, 1)

            b1_res = run_b1_search(
                job_id=job_id,
                attempt_no=1,
                bundle=bundle,
                repair_case=built.repair_case,
                base_pipeline_body=cleaned_base,
                es_read=es_read,
                rsigma=rsigma,
                schemas=schemas,
                cas=cas,
                config=config,
                max_evals=200,
                deadline_monotonic=time.monotonic() + float(config.job_budget_s),
            )
            b1_evals_used = b1_res.evaluations_used
            c5_ms = b1_res.elapsed_ms
            lint_res: C5LintResult = b1_res.lint_result

            if lint_res.ok and lint_res.proposal is not None and lint_res.proposal_sha256 is not None:
                cas_digests.append(lint_res.proposal_sha256)
                db.record_proposal(lint_res.proposal_sha256, job_id, 1)
                if lint_res.proposal.get("kind") == "abstain":
                    outcome = "abstained"
                    final_job_state = "abstained"
                elif (
                    lint_res.candidate_pipelines is not None
                    and lint_res.candidate_sha256 is not None
                ):
                    cand_pipe = lint_res.candidate_pipelines[bundle.base_pipeline]
                    gate_res = evaluate_candidate(
                        job_id=job_id,
                        attempt_no=1,
                        method="b1_v1",
                        scope="held_out",
                        bundle=bundle,
                        proposal=lint_res.proposal,
                        proposal_sha256=lint_res.proposal_sha256,
                        candidate_pipeline=cand_pipe,
                        candidate_sha256=lint_res.candidate_sha256,
                        es_read=es_read,
                        rsigma=rsigma,
                        schemas=schemas,
                        cas=cas,
                        config=config,
                        model_sha256=None,
                        prompt_sha256=None,
                        environment_sha256=env_sha256,
                        bundle_sha256=bundle_sha256,
                    )
                    rsigma_is_mock = gate_res.rsigma_is_mock
                    c6_sim_ms = gate_res.timings_ms["c6_sim_ms"]
                    c6_g5_ms = gate_res.timings_ms["c6_g5_ms"]
                    c6_rsigma_ms = gate_res.timings_ms["c6_rsigma_ms"]
                    cas_digests.extend([gate_res.replay_report_sha256, gate_res.gate_report_sha256])
                    if gate_res.inconclusive:
                        outcome = "failed"
                        final_job_state = "failed"
                        reason_code = ReasonCode.INCONCLUSIVE.value
                    elif gate_res.overall_pass and gate_res.receipt_sha256 is not None:
                        cas_digests.append(gate_res.receipt_sha256)
                        db.record_receipt(gate_res.receipt_sha256, lint_res.proposal_sha256)
                        outcome = "passed"
                        final_job_state = "awaiting_review"
                    else:
                        outcome = "gates_failed"
                        final_job_state = "gates_failed"
                        if gate_res.redos_timed_out:
                            reason_code = ReasonCode.REDOS_RISK.value
            else:
                c5_failed = True
                outcome = "gates_failed"
                final_job_state = "gates_failed"
                if lint_res.rejection is not None:
                    reason_code = str(lint_res.rejection.get("reason_code") or "") or None
        else:
            max_attempts = 1 if arm == "c4_no_retry" else 3
            prior_feedback: list[tuple[str, str]] | None = None
            tot_prefill = 0.0
            tot_decode = 0.0
            winning_candidate: (
                tuple[int, dict[str, Any], str, dict[str, Any], str, str, str] | None
            ) = None

            for attempt_no in range(1, max_attempts + 1):
                built = build_and_check_budget(
                    job_id=job_id,
                    bundle=bundle,
                    base_pipeline_body=cleaned_base,
                    suspects=suspects,
                    hints=hints,
                    system_prompt_text=system_prompt,
                    llm=llm,
                    max_input_tokens=max_input_tokens,
                    schemas=schemas,
                    cas=cas,
                    config=config,
                    attempt_feedback=prior_feedback,
                    attempt_no=attempt_no,
                )
                cas_digests.append(built.repair_case_sha256)
                attempts_used = attempt_no
                db.charge_attempt(job_id, attempt_no)

                try:
                    c4_out = invoke_c4(
                        repair_case=built.repair_case,
                        attempt_no=attempt_no,
                        prior_feedback=prior_feedback,
                        llm=llm,
                        schemas=schemas,
                        config=config,
                        model_profile=model_profile,
                    )
                except WorkbenchError as exc:
                    if exc.reason_code != ReasonCode.OVERSIZE:
                        raise
                    sentinel_bytes = b"X" * 8193
                    req_digest = str(
                        exc.context.get("request_digest")
                        or sha256_prefixed(built.rendered_user_prompt.encode("utf-8"))
                    )
                    c4_out = C4CallOutcome(
                        raw_bytes=sentinel_bytes,
                        request_digest=req_digest,
                        model_id=str(
                            exc.context.get("model_id")
                            or model_profile.get("model_id", "unknown")
                        ),
                        model_sha256=str(
                            exc.context.get("model_sha256")
                            or model_profile.get("model_sha256", ZERO_SHA256_PREFIXED)
                        ),
                        prompt_sha256=str(
                            exc.context.get("prompt_sha256")
                            or sha256_prefixed(system_prompt.encode("utf-8"))
                        ),
                        completion=LLMCompletionResult(
                            raw_bytes=sentinel_bytes,
                            prefill_ms=0.0,
                            decode_ms=0.0,
                            prompt_tokens=built.input_tokens,
                            completion_tokens=0,
                            total_tokens=built.input_tokens,
                            finish_reason="length",
                            tokens_per_second=0.0,
                        ),
                    )

                model_sha_used = c4_out.model_sha256
                tot_prefill += c4_out.completion.prefill_ms
                tot_decode += c4_out.completion.decode_ms
                c4_prefill_ms = round(tot_prefill, 3)
                c4_decode_ms = round(tot_decode, 3)
                prompt_tokens += c4_out.completion.prompt_tokens
                completion_tokens += c4_out.completion.completion_tokens
                total_tokens += c4_out.completion.total_tokens

                t_c5 = time.perf_counter()
                lint_res = lint_raw_reply(
                    c4_out.raw_bytes,
                    job_id=job_id,
                    case_id=bundle.case_id,
                    attempt=attempt_no,
                    producer="C4 Proposer",
                    repairer="c4",
                    model_id=c4_out.model_id,
                    request_digest=c4_out.request_digest,
                    base_pipelines={bundle.base_pipeline: cleaned_base},
                    schemas=schemas,
                    cas=cas,
                )
                c5_ms += round((time.perf_counter() - t_c5) * 1000.0, 3)

                if not lint_res.ok or lint_res.proposal is None or lint_res.proposal_sha256 is None:
                    c5_failed = True
                    if lint_res.rejection_sha256 is not None:
                        cas_digests.append(lint_res.rejection_sha256)
                    if lint_res.rejection is not None:
                        reason_code = str(lint_res.rejection.get("reason_code") or "") or None
                    prior_feedback = list(lint_res.retry_feedback)
                    continue

                cas_digests.append(lint_res.proposal_sha256)
                db.record_proposal(lint_res.proposal_sha256, job_id, attempt_no)

                if lint_res.proposal.get("kind") == "abstain":
                    outcome = "abstained"
                    final_job_state = "abstained"
                    reason_code = None
                    break

                if lint_res.candidate_pipelines is None or lint_res.candidate_sha256 is None:
                    outcome = "gates_failed"
                    final_job_state = "gates_failed"
                    continue

                cand_pipe = lint_res.candidate_pipelines[bundle.base_pipeline]
                # Strictly evaluate search_pass inside the retry loop (zero held-out leakage!).
                search_gate = evaluate_candidate(
                    job_id=job_id,
                    attempt_no=attempt_no,
                    method="c4",
                    scope="search_pass",
                    bundle=bundle,
                    proposal=lint_res.proposal,
                    proposal_sha256=lint_res.proposal_sha256,
                    candidate_pipeline=cand_pipe,
                    candidate_sha256=lint_res.candidate_sha256,
                    es_read=es_read,
                    rsigma=rsigma,
                    schemas=schemas,
                    cas=cas,
                    config=config,
                    model_sha256=c4_out.model_sha256,
                    prompt_sha256=c4_out.prompt_sha256,
                    environment_sha256=env_sha256,
                    bundle_sha256=bundle_sha256,
                )
                gate_res = search_gate
                rsigma_is_mock = search_gate.rsigma_is_mock
                c6_sim_ms = round((c6_sim_ms or 0.0) + float(search_gate.timings_ms["c6_sim_ms"]), 3)
                c6_g5_ms = round((c6_g5_ms or 0.0) + float(search_gate.timings_ms["c6_g5_ms"]), 3)
                c6_rsigma_ms = round(
                    (c6_rsigma_ms or 0.0) + float(search_gate.timings_ms["c6_rsigma_ms"]),
                    3,
                )
                cas_digests.extend(
                    [search_gate.replay_report_sha256, search_gate.gate_report_sha256]
                )

                if search_gate.inconclusive:
                    outcome = "failed"
                    final_job_state = "failed"
                    reason_code = ReasonCode.INCONCLUSIVE.value
                    break
                if search_gate.overall_pass:
                    winning_candidate = (
                        attempt_no,
                        lint_res.proposal,
                        lint_res.proposal_sha256,
                        cand_pipe,
                        lint_res.candidate_sha256,
                        c4_out.model_sha256,
                        c4_out.prompt_sha256,
                    )
                    break

                outcome = "gates_failed"
                final_job_state = "gates_failed"
                if search_gate.redos_timed_out:
                    reason_code = ReasonCode.REDOS_RISK.value
                    prior_feedback = [(ReasonCode.REDOS_RISK.value, "/ops/0")]
                else:
                    failed_gates = [
                        (f"gate_{gk}_failed", f"/gates/{gk}")
                        for gk, gval in search_gate.gate_report.get("gates", {}).items()
                        if isinstance(gval, dict) and gval.get("status") == "False"
                    ]
                    prior_feedback = failed_gates or [(ReasonCode.SCHEMA_VIOLATION.value, "/ops")]

            # Evaluate held_out ONCE on the search_pass winner (never retry on held-out failure!).
            if winning_candidate is not None:
                (
                    win_attempt,
                    win_proposal,
                    win_proposal_sha,
                    win_cand_pipe,
                    win_cand_sha,
                    win_model_sha,
                    win_prompt_sha,
                ) = winning_candidate
                held_gate = evaluate_candidate(
                    job_id=job_id,
                    attempt_no=win_attempt,
                    method="c4",
                    scope="held_out",
                    bundle=bundle,
                    proposal=win_proposal,
                    proposal_sha256=win_proposal_sha,
                    candidate_pipeline=win_cand_pipe,
                    candidate_sha256=win_cand_sha,
                    es_read=es_read,
                    rsigma=rsigma,
                    schemas=schemas,
                    cas=cas,
                    config=config,
                    model_sha256=win_model_sha,
                    prompt_sha256=win_prompt_sha,
                    environment_sha256=env_sha256,
                    bundle_sha256=bundle_sha256,
                )
                gate_res = held_gate
                rsigma_is_mock = held_gate.rsigma_is_mock
                c6_sim_ms = round((c6_sim_ms or 0.0) + float(held_gate.timings_ms["c6_sim_ms"]), 3)
                c6_g5_ms = round((c6_g5_ms or 0.0) + float(held_gate.timings_ms["c6_g5_ms"]), 3)
                c6_rsigma_ms = round(
                    (c6_rsigma_ms or 0.0) + float(held_gate.timings_ms["c6_rsigma_ms"]),
                    3,
                )
                cas_digests.extend(
                    [held_gate.replay_report_sha256, held_gate.gate_report_sha256]
                )
                if held_gate.inconclusive:
                    outcome = "failed"
                    final_job_state = "failed"
                    reason_code = ReasonCode.INCONCLUSIVE.value
                elif held_gate.overall_pass and held_gate.receipt_sha256 is not None:
                    cas_digests.append(held_gate.receipt_sha256)
                    db.record_receipt(held_gate.receipt_sha256, win_proposal_sha)
                    outcome = "passed"
                    final_job_state = "awaiting_review"
                    reason_code = None
                else:
                    outcome = "gates_failed"
                    final_job_state = "gates_failed"
                    if held_gate.redos_timed_out:
                        reason_code = ReasonCode.REDOS_RISK.value

    except WorkbenchError as exc:
        rc_sha = exc.context.get("repair_case_sha256")
        if isinstance(rc_sha, str) and rc_sha:
            cas_digests.append(rc_sha)
        outcome = "failed"
        final_job_state = "failed"
        reason_code = exc.reason_code.value

    c5_ms_rounded = round(c5_ms, 3)
    phase_sum = sum(
        v
        for v in (
            c2_ms,
            c3_ms,
            c4_prefill_ms,
            c4_decode_ms,
            c5_ms_rounded,
            c6_sim_ms,
            c6_g5_ms,
            c6_rsigma_ms,
        )
        if v is not None
    )
    total_ms = round(max((time.perf_counter() - t_job_start) * 1000.0, phase_sum), 3)

    # Transition SQLite job cleanly (reason_code strictly NULL unless state == "failed")
    job_rc = reason_code if final_job_state == "failed" else None
    if final_job_state == "failed" and job_rc not in {
        "dependency_error",
        "interrupted",
        "c4_timeout",
        "job_budget",
        "inconclusive",
        "memory_ceiling",
        "case_too_long",
    }:
        job_rc = ReasonCode.DEPENDENCY_ERROR.value

    ttft_ms = c4_prefill_ms if c4_prefill_ms is not None else 0.0
    itl_ms = (
        round(c4_decode_ms / completion_tokens, 3)
        if (c4_decode_ms is not None and completion_tokens > 0)
        else 0.0
    )

    gates = gate_res.gate_report.get("gates", {}) if gate_res is not None else {}
    g1_st = str(gates.get("g1", {}).get("status", "N/A"))
    g2_st = str(gates.get("g2", {}).get("status", "N/A"))
    g3_st = str(gates.get("g3", {}).get("status", "N/A"))
    g4_st = str(gates.get("g4", {}).get("status", "N/A"))
    g5_st = str(gates.get("g5", {}).get("status", "N/A"))
    g6_st = str(gates.get("g6", {}).get("status", "N/A"))
    field_f1 = gates.get("g2", {}).get("field_f1")

    adapter_is_mock = bool(es_adapter.meta.is_mock or llm.meta.is_mock)
    timings = empty_timings_ms(
        total_ms=total_ms,
        c2_ms=c2_ms,
        c3_ms=c3_ms,
        c4_prefill_ms=c4_prefill_ms,
        c4_decode_ms=c4_decode_ms,
        c5_ms=round(c5_ms, 3),
        c6_sim_ms=c6_sim_ms,
        c6_g5_ms=c6_g5_ms,
        c6_rsigma_ms=c6_rsigma_ms,
        c9_ms=None,
    )
    tokens_obj = (
        {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": total_tokens,
        }
        if method == "c4" and attempts_used > 0
        else None
    )

    with db.write_tx() as conn:
        db.transition_job(job_id, "running", final_job_state, job_rc, conn=conn)
        outbox.append_in_tx(
            conn,
            {
                "job_id": job_id,
                "producer": "Evaluator",
                "step": f"benchmark_{arm}",
                "commit_sha": commit_sha,
                "bundle_sha256": bundle_sha256,
                "environment_sha256": env_sha256,
                "model_sha256": model_sha_used,
                "method": method,
                "mode": "benchmark",
                "seed": config.global_seed,
                "outcome": outcome,
                "raised_by": None,
                "reason_code": reason_code,
                "cas_digests": list(dict.fromkeys(cas_digests)),
                "tokens": tokens_obj,
                "timings_ms": timings,
                # Strictly boolean / numeric / null values in RunRecord v1.metrics!
                "metrics": {
                    "adapter_is_mock": adapter_is_mock,
                    "rsigma_is_mock": bool(rsigma_is_mock),
                    "overall_pass": outcome == "passed",
                    "abstained": outcome == "abstained",
                    "attempts_used": attempts_used,
                    "b1_evals_used": b1_evals_used,
                    "field_f1": float(field_f1) if isinstance(field_f1, (int, float)) else None,
                    "ttft_ms": ttft_ms,
                    "itl_ms": itl_ms,
                },
            },
        )
    outbox.flush_pending()

    failure_cat = _classify_failure_category(
        outcome=outcome,
        gate_res=gate_res,
        c5_failed=c5_failed,
        reason_code=reason_code,
    )
    audit_rejected = 1 if (gate_res is not None and g6_st == "False") else 0

    return {
        "run_order": run_order,
        "job_id": job_id,
        "case_id": bundle.case_id,
        "slug": slug,
        "family": bundle.family or bundle.stream,
        "stream": bundle.stream,
        "drift_kind": bundle.drift_kind or "",
        "arm": arm,
        "method": method,
        "mode": "benchmark",
        "seed": config.global_seed,
        "adapter_mode": "mock" if adapter_is_mock else "live",
        "rsigma_mode": "mock" if rsigma_is_mock else "live",
        "outcome": outcome,
        "passed": 1 if outcome == "passed" else 0,
        "abstained": 1 if outcome == "abstained" else 0,
        "audit_rejected": audit_rejected,
        "failure_category": failure_cat,
        "reason_code": reason_code or "",
        "attempts_used": attempts_used,
        "b1_evals_used": b1_evals_used,
        "g1_status": g1_st,
        "g2_status": g2_st,
        "g3_status": g3_st,
        "g4_status": g4_st,
        "g5_status": g5_st,
        "g6_status": g6_st,
        "field_f1": "" if field_f1 is None else field_f1,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
        "ttft_ms": ttft_ms,
        "itl_ms": itl_ms,
        "c2_ms": c2_ms,
        "c3_ms": c3_ms,
        "c4_prefill_ms": "" if c4_prefill_ms is None else c4_prefill_ms,
        "c4_decode_ms": "" if c4_decode_ms is None else c4_decode_ms,
        "c5_ms": round(c5_ms, 3),
        "c6_sim_ms": "" if c6_sim_ms is None else c6_sim_ms,
        "c6_g5_ms": "" if c6_g5_ms is None else c6_g5_ms,
        "c6_rsigma_ms": "" if c6_rsigma_ms is None else c6_rsigma_ms,
        "c9_ms": "",
        "total_ms": total_ms,
    }


def _write_runs_csv(rows: list[dict[str, Any]], output_csv: Path) -> None:
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    with output_csv.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(RUNS_CSV_COLUMNS))
        writer.writeheader()
        for row in rows:
            writer.writerow({col: row.get(col, "") for col in RUNS_CSV_COLUMNS})


def run_paired_benchmark(
    *,
    cases_dir: Path,
    config: WorkbenchConfig,
    es_adapter: ESAdapter,
    llm: LLMAdapter,
    rsigma: RSigmaRunner,
    output_csv: Path,
    include_ablations: bool = True,
    summary_json: Path | None = None,
) -> PairedEvalSummary:
    """Execute paired C4 vs. B1 v1 benchmark (plus optional ablations) across all cases."""
    config.ensure_var_dirs()
    schemas = SchemaRegistry(config.specs_dir)
    db = Database(config.db_path, config.schema_sql_path)
    db.init_schema()
    cas = CASStore(config.cas_dir)
    outbox = OutboxWriter(
        db=db,
        records_path=config.records_path,
        lock_path=config.outbox_lock_path,
        schemas=schemas,
    )
    es_read = ESReadClient(es_adapter)
    model_profile = _load_model_profile(config)
    system_prompt = (
        config.prompt_path.read_text(encoding="utf-8")
        if config.prompt_path.is_file()
        else "Return strictly valid C4RawReply v1 JSON."
    )
    commit_sha = config.resolve_commit_sha()
    env_sha256 = resolve_environment_sha256(config)
    bundle_sha256 = compute_bundle_sha256(config, schemas)

    loaded_cases = _load_benchmark_cases(cases_dir, seed=config.global_seed)
    arms: list[str] = ["c4", "b1_v1"]
    if include_ablations:
        arms.extend(["c4_no_c3", "c4_no_retry"])

    all_rows: list[dict[str, Any]] = []
    run_counter = 0

    for _raw_case, bundle in loaded_cases:
        base_body = bundle.base_pipeline_body
        if not isinstance(base_body, dict):
            continue
        for arm in arms:
            run_counter += 1
            row = _execute_single_arm(
                run_order=run_counter,
                arm=arm,
                bundle=bundle,
                base_pipeline_body=base_body,
                es_adapter=es_adapter,
                es_read=es_read,
                llm=llm,
                rsigma=rsigma,
                db=db,
                cas=cas,
                outbox=outbox,
                schemas=schemas,
                config=config,
                model_profile=model_profile,
                system_prompt=system_prompt,
                commit_sha=commit_sha,
                env_sha256=env_sha256,
                bundle_sha256=bundle_sha256,
            )
            all_rows.append(row)

    _write_runs_csv(all_rows, output_csv)

    # Aggregate paired C4 vs B1 v1 statistics clustered by family
    c4_rows = {str(r["case_id"]): r for r in all_rows if r["arm"] == "c4"}
    b1_rows = {str(r["case_id"]): r for r in all_rows if r["arm"] == "b1_v1"}

    c4_by_cluster: dict[str, list[float]] = {}
    b1_by_cluster: dict[str, list[float]] = {}
    diff_by_cluster: dict[str, list[float]] = {}

    c4_pass_count = 0
    b1_pass_count = 0
    paired_case_count = 0

    for cid in sorted(c4_rows.keys()):
        if cid not in b1_rows:
            continue
        r_c4 = c4_rows[cid]
        r_b1 = b1_rows[cid]
        fam = str(r_c4["family"])
        p_c4 = float(r_c4["passed"])
        p_b1 = float(r_b1["passed"])
        c4_by_cluster.setdefault(fam, []).append(p_c4)
        b1_by_cluster.setdefault(fam, []).append(p_b1)
        diff_by_cluster.setdefault(fam, []).append(p_c4 - p_b1)
        c4_pass_count += int(r_c4["passed"])
        b1_pass_count += int(r_b1["passed"])
        paired_case_count += 1

    c4_ci = cluster_bootstrap_ci(c4_by_cluster, n_reps=10000, seed=config.global_seed)
    b1_ci = cluster_bootstrap_ci(b1_by_cluster, n_reps=10000, seed=config.global_seed)
    gain_ci = cluster_bootstrap_ci(diff_by_cluster, n_reps=10000, seed=config.global_seed)
    c4_wil = wilson_ci(c4_pass_count, paired_case_count)
    b1_wil = wilson_ci(b1_pass_count, paired_case_count)
    mde_80 = compute_mde_80(paired_case_count, b1_ci.point)
    verdict = symmetric_verdict(c4_ci, gain_ci)

    # Failure taxonomy & 3-axis Pareto frontier across all arms
    failure_taxonomy: dict[str, dict[str, int]] = {}
    pareto_summary: list[dict[str, Any]] = []
    ablation_summary: dict[str, dict[str, Any]] = {}

    for arm in arms:
        arm_rows = [r for r in all_rows if r["arm"] == arm]
        tax: dict[str, int] = {}
        for r in arm_rows:
            cat = str(r["failure_category"])
            tax[cat] = tax.get(cat, 0) + 1
        failure_taxonomy[arm] = dict(sorted(tax.items()))

        n_arm = len(arm_rows)
        n_pass = sum(int(r["passed"]) for r in arm_rows)
        n_abstain = sum(int(r["abstained"]) for r in arm_rows)
        n_audit_rej = sum(int(r["audit_rejected"]) for r in arm_rows)
        latencies = sorted(float(r["total_ms"]) for r in arm_rows)
        p50 = round(_percentile(latencies, 0.50), 3) if latencies else 0.0
        p95 = round(_percentile(latencies, 0.95), 3) if latencies else 0.0
        max_lat = round(max(latencies), 3) if latencies else 0.0
        wil = wilson_ci(n_pass, n_arm)

        pareto_entry = {
            "arm": arm,
            "n_cases": n_arm,
            "passed_count": n_pass,
            "audited_pass_rate": round(n_pass / n_arm, 6) if n_arm else 0.0,
            "wilson_ci_lo": wil.ci_lo,
            "wilson_ci_hi": wil.ci_hi,
            "p50_latency_ms": p50,
            "p95_latency_ms": p95,
            "max_latency_ms": max_lat,
            "audit_reject_rate": round(n_audit_rej / n_arm, 6) if n_arm else 0.0,
            "abstain_rate": round(n_abstain / n_arm, 6) if n_arm else 0.0,
        }
        pareto_summary.append(pareto_entry)
        ablation_summary[arm] = pareto_entry

    adapter_mode_str = "mock" if (es_adapter.meta.is_mock or llm.meta.is_mock) else "live"
    rsigma_mode_str = (
        "mock"
        if any(r.get("rsigma_mode") == "mock" for r in all_rows)
        else "live"
    )

    summary = PairedEvalSummary(
        c4_rate=c4_ci,
        b1_rate=b1_ci,
        paired_gain=gain_ci,
        mde_80=mde_80,
        verdict=verdict,
        per_case_rows=all_rows,
        c4_wilson=c4_wil,
        b1_wilson=b1_wil,
        failure_taxonomy=failure_taxonomy,
        pareto_summary=pareto_summary,
        ablation_summary=ablation_summary,
        adapter_mode=adapter_mode_str,
        rsigma_mode=rsigma_mode_str,
        seed=config.global_seed,
    )
    if summary_json is not None:
        write_eval_summary_json(summary, summary_json)

    return summary


__all__ = [
    "RUNS_CSV_COLUMNS",
    "BootstrapCI",
    "PairedEvalSummary",
    "WilsonCI",
    "cluster_bootstrap_ci",
    "compute_mde_80",
    "run_paired_benchmark",
    "symmetric_verdict",
    "wilson_ci",
    "write_eval_summary_json",
]
