"""Layer 4 paired C4 vs. B1 v1 benchmark evaluator, cluster bootstrap & MDE engine.

Executes all benchmark cases in deterministic seeded order across primary arms
(`c4`, `b1_v1`) and optional dev ablations (`c4_no_c3`, `c4_no_retry`) by
delegating every arm execution directly to `RepairWorker.run_benchmark_arm_job`
(`EVAL -> WRK`), persists schema-valid `RunRecord v1` entries (boolean/numeric
metrics only) through the SQLite transactional outbox, projects flat `runs.csv`,
and computes 10,000-replicate family-cluster bootstrap 95% CIs, Wilson score
intervals, 80%-power MDE, symmetric ADR-033 verdicts, failure taxonomy, and
3-axis Pareto frontier summary (`eval_summary.json`).
"""

from __future__ import annotations

import copy
import csv
import json
import logging
import math
import random
import statistics
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from parser_repair.adapters.base import ESAdapter, LLMAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core.c2_store import CaseBundle
from parser_repair.core.c6_c7_gates import (
    GateEvalResult,
    compute_bundle_sha256,
    resolve_environment_sha256,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import SchemaRegistry, utc_now_iso
from parser_repair.core.worker import BenchmarkArmResult, RepairWorker

logger = logging.getLogger(__name__)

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
    "expected_abstention",
    "fixture_b1_expected_pass",
    "correct_abstention",
    "audit_rejected",
    "g6_rejected",
    "human_audit_rejected",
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
    """Case-weighted point estimate and 95% percentile interval resampling whole groups."""

    point: float
    ci_lo: float
    ci_hi: float
    n_clusters: int
    n_cases: int
    n_reps: int


@dataclass(frozen=True)
class WilsonCI:
    """Wilson score confidence interval for a binomial proportion."""

    k: int
    n: int
    point: float
    ci_lo: float
    ci_hi: float
    confidence: float


def _bootstrap_ci_to_dict(ci: BootstrapCI) -> dict[str, Any]:
    """Serialize a `BootstrapCI` dataclass to a plain JSON-safe dictionary."""
    return {
        "point": ci.point,
        "ci_lo": ci.ci_lo,
        "ci_hi": ci.ci_hi,
        "n_clusters": ci.n_clusters,
        "n_cases": ci.n_cases,
        "n_reps": ci.n_reps,
    }


def _wilson_ci_to_dict(ci: WilsonCI | None) -> dict[str, Any] | None:
    """Serialize an optional `WilsonCI` dataclass to a plain JSON-safe dictionary."""
    if ci is None:
        return None
    return {
        "k": ci.k,
        "n": ci.n,
        "point": ci.point,
        "ci_lo": ci.ci_lo,
        "ci_hi": ci.ci_hi,
        "confidence": ci.confidence,
    }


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
    verdict_reason: str = ""
    observed_direction: str = "tie"
    study_kind: str = "scripted_smoke_test"
    paired_mde_80: float | None = None
    require_min_cases: int = 30
    mde_80_unclamped: float = 0.0
    mde_80_reachable: bool = False
    mcnemar_exact: dict[str, int | float] = field(default_factory=dict)
    cluster_sign_test: dict[str, int | float] = field(default_factory=dict)
    arm_bootstrap_cis: dict[str, BootstrapCI] = field(default_factory=dict)
    g6_rejected: int = 0
    human_audit_rejected: int | None = None
    human_audit_pending: bool = True

    def to_summary_dict(self) -> dict[str, Any]:
        """Serialize complete estimation-first summary for `artifacts/eval_summary.json`."""
        return {
            "schema": "EvalSummary v1",
            "created_at": utc_now_iso(),
            "adapter_mode": self.adapter_mode,
            "rsigma_mode": self.rsigma_mode,
            "seed": self.seed,
            "verdict": self.verdict,
            "verdict_reason": self.verdict_reason,
            "observed_direction": self.observed_direction,
            "study_kind": self.study_kind,
            "ablation_notes": {
                "c4_no_c3": "Removes both localisation hints and visibility of other processors.",
                "c4_no_retry": "Replay-only retry effects are scripted in Tier 1.",
                "b1_fixture_expected_pass": "Descriptive slice labelled by fixture authors. "
                "It does not establish prospective baseline competence.",
            },
            "formal_prerequisites": {
                "complete_primary_pair_audits": None,
                "gold_audited_before_unblinding": None,
                "all_must_reject_controls_rejected": None,
                "nonempty_prospective_b1_competence_set_passed": None,
                "calibrated_intervals": None,
                "all_adapters_live": self.adapter_mode == "live" and self.rsigma_mode == "live",
            },
            "paired_mde_80": self.paired_mde_80,
            "paired_mde_method": "Exact conditional McNemar, observed discordance held fixed; "
            "independent pairs assumed. Null means 80% power is unreachable.",
            "mde_80_method": "Legacy unpaired normal approximation, clamped to feasible gain.",
            "require_min_cases": self.require_min_cases,
            "mde_80": self.mde_80,
            "mde_80_unclamped": self.mde_80_unclamped,
            "mde_80_reachable": self.mde_80_reachable,
            "mcnemar_exact": dict(self.mcnemar_exact),
            "cluster_sign_test": dict(self.cluster_sign_test),
            "g6_rejected": self.g6_rejected,
            "human_audit_rejected": self.human_audit_rejected,
            "human_audit_pending": self.human_audit_pending,
            "c4_rate": _bootstrap_ci_to_dict(self.c4_rate),
            "b1_rate": _bootstrap_ci_to_dict(self.b1_rate),
            "paired_gain": _bootstrap_ci_to_dict(self.paired_gain),
            "arm_bootstrap_cis": {
                arm: _bootstrap_ci_to_dict(ci) for arm, ci in self.arm_bootstrap_cis.items()
            },
            "c4_wilson": _wilson_ci_to_dict(self.c4_wilson),
            "b1_wilson": _wilson_ci_to_dict(self.b1_wilson),
            "failure_taxonomy": self.failure_taxonomy,
            "pareto_summary": self.pareto_summary,
            "ablation_summary": self.ablation_summary,
            "total_rows": len(self.per_case_rows),
        }


def wilson_ci(k: int, n: int, *, confidence: float = 0.95) -> WilsonCI:
    """Compute the Wilson score confidence interval for `k` successes in `n` trials."""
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
    """Compute linear-interpolated quantile `q` in `[0, 1]` over sorted floats."""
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
    """Resample labelled clusters with replacement to estimate a percentile 95% CI."""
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


def exact_two_sided_binomial_p(k_pos: int, k_neg: int) -> float:
    """Compute exact two-sided binomial p-value under H0: p = 0.5 for counts `(k_pos, k_neg)`."""
    pos = int(k_pos)
    neg = int(k_neg)
    if pos < 0 or neg < 0:
        raise ValueError(f"Binomial counts must be non-negative: k_pos={pos}, k_neg={neg}")
    n = pos + neg
    if n == 0:
        return 1.0
    m = min(pos, neg)
    tail_num = sum(math.comb(n, k) for k in range(m + 1))
    p_val = min(1.0, (2 * tail_num) / (1 << n))
    return round(p_val, 6)


def _binary_outcome(value: object) -> int:
    """Accept binary observations from runtime rows and CSV without truncating other values."""
    if isinstance(value, (int, float, str)) and value in (0, 1, "0", "1"):
        return int(value)
    raise ValueError("A paired pass outcome must be binary (0 or 1)")


def mcnemar_exact_test(
    c4_outcomes: Sequence[int | float | bool],
    b1_outcomes: Sequence[int | float | bool],
) -> dict[str, int | float]:
    """Compute exact two-sided McNemar test on paired binary `(C4, B1 v1)` outcomes."""
    if len(c4_outcomes) != len(b1_outcomes):
        raise ValueError(
            f"Paired outcome lengths must match: {len(c4_outcomes)} != {len(b1_outcomes)}"
        )
    b_c4_only = 0
    c_b1_only = 0
    for c4_val, b1_val in zip(c4_outcomes, b1_outcomes, strict=True):
        c4_pass = _binary_outcome(c4_val)
        b1_pass = _binary_outcome(b1_val)
        if c4_pass and not b1_pass:
            b_c4_only += 1
        elif b1_pass and not c4_pass:
            c_b1_only += 1
    return {
        "b_c4_only": b_c4_only,
        "c_b1_only": c_b1_only,
        "p_value": exact_two_sided_binomial_p(b_c4_only, c_b1_only),
    }


def cluster_sign_test(
    diff_by_cluster: dict[str, list[float]],
) -> dict[str, int | float]:
    """Compute a two-sided sign test on nonzero cluster sums of paired C4 minus B1."""
    pos_clusters = 0
    neg_clusters = 0
    tied_clusters = 0
    for cid in sorted(diff_by_cluster.keys()):
        diffs = diff_by_cluster[cid]
        if not diffs:
            continue
        net = sum(float(v) for v in diffs)
        if net > 1e-12:
            pos_clusters += 1
        elif net < -1e-12:
            neg_clusters += 1
        else:
            tied_clusters += 1
    return {
        "pos_clusters": pos_clusters,
        "neg_clusters": neg_clusters,
        "tied_clusters": tied_clusters,
        "p_value": exact_two_sided_binomial_p(pos_clusters, neg_clusters),
    }


def compute_mde_80_details(n_cases: int, baseline_rate: float) -> tuple[float, float, bool]:
    """Compute `(mde_80_clamped, mde_80_unclamped, mde_80_reachable)` at 80% power (alpha=0.05).

    - `mde_80_unclamped` reports the unclamped normal-approximation MDE delta.
    - `mde_80_clamped` clamps delta to `[0.0, max(0.0, 1.0 - p0)]` so `p0 + mde_80 <= 1.0`.
    - `mde_80_reachable` is `False` whenever `delta > 1.0 - p0` (or `n_cases <= 0`).
    """
    if n_cases <= 0:
        return 1.0, 1.0, False
    raw_rate = float(baseline_rate)
    if not math.isfinite(raw_rate):
        return 1.0, 1.0, False
    raw_p0 = min(max(raw_rate, 0.0), 1.0)
    max_feasible = max(0.0, 1.0 - raw_p0)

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

    unclamped = round(max(delta, 0.0), 6)
    reachable = bool(max_feasible > 0.0 and delta <= max_feasible + 1e-9)
    clamped = round(min(max(delta, 0.0), max_feasible), 6)
    return clamped, unclamped, reachable


def compute_mde_80(n_cases: int, baseline_rate: float) -> float:
    """Compute two-sided 80%-power Minimum Detectable Effect (alpha=0.05) at `n_cases`.

    Clamps the returned MDE cleanly to `[0.0, max(0.0, 1.0 - p0)]` for `n_cases > 0`
    so `p0 + mde_80` never exceeds `1.0`.
    """
    clamped, _unclamped, _reachable = compute_mde_80_details(n_cases, baseline_rate)
    return clamped


def paired_conditional_mde(n_pairs: int, discordant: int) -> float | None:
    """Minimum net gain at 80% power for two-sided exact McNemar at fixed discordance."""
    if not 0 <= discordant <= n_pairs:
        raise ValueError("Discordant count is outside pair count")
    if discordant < 6:
        return None
    # Exact equal-tailed binomial rejection region at alpha=.05, using integer arithmetic.
    tail = 0
    cutoff = -1
    for k in range(discordant // 2 + 1):
        tail += math.comb(discordant, k)
        if 40 * tail > 2**discordant:
            break
        cutoff = k
    if cutoff < 0:
        return None
    lo, hi = 0.5, 1.0
    for _ in range(48):
        prob = (lo + hi) / 2
        # Log masses avoid overflow for large corpora.
        log_p, log_q = math.log(prob), math.log1p(-prob)
        power = sum(
            math.exp(math.lgamma(discordant + 1) - math.lgamma(k + 1)
                     - math.lgamma(discordant - k + 1) + k * log_p + (discordant - k) * log_q)
            for i in range(cutoff + 1) for k in (i, discordant - i)
        )
        if power < 0.80:
            lo = prob
        else:
            hi = prob
    return round((2 * hi - 1) * discordant / n_pairs, 6)


@dataclass(frozen=True)
class VerdictEvidence:
    """Prospectively collected evidence for applying the rule to audited primary outcomes."""

    audited_pairs: int
    gold_audited_before_unblinding: bool
    must_reject_controls: int
    controls_rejected: int
    eligible_prospective_b1_cases: int
    eligible_b1_passes: int
    all_adapters_live: bool
    intervals_calibrated: bool


def symmetric_verdict_reason(
    c4_ci: BootstrapCI,
    gain_ci: BootstrapCI,
    *,
    require_min_cases: int = 30,
    check_set_gain: float | None = None,
    evidence: VerdictEvidence | None = None,
) -> str:
    """Apply proposal section 13.2 to audited rates with their supporting evidence."""
    if c4_ci.n_cases <= 0 or gain_ci.n_cases <= 0:
        return "empty_corpus"
    if c4_ci.n_clusters < 2 or gain_ci.n_clusters < 2:
        return "below_min_clusters_k2"
    min_req = max(30, require_min_cases)
    if c4_ci.n_cases < min_req or gain_ci.n_cases < min_req:
        return f"below_min_cases_n{min_req}"
    if evidence is None:
        return "audit_and_controls_unverified"
    if not evidence.all_adapters_live:
        return "simulated_adapters"
    if not (evidence.audited_pairs == c4_ci.n_cases == gain_ci.n_cases):
        return "incomplete_primary_pair_audits"
    if not evidence.gold_audited_before_unblinding:
        return "missing_prospective_gold_audit"
    if not (evidence.must_reject_controls > 0
            and evidence.controls_rejected == evidence.must_reject_controls):
        return "must_reject_controls_unverified"
    if not (evidence.eligible_prospective_b1_cases > 0
            and evidence.eligible_b1_passes == evidence.eligible_prospective_b1_cases):
        return "baseline_competence_unverified"
    if not evidence.intervals_calibrated:
        return "uncalibrated_intervals"
    if check_set_gain is None or not math.isfinite(check_set_gain):
        return "missing_post_cutoff_check"
    if c4_ci.ci_hi < 0.40 or gain_ci.ci_hi < 0.15:
        return "upper_bound_below_adoption_threshold"
    if c4_ci.point >= 0.40 and gain_ci.point >= 0.15 and gain_ci.ci_lo > 0.0:
        return "adr033_positive_clauses_met" if check_set_gain > 0 else "check_set_gain_veto"
    return "ci_straddles_thresholds"


def symmetric_verdict(
    c4_ci: BootstrapCI,
    gain_ci: BootstrapCI,
    *,
    require_min_cases: int = 30,
    check_set_gain: float | None = None,
    evidence: VerdictEvidence | None = None,
) -> Literal["Positive", "Inconclusive", "Negative"]:
    """Return the formal adoption verdict after checking all prerequisites."""
    reason = symmetric_verdict_reason(
        c4_ci, gain_ci, require_min_cases=require_min_cases, check_set_gain=check_set_gain,
        evidence=evidence,
    )
    if reason == "adr033_positive_clauses_met":
        return "Positive"
    if reason == "upper_bound_below_adoption_threshold":
        return "Negative"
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
    """Load the configured model profile from `configs/model.lock.json` or fallback defaults."""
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
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        entries = manifest.get("cases")
        if not isinstance(entries, list) or manifest.get("total_cases", len(entries)) != len(
            entries
        ):
            raise ValueError("Benchmark manifest has an invalid case count")
        case_files = []
        expected_metadata: dict[Path, dict[str, Any]] = {}
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("file"), str):
                raise ValueError("Benchmark manifest entry requires a case file")
            fp = (cases_dir / entry["file"]).resolve()
            if fp in expected_metadata or not fp.is_relative_to(cases_dir.resolve()):
                raise ValueError("Duplicate or out-of-directory benchmark manifest path")
            if not fp.is_file():
                raise ValueError("A case declared in the benchmark manifest is missing")
            case_files.append(fp)
            expected_metadata[fp] = entry
    else:
        case_files = sorted(cases_dir.glob("case_*.json"))
        expected_metadata = {}

    loaded: list[tuple[dict[str, Any], CaseBundle]] = []
    seen_cases: set[str] = set()
    for fp in case_files:
        raw = json.loads(fp.read_text(encoding="utf-8"))
        entry = expected_metadata.get(fp, {})
        if any(
            entry[key] != raw.get(key) for key in ("case_id", "family", "stream") if key in entry
        ):
            raise ValueError("Benchmark case identity disagrees with its manifest")
        if raw["case_id"] in seen_cases:
            raise ValueError("Benchmark fixture contains a duplicate case ID")
        seen_cases.add(raw["case_id"])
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
    """Classify a single arm execution into a mutually exclusive taxonomy bucket."""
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


def _project_arm_row(
    *,
    run_order: int,
    arm: str,
    method: Literal["c4", "b1_v1"],
    bundle: CaseBundle,
    result: BenchmarkArmResult,
    seed: int,
) -> dict[str, Any]:
    """Project a `RepairWorker` benchmark arm result into a flat `runs.csv` row dict."""
    gate_res = result.gate_res
    gates = gate_res.gate_report.get("gates", {}) if gate_res is not None else {}
    g1_st = str(gates.get("g1", {}).get("status", "N/A"))
    g2_st = str(gates.get("g2", {}).get("status", "N/A"))
    g3_st = str(gates.get("g3", {}).get("status", "N/A"))
    g4_st = str(gates.get("g4", {}).get("status", "N/A"))
    g5_st = str(gates.get("g5", {}).get("status", "N/A"))
    g6_st = str(gates.get("g6", {}).get("status", "N/A"))
    field_f1 = gates.get("g2", {}).get("field_f1")

    failure_cat = _classify_failure_category(
        outcome=result.outcome,
        gate_res=gate_res,
        c5_failed=result.c5_failed,
        reason_code=result.reason_code,
    )
    g6_rejected = 1 if (gate_res is not None and g6_st == "False") else 0
    slug = bundle.slug or bundle.case_id
    # Use the pre-labelled scope of the task for both arms. A B1 search-budget abstention
    # on an in-scope repair is a miss even if the fixture predicted it.
    expected_abstention = (
        None if bundle.expected_c4_outcome is None else bundle.expected_c4_outcome == "abstain"
    )

    return {
        "run_order": run_order,
        "job_id": result.job.job_id,
        "case_id": bundle.case_id,
        "slug": slug,
        "family": bundle.family or bundle.stream,
        "stream": bundle.stream,
        "drift_kind": bundle.drift_kind or "",
        "arm": arm,
        "method": method,
        "mode": "benchmark",
        "seed": seed,
        "adapter_mode": "mock" if result.adapter_is_mock else "live",
        "rsigma_mode": "mock" if result.rsigma_is_mock else "live",
        "outcome": result.outcome,
        "passed": 1 if result.outcome == "passed" else 0,
        "abstained": 1 if result.outcome == "abstained" else 0,
        "expected_abstention": expected_abstention,
        "fixture_b1_expected_pass": (
            None if bundle.expected_b1_outcome is None else bundle.expected_b1_outcome == "pass"
        ),
        "correct_abstention": (
            None if expected_abstention is None else expected_abstention
            and result.outcome == "abstained"
        ),
        "audit_rejected": None,
        "g6_rejected": g6_rejected,
        "human_audit_rejected": None,
        "failure_category": failure_cat,
        "reason_code": result.reason_code or "",
        "attempts_used": result.attempts_used,
        "b1_evals_used": result.b1_evals_used,
        "g1_status": g1_st,
        "g2_status": g2_st,
        "g3_status": g3_st,
        "g4_status": g4_st,
        "g5_status": g5_st,
        "g6_status": g6_st,
        "field_f1": "" if field_f1 is None else field_f1,
        "prompt_tokens": result.prompt_tokens,
        "completion_tokens": result.completion_tokens,
        "total_tokens": result.total_tokens,
        "ttft_ms": result.ttft_ms,
        "itl_ms": result.itl_ms,
        "c2_ms": result.c2_ms,
        "c3_ms": result.c3_ms,
        "c4_prefill_ms": "" if result.c4_prefill_ms is None else result.c4_prefill_ms,
        "c4_decode_ms": "" if result.c4_decode_ms is None else result.c4_decode_ms,
        "c5_ms": result.c5_ms,
        "c6_sim_ms": "" if result.c6_sim_ms is None else result.c6_sim_ms,
        "c6_g5_ms": "" if result.c6_g5_ms is None else result.c6_g5_ms,
        "c6_rsigma_ms": "" if result.c6_rsigma_ms is None else result.c6_rsigma_ms,
        "c9_ms": "",
        "total_ms": result.total_ms,
    }


def _build_arm_workers(
    *,
    arms: Sequence[str],
    config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    es_adapter: ESAdapter,
    es_read: ESReadClient,
    llm: LLMAdapter,
    rsigma: RSigmaRunner,
) -> dict[str, RepairWorker]:
    """Construct `RepairWorker` instances with exact per-arm ablation switches (`EVAL -> WRK`)."""
    workers: dict[str, RepairWorker] = {}
    for arm in arms:
        workers[arm] = RepairWorker(
            config=config,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            es_adapter=es_adapter,
            es_read=es_read,
            llm=llm,
            rsigma=rsigma,
            ablation_disable_c3=(arm == "c4_no_c3"),
            ablation_disable_retry=(arm == "c4_no_retry"),
        )
    return workers


def _write_runs_csv(rows: list[dict[str, Any]], output_csv: Path) -> None:
    """Write flat `runs.csv` matching `RUNS_CSV_COLUMNS` exactly."""
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    with output_csv.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(RUNS_CSV_COLUMNS))
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    col: ("" if row.get(col) is None else row.get(col, ""))
                    for col in RUNS_CSV_COLUMNS
                }
            )


def validated_primary_pairs(
    rows: Sequence[dict[str, Any]], *, arms: Sequence[str] | None = None,
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Validate a complete case-by-arm panel and return ordered C4 and B1 pairs.

    A legacy row may omit the stream column when all arms for its case omit it.
    Optional ablations must cover the same cases when requested or present.
    """
    expected = {"c4", "b1_v1"} | set(arms or ())
    panel: dict[str, dict[str, dict[str, Any]]] = {}
    for row in rows:
        arm, case_id, family = (row.get(key) for key in ("arm", "case_id", "family"))
        if not isinstance(arm, str) or not isinstance(case_id, str) or not case_id.strip():
            raise ValueError("Each benchmark row requires an arm and case ID")
        if not isinstance(family, str) or not family.strip():
            raise ValueError("Each benchmark row requires a family")
        stream = row.get("stream")
        if stream is not None and (not isinstance(stream, str) or not stream.strip()):
            raise ValueError("A supplied benchmark stream must have a label")
        if arm not in {"c4", "b1_v1", "c4_no_c3", "c4_no_retry"}:
            raise ValueError("Unrecognized benchmark arm")
        if arms is None:
            expected.add(arm)
        _binary_outcome(row.get("passed"))
        case = panel.setdefault(case_id, {})
        if arm in case:
            raise ValueError("Duplicate benchmark arm for a case")
        case[arm] = row

    pairs = []
    for case_id in sorted(panel):
        case = panel[case_id]
        if set(case) != expected:
            raise ValueError("Incomplete or unexpected benchmark arms for a case")
        primary = case["c4"]
        for row in case.values():
            if row["family"] != primary["family"] or row.get("stream") != primary.get("stream"):
                raise ValueError("Paired benchmark rows disagree on family or stream")
        pairs.append((primary, case["b1_v1"]))
    return pairs


def _aggregate_paired_stats(
    all_rows: list[dict[str, Any]],
    *,
    seed: int,
    arms: Sequence[str] | None = None,
) -> tuple[
    BootstrapCI,
    BootstrapCI,
    BootstrapCI,
    WilsonCI,
    WilsonCI,
    int,
    dict[str, int | float],
    dict[str, int | float],
]:
    """Compute paired C4 vs B1 v1 cluster bootstrap CIs, Wilson CIs, McNemar, and sign test."""
    c4_by_cluster: dict[str, list[float]] = {}
    b1_by_cluster: dict[str, list[float]] = {}
    diff_by_cluster: dict[str, list[float]] = {}
    c4_paired_vals: list[int] = []
    b1_paired_vals: list[int] = []
    c4_pass_count = 0
    b1_pass_count = 0
    paired_case_count = 0

    for r_c4, r_b1 in validated_primary_pairs(all_rows, arms=arms):
        fam = str(r_c4["family"])
        p_c4 = float(r_c4["passed"])
        p_b1 = float(r_b1["passed"])
        c4_by_cluster.setdefault(fam, []).append(p_c4)
        b1_by_cluster.setdefault(fam, []).append(p_b1)
        diff_by_cluster.setdefault(fam, []).append(p_c4 - p_b1)
        c4_paired_vals.append(int(r_c4["passed"]))
        b1_paired_vals.append(int(r_b1["passed"]))
        c4_pass_count += int(r_c4["passed"])
        b1_pass_count += int(r_b1["passed"])
        paired_case_count += 1

    c4_ci = cluster_bootstrap_ci(c4_by_cluster, n_reps=10000, seed=seed)
    b1_ci = cluster_bootstrap_ci(b1_by_cluster, n_reps=10000, seed=seed)
    gain_ci = cluster_bootstrap_ci(diff_by_cluster, n_reps=10000, seed=seed)
    c4_wil = wilson_ci(c4_pass_count, paired_case_count)
    b1_wil = wilson_ci(b1_pass_count, paired_case_count)
    mcnemar_res = mcnemar_exact_test(c4_paired_vals, b1_paired_vals)
    sign_res = cluster_sign_test(diff_by_cluster)
    return (c4_ci, b1_ci, gain_ci, c4_wil, b1_wil, paired_case_count, mcnemar_res, sign_res)


def _build_arm_summaries(
    *,
    arms: Sequence[str],
    all_rows: list[dict[str, Any]],
    c4_ci: BootstrapCI,
    b1_ci: BootstrapCI,
    seed: int,
) -> tuple[
    dict[str, BootstrapCI],
    dict[str, dict[str, int]],
    list[dict[str, Any]],
    dict[str, dict[str, Any]],
    int,
]:
    """Compute per-arm 10k bootstrap CIs, failure taxonomy, Pareto frontier, and G6 counts."""
    arm_bootstrap_cis: dict[str, BootstrapCI] = {"c4": c4_ci, "b1_v1": b1_ci}
    failure_taxonomy: dict[str, dict[str, int]] = {}
    pareto_summary: list[dict[str, Any]] = []
    ablation_summary: dict[str, dict[str, Any]] = {}
    total_g6_rejected = 0

    for arm in arms:
        arm_rows = [r for r in all_rows if r["arm"] == arm]
        if arm not in arm_bootstrap_cis:
            arm_rows_by_cid = {str(r["case_id"]): r for r in arm_rows}
            arm_by_cluster: dict[str, list[float]] = {}
            for cid in sorted(arm_rows_by_cid.keys()):
                row_a = arm_rows_by_cid[cid]
                arm_by_cluster.setdefault(str(row_a["family"]), []).append(float(row_a["passed"]))
            arm_bootstrap_cis[arm] = cluster_bootstrap_ci(
                arm_by_cluster,
                n_reps=10000,
                seed=seed,
            )
        arm_ci = arm_bootstrap_cis[arm]

        tax: dict[str, int] = {}
        for r in arm_rows:
            cat = str(r["failure_category"])
            tax[cat] = tax.get(cat, 0) + 1
        failure_taxonomy[arm] = dict(sorted(tax.items()))

        n_arm = len(arm_rows)
        n_pass = sum(int(r["passed"]) for r in arm_rows)
        n_abstain = sum(int(r["abstained"]) for r in arm_rows)
        n_g6_rej = sum(int(r.get("g6_rejected", r.get("audit_rejected")) or 0) for r in arm_rows)
        total_g6_rejected += n_g6_rej
        latencies = sorted(float(r["total_ms"]) for r in arm_rows)
        p50 = round(_percentile(latencies, 0.50), 3) if latencies else 0.0
        p95 = round(_percentile(latencies, 0.95), 3) if latencies else 0.0
        max_lat = round(max(latencies), 3) if latencies else 0.0
        wil = wilson_ci(n_pass, n_arm)
        pass_rate = round(n_pass / n_arm, 6) if n_arm else 0.0
        g6_rej_rate = round(n_g6_rej / n_arm, 6) if n_arm else 0.0

        expected_b1_slice = [r for r in arm_rows if r.get("fixture_b1_expected_pass") is True]
        pareto_entry = {
            "arm": arm,
            "n_cases": n_arm,
            "passed_count": n_pass,
            "audited_pass_rate": None,
            "automated_gate_pass_rate": pass_rate,
            "bootstrap_ci_lo": arm_ci.ci_lo,
            "bootstrap_ci_hi": arm_ci.ci_hi,
            "wilson_ci_lo": wil.ci_lo,
            "wilson_ci_hi": wil.ci_hi,
            "p50_latency_ms": p50,
            "p95_latency_ms": p95,
            "max_latency_ms": max_lat,
            "audit_reject_rate": None,
            "g6_rejected": n_g6_rej,
            "g6_reject_rate": g6_rej_rate,
            "human_audit_rejected": None,
            "human_audit_pending": True,
            "expected_abstentions": sum(r.get("expected_abstention") is True for r in arm_rows),
            "correct_abstentions": sum(r.get("correct_abstention") is True for r in arm_rows),
            "b1_fixture_expected_pass_cases": len(expected_b1_slice),
            "gate_passes_on_b1_fixture_expected_pass_cases": sum(
                int(r["passed"]) for r in expected_b1_slice
            ),
            "abstain_rate": round(n_abstain / n_arm, 6) if n_arm else 0.0,
        }
        pareto_summary.append(pareto_entry)
        ablation_summary[arm] = pareto_entry

    return (
        arm_bootstrap_cis,
        failure_taxonomy,
        pareto_summary,
        ablation_summary,
        total_g6_rejected,
    )


def _execute_benchmark_cases(
    *,
    cases_dir: Path,
    arms: Sequence[str],
    config: WorkbenchConfig,
    es_adapter: ESAdapter,
    llm: LLMAdapter,
    rsigma: RSigmaRunner,
    model_profile: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Run all benchmark cases across `arms` via `RepairWorker` and project CSV rows."""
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
    model_profile = model_profile if model_profile is not None else _load_model_profile(config)
    system_prompt = (
        config.prompt_path.read_text(encoding="utf-8")
        if config.prompt_path.is_file()
        else "Return strictly valid C4RawReply v1 JSON."
    )
    env_sha256 = resolve_environment_sha256(config)
    bundle_sha256 = compute_bundle_sha256(config, schemas)

    loaded_cases = _load_benchmark_cases(cases_dir, seed=config.global_seed)
    arm_workers = _build_arm_workers(
        arms=arms,
        config=config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
        es_read=es_read,
        llm=llm,
        rsigma=rsigma,
    )

    all_rows: list[dict[str, Any]] = []
    run_counter = 0
    for _raw_case, bundle in loaded_cases:
        base_body = bundle.base_pipeline_body
        if not isinstance(base_body, dict):
            raise ValueError("A benchmark case requires a pipeline body")
        slug = bundle.slug or bundle.case_id
        for arm in arms:
            run_counter += 1
            method: Literal["c4", "b1_v1"] = "b1_v1" if arm == "b1_v1" else "c4"
            job_id = f"bench-{arm}-{slug}-{run_counter:02d}"
            result = arm_workers[arm].run_benchmark_arm_job(
                job_id=job_id,
                arm=arm,
                method=method,
                bundle=bundle,
                base_pipeline_body=base_body,
                model_profile=model_profile,
                system_prompt=system_prompt,
                env_sha256=env_sha256,
                bundle_sha256=bundle_sha256,
            )
            all_rows.append(
                _project_arm_row(
                    run_order=run_counter,
                    arm=arm,
                    method=method,
                    bundle=bundle,
                    result=result,
                    seed=config.global_seed,
                )
            )
    return all_rows


def _assemble_paired_eval_summary(
    *,
    arms: Sequence[str],
    all_rows: list[dict[str, Any]],
    config: WorkbenchConfig,
    es_adapter: ESAdapter,
    llm: LLMAdapter,
    require_min_cases: int,
    check_set_gain: float | None,
) -> PairedEvalSummary:
    """Aggregate paired bootstrap CIs, MDE, ADR-033 verdict, and per-arm Pareto summary."""
    (
        c4_ci,
        b1_ci,
        gain_ci,
        c4_wil,
        b1_wil,
        paired_case_count,
        mcnemar_res,
        sign_res,
    ) = _aggregate_paired_stats(all_rows, seed=config.global_seed, arms=arms)

    mde_80, mde_80_unclamped, mde_80_reachable = compute_mde_80_details(
        paired_case_count,
        b1_ci.point,
    )
    verdict = symmetric_verdict(
        c4_ci,
        gain_ci,
        require_min_cases=require_min_cases,
        check_set_gain=check_set_gain,
    )
    verdict_reason = symmetric_verdict_reason(
        c4_ci,
        gain_ci,
        require_min_cases=require_min_cases,
        check_set_gain=check_set_gain,
    )
    paired_mde = paired_conditional_mde(
        paired_case_count, int(mcnemar_res["b_c4_only"]) + int(mcnemar_res["c_b1_only"]),
    )
    direction = "c4_higher" if gain_ci.point > 0 else "b1_higher" if gain_ci.point < 0 else "tie"
    (
        arm_bootstrap_cis,
        failure_taxonomy,
        pareto_summary,
        ablation_summary,
        total_g6_rejected,
    ) = _build_arm_summaries(
        arms=arms,
        all_rows=all_rows,
        c4_ci=c4_ci,
        b1_ci=b1_ci,
        seed=config.global_seed,
    )
    adapter_mode_str = "mock" if (es_adapter.meta.is_mock or llm.meta.is_mock) else "live"
    rsigma_mode_str = (
        "mock" if any(r.get("rsigma_mode") == "mock" for r in all_rows) else "live"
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
        verdict_reason=verdict_reason,
        observed_direction=direction,
        study_kind="scripted_smoke_test" if llm.meta.is_mock else "automated_gate_comparison",
        paired_mde_80=paired_mde,
        require_min_cases=max(30, require_min_cases),
        mde_80_unclamped=mde_80_unclamped,
        mde_80_reachable=mde_80_reachable,
        mcnemar_exact=mcnemar_res,
        cluster_sign_test=sign_res,
        arm_bootstrap_cis=arm_bootstrap_cis,
        g6_rejected=total_g6_rejected,
        human_audit_rejected=None,
        human_audit_pending=True,
    )
    logger.info(
        "Paired benchmark complete: cases=%d arms=%s mode=%s verdict=%s (%s) directional=%s",
        paired_case_count,
        list(arms),
        adapter_mode_str,
        verdict,
        verdict_reason,
        direction,
    )
    return summary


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
    require_min_cases: int = 30,
    check_set_gain: float | None = None,
    model_profile: dict[str, Any] | None = None,
) -> PairedEvalSummary:
    """Execute paired C4 vs. B1 v1 benchmark (plus optional ablations) via `RepairWorker`."""
    config.ensure_var_dirs()
    arms: list[str] = ["c4", "b1_v1"]
    if include_ablations:
        arms.extend(["c4_no_c3", "c4_no_retry"])

    all_rows = _execute_benchmark_cases(
        cases_dir=cases_dir,
        arms=arms,
        config=config,
        es_adapter=es_adapter,
        llm=llm,
        rsigma=rsigma,
        model_profile=model_profile,
    )
    summary = _assemble_paired_eval_summary(
        arms=arms,
        all_rows=all_rows,
        config=config,
        es_adapter=es_adapter,
        llm=llm,
        require_min_cases=require_min_cases,
        check_set_gain=check_set_gain,
    )
    _write_runs_csv(all_rows, output_csv)
    if summary_json is not None:
        write_eval_summary_json(summary, summary_json)
    return summary


__all__ = [
    "RUNS_CSV_COLUMNS",
    "BootstrapCI",
    "PairedEvalSummary",
    "WilsonCI",
    "cluster_bootstrap_ci",
    "cluster_sign_test",
    "compute_mde_80",
    "compute_mde_80_details",
    "exact_two_sided_binomial_p",
    "mcnemar_exact_test",
    "run_paired_benchmark",
    "symmetric_verdict",
    "symmetric_verdict_reason",
    "validated_primary_pairs",
    "wilson_ci",
    "write_eval_summary_json",
]
