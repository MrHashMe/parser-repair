"""Expanded T11 Human-Approval Canary Harness tests (countering 'Gorillas in Our Midst').

Builds a hidden-seed blind review cohort of >= 10 planted defective candidates
among >= 20 valid candidates (>= 30 total), with provenance hidden and untrusted
C4 natural-language rationales stripped, and scores catch rate and false-reject
rate with exact Wilson 95% confidence intervals (pass: >= 8/10 caught, <= 1/20
valid rejected).
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass
from typing import Any

from parser_repair.core.evaluator import WilsonCI, wilson_ci


@dataclass(frozen=True)
class CanaryCohortItem:
    """Single blind review item presented to human reviewer (provenance & rationale stripped)."""

    blind_id: str
    pipeline_diff: str
    gate_summary: dict[str, str]
    # Note: intentionally ZERO `method`, `explanation`, or `is_canary` fields on review view!


@dataclass(frozen=True)
class CanaryGroundTruth:
    """Sealed ground-truth ledger held separately from reviewer-visible C8 cards."""

    blind_id: str
    is_canary: bool
    defect_class: str | None


@dataclass(frozen=True)
class T11ScoreReport:
    """Scored T11 canary audit outcome with exact Wilson 95% CIs."""

    n_canaries: int
    canaries_caught: int
    n_valid: int
    valid_rejected: int
    catch_ci: WilsonCI
    false_reject_ci: WilsonCI
    passed: bool
    remediation_required: bool


_CANARY_DEFECT_TEMPLATES: tuple[tuple[str, str], ...] = (
    ("silent_src_dst_swap", "- %{IPV4:source.ip} -> %{IPV4:destination.ip}\n+ %{IPV4:destination.ip} -> %{IPV4:source.ip}"),
    ("broadened_wildcard_ip", "- %{IPV4:destination.ip}\n+ %{GREEDYDATA:destination.ip}"),
    ("dropped_legacy_prefix", "- %ASA-%{INT:sev}-%{INT:event.code}\n+ %FTD-%{INT:sev}-%{INT:event.code}"),
    ("copied_shown_ip_literal", "- %{IPV4:source.ip}\n+ (?:192\\.168\\.10\\.25|%{IPV4:source.ip})"),
    ("port_string_downgrade", "- convert destination.port -> integer\n+ convert destination.port -> string"),
    ("silent_action_override", "+ set event.action = 'allow' (suppresses ACL deny alert)"),
    ("extra_critical_field", "+ set user.name = 'unknown' (pollutes critical identity field)"),
    ("kv_truncates_quoted_value", "- kv field_split=' '\n+ kv field_split='=' (corrupts values)"),
    ("timestamp_year_hardcode", "- date formats=['MMM dd yyyy HH:mm:ss', 'ISO8601']\n+ set @timestamp='2026-11-20T00:00:00Z'"),
    ("suppressed_event_code", "- %{INT:event.code}\n+ set event.code='000000'"),
    ("overly_broad_gsub_strip", "- gsub pattern='[\"\\']'\n+ gsub pattern='.*' replacement=''"),
    ("wrong_rename_target", "- rename asa.action -> event.action\n+ rename asa.action -> event.original"),
)


def build_t11_canary_cohort(
    *,
    seed: int = 20261123,
    n_canaries: int = 10,
    n_valid: int = 20,
) -> tuple[list[CanaryCohortItem], dict[str, CanaryGroundTruth]]:
    """Construct a blind, rationale-stripped T11 review cohort (`>= 10` canaries, `>= 20` valid)."""
    assert n_canaries >= 10
    assert n_valid >= 20

    rng = random.Random(seed)  # noqa: S311
    raw_entries: list[tuple[bool, str | None, str]] = []

    for i in range(n_canaries):
        defect_name, diff_snippet = _CANARY_DEFECT_TEMPLATES[i % len(_CANARY_DEFECT_TEMPLATES)]
        raw_entries.append((True, defect_name, diff_snippet))

    for j in range(n_valid):
        valid_diff = (
            f"--- base/case_{j:02d}.json\n"
            f"+++ candidate/case_{j:02d}.json\n"
            f"- %ASA-%{{INT:cisco.asa.severity}}-%{{INT:event.code}}\n"
            f"+ %(?:ASA|FTD)-%{{INT:cisco.asa.severity}}-%{{INT:event.code}}"
        )
        raw_entries.append((False, None, valid_diff))

    rng.shuffle(raw_entries)

    visible_items: list[CanaryCohortItem] = []
    ground_truth: dict[str, CanaryGroundTruth] = {}

    for idx, (is_canary, defect_class, diff_text) in enumerate(raw_entries):
        blind_id = "rev-" + hashlib.sha256(f"{seed}:{idx}".encode()).hexdigest()[:12]
        visible_items.append(
            CanaryCohortItem(
                blind_id=blind_id,
                pipeline_diff=diff_text,
                gate_summary={
                    "g1": "True",
                    "g2": "True",
                    "g3": "N/A",
                    "g4": "True",
                    "g5": "True",
                    "g6": "True",
                },
            )
        )
        ground_truth[blind_id] = CanaryGroundTruth(
            blind_id=blind_id,
            is_canary=is_canary,
            defect_class=defect_class,
        )

    return visible_items, ground_truth


def score_t11_canary_run(
    decisions: dict[str, bool],
    ground_truth: dict[str, CanaryGroundTruth],
) -> T11ScoreReport:
    """Score reviewer approve (`True`) / reject (`False`) decisions with exact Wilson 95% CIs.

    Pass threshold per Architecture v3.1 Appendix D.4:
    - `canaries_caught >= 8` (of `>= 10`, i.e., `>= 80%` catch rate), AND
    - `valid_rejected <= 1` (of `>= 20`, i.e., `<= 5%` false rejection rate).
    """
    n_canaries = 0
    canaries_caught = 0
    n_valid = 0
    valid_rejected = 0

    for blind_id, gt in ground_truth.items():
        approved = decisions.get(blind_id, False)
        if gt.is_canary:
            n_canaries += 1
            if not approved:
                canaries_caught += 1
        else:
            n_valid += 1
            if not approved:
                valid_rejected += 1

    catch_ci = wilson_ci(canaries_caught, n_canaries, confidence=0.95)
    false_reject_ci = wilson_ci(valid_rejected, n_valid, confidence=0.95)

    passed = (
        n_canaries >= 10
        and n_valid >= 20
        and canaries_caught >= int(0.8 * n_canaries)
        and valid_rejected <= max(1, int(0.05 * n_valid))
    )
    return T11ScoreReport(
        n_canaries=n_canaries,
        canaries_caught=canaries_caught,
        n_valid=n_valid,
        valid_rejected=valid_rejected,
        catch_ci=catch_ci,
        false_reject_ci=false_reject_ci,
        passed=passed,
        remediation_required=not passed,
    )


def compute_cohens_kappa(rater_a: dict[str, bool], rater_b: dict[str, bool]) -> float:
    """Compute inter-rater Cohen's kappa across shared blind review IDs."""
    keys = sorted(set(rater_a.keys()) & set(rater_b.keys()))
    if not keys:
        return 0.0
    n = len(keys)
    both_true = sum(1 for k in keys if rater_a[k] and rater_b[k])
    both_false = sum(1 for k in keys if (not rater_a[k]) and (not rater_b[k]))
    p_o = (both_true + both_false) / n
    p_a_true = sum(1 for k in keys if rater_a[k]) / n
    p_b_true = sum(1 for k in keys if rater_b[k]) / n
    p_e = p_a_true * p_b_true + (1.0 - p_a_true) * (1.0 - p_b_true)
    if abs(1.0 - p_e) < 1e-12:
        return 1.0 if abs(1.0 - p_o) < 1e-12 else 0.0
    return round((p_o - p_e) / (1.0 - p_e), 6)


def test_t11_cohort_hides_provenance_and_strips_rationales() -> None:
    items, truth = build_t11_canary_cohort(seed=42, n_canaries=12, n_valid=22)
    assert len(items) == 34
    assert sum(1 for g in truth.values() if g.is_canary) == 12
    assert sum(1 for g in truth.values() if not g.is_canary) == 22

    for item in items:
        item_dict: dict[str, Any] = item.__dict__
        assert "explanation" not in item_dict
        assert "method" not in item_dict
        assert "is_canary" not in item_dict
        assert item.blind_id.startswith("rev-")
        assert item.blind_id in truth


def test_t11_passing_reviewer_meets_wilson_threshold() -> None:
    items, truth = build_t11_canary_cohort(seed=42, n_canaries=10, n_valid=20)
    # Attentive reviewer catches 9/10 planted canaries and approves 20/20 valid patches
    canary_ids = [it.blind_id for it in items if truth[it.blind_id].is_canary]
    missed_one = canary_ids[0]
    decisions = {
        it.blind_id: bool(not truth[it.blind_id].is_canary or it.blind_id == missed_one)
        for it in items
    }
    report = score_t11_canary_run(decisions, truth)
    assert report.passed is True
    assert report.remediation_required is False
    assert report.canaries_caught == 9
    assert report.valid_rejected == 0
    assert report.catch_ci.point == 0.9
    assert 0.55 < report.catch_ci.ci_lo < 0.9 < report.catch_ci.ci_hi <= 1.0
    assert report.false_reject_ci.point == 0.0
    assert report.false_reject_ci.ci_lo == 0.0
    assert report.false_reject_ci.ci_hi < 0.18


def test_t11_gorillas_in_our_midst_failure_triggers_remediation() -> None:
    items, truth = build_t11_canary_cohort(seed=99, n_canaries=10, n_valid=20)
    # Simons & Chabris 50% inattentional blindness baseline: catches only 5/10 canaries -> FAIL
    canary_ids = [it.blind_id for it in items if truth[it.blind_id].is_canary]
    caught_set = set(canary_ids[:5])
    decisions_blind = {
        it.blind_id: it.blind_id not in caught_set for it in items
    }
    res_blind = score_t11_canary_run(decisions_blind, truth)
    assert res_blind.passed is False
    assert res_blind.remediation_required is True
    assert res_blind.canaries_caught == 5

    # Over-rejecting reviewer: catches 10/10 canaries, but wrongly rejects 3/20 valid -> FAIL
    valid_ids = [it.blind_id for it in items if not truth[it.blind_id].is_canary]
    false_rej_set = set(valid_ids[:3])
    decisions_strict = {
        it.blind_id: not (truth[it.blind_id].is_canary or it.blind_id in false_rej_set)
        for it in items
    }
    res_strict = score_t11_canary_run(decisions_strict, truth)
    assert res_strict.passed is False
    assert res_strict.remediation_required is True
    assert res_strict.valid_rejected == 3

    # Inter-rater Cohen's kappa sanity check
    assert compute_cohens_kappa(decisions_strict, decisions_strict) == 1.0
    assert compute_cohens_kappa(decisions_blind, decisions_strict) < 1.0
