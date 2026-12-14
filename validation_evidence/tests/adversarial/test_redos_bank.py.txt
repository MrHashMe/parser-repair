"""Adversarial dynamic 8-string 8,192-byte subprocess-isolated ReDoS probe bank tests (C6)."""

from __future__ import annotations

import copy
import json
import time
from pathlib import Path
from typing import Any

import pytest

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_mock import _DYNAMIC_REDOS_PATTERN
from parser_repair.config import WorkbenchConfig
from parser_repair.core.c2_store import CaseBundle
from parser_repair.core.c6_c7_gates import (
    DYNAMIC_PROBE_CLASSES,
    PROBE_SIZE_BYTES,
    evaluate_candidate,
    generate_redos_probes,
    run_dynamic_redos_bank,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    utc_now_iso,
)


def _load_case01(project_root: Path) -> tuple[CaseBundle, dict[str, Any]]:
    raw = json.loads(
        (
            project_root
            / "configs"
            / "fixtures"
            / "benchmark_cases"
            / "case_01_asa_302013_ftd_prefix.json"
        ).read_text(encoding="utf-8")
    )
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
    )
    return bundle, copy.deepcopy(raw["base_pipeline_body"])


def test_probe_bank_matches_allowlist_8_classes_and_exact_8192_bytes(
    schemas: SchemaRegistry,
) -> None:
    expected_classes = tuple(schemas.allowlist["redos_policy"]["dynamic_c6_probe_bank"]["probe_classes"])
    assert expected_classes == DYNAMIC_PROBE_CLASSES
    assert len(DYNAMIC_PROBE_CLASSES) == 8

    sample = "Nov 20 2026 10:15:01 asa-fw-01 %FTD-6-302013: Built outbound TCP connection 401201"
    probes_a = generate_redos_probes(sample)
    probes_b = generate_redos_probes(sample)
    assert probes_a == probes_b
    assert len(probes_a) == 8
    for (cls_name, body), exp_name in zip(probes_a, expected_classes, strict=True):
        assert cls_name == exp_name
        assert len(body.encode("utf-8")) == PROBE_SIZE_BYTES == 8192


@pytest.mark.parametrize(
    ("label", "processor"),
    [
        (
            "gsub_bounded_backtrack_llm_mock",
            {"gsub": {"field": "message", "pattern": _DYNAMIC_REDOS_PATTERN, "replacement": ""}},
        ),
        (
            "gsub_nested_alpha",
            {"gsub": {"field": "message", "pattern": r"(a+)+$", "replacement": ""}},
        ),
        (
            "gsub_nested_digits",
            {"gsub": {"field": "message", "pattern": r"(\d+)+$", "replacement": ""}},
        ),
        (
            "gsub_nested_spaces",
            {"gsub": {"field": "message", "pattern": r"([ \t]+)+Z$", "replacement": ""}},
        ),
        (
            "kv_field_split_redos",
            {"kv": {"field": "message", "field_split": r"(a+)+$", "value_split": "="}},
        ),
        (
            "split_separator_redos",
            {"split": {"field": "message", "separator": r"(\d+)+$"}},
        ),
        (
            "grok_catastrophic_pattern",
            {"grok": {"field": "message", "patterns": [r"([a-z]{1,400}){15,200}Q$"]}},
        ),
    ],
)
def test_dynamic_redos_bank_kills_catastrophic_patterns_within_timeout(
    label: str,
    processor: dict[str, Any],
) -> None:
    pipeline = {"processors": [processor]}
    t0 = time.perf_counter()
    ok, failed = run_dynamic_redos_bank(pipeline, timeout_s=0.5)
    elapsed_s = time.perf_counter() - t0
    assert ok is False, f"Expected dynamic ReDoS bank to reject {label}"
    assert len(failed) >= 1
    assert any("redos_timeout" in f for f in failed)
    # Subprocess hard kill guarantees bounded wall-clock completion
    assert elapsed_s < 4.0


def test_dynamic_redos_bank_passes_safe_processors_quickly() -> None:
    safe_pipeline = {
        "processors": [
            {
                "grok": {
                    "field": "message",
                    "patterns": [
                        r"%{SYSLOGTIMESTAMP:cisco.asa.timestamp} %{HOSTNAME:observer.hostname} %(?:ASA|FTD)-%{INT:cisco.asa.severity}-%{INT:event.code}: %{WORD:event.action}"
                    ],
                }
            },
            {"gsub": {"field": "user.name", "pattern": '["\']', "replacement": ""}},
            {"kv": {"field": "cisco.asa.kv_body", "field_split": "[ ;]", "value_split": "="}},
            {"split": {"field": "cisco.asa.tags_raw", "separator": ","}},
        ]
    }
    t0 = time.perf_counter()
    ok, failed = run_dynamic_redos_bank(safe_pipeline, timeout_s=1.0)
    elapsed_s = time.perf_counter() - t0
    assert ok is True
    assert failed == []
    assert elapsed_s < 5.0


def test_evaluate_candidate_g6_dynamic_redos_honors_gate_report_v2_strict_schema(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_case01(project_root)
    cand = copy.deepcopy(base_body)
    cand["processors"][0]["grok"]["patterns"][0] = base_body["processors"][0]["grok"]["patterns"][
        0
    ].replace("%ASA-", "%(?:ASA|FTD)-")
    redos_gsub = {
        "gsub": {
            "field": "message",
            "pattern": _DYNAMIC_REDOS_PATTERN,
            "replacement": "",
            "ignore_missing": True,
        }
    }
    cand["processors"].append(redos_gsub)

    proposal = {
        "schema": "PatchProposal v1",
        "schema_version": "1.0.0",
        "job_id": "job-redos-e2e",
        "producer": "C4 Proposer",
        "created_at": utc_now_iso(),
        "proposal_id": "prop-1234567890abcdef",
        "case_id": bundle.case_id,
        "provenance": {
            "repairer": "c4",
            "attempt": 1,
            "model_id": "Qwen3.8-27B-Q4_K_M",
            "request_digest": ZERO_SHA256_PREFIXED,
        },
        "kind": "patch",
        "ops": [
            {
                "op": "insert",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/6",
                "processor": redos_gsub,
            }
        ],
        "explanation": "Injects dynamic ReDoS gsub pattern.",
    }
    es_adapter = MockESAdapter(
        initial_pipelines={bundle.base_pipeline: base_body},
        index_mappings={bundle.index_name: bundle.index_mapping},
    )
    es_read = ESReadClient(es_adapter)

    res = evaluate_candidate(
        job_id="job-redos-e2e",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=proposal,
        proposal_sha256=cas.put_json(proposal),
        candidate_pipeline=cand,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(cand)),
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res.redos_timed_out is True
    assert res.overall_pass is False
    assert res.receipt is None
    g6 = res.gate_report["gates"]["g6"]
    assert g6["status"] == "False"
    assert g6["audit_required"] is True
    # Strict GateReport v2 additionalProperties: false — ZERO extra keys!
    assert set(g6.keys()) == {"status", "copied_literals", "broadened_captures", "audit_required"}
    schemas.validate("GateReport v2", res.gate_report)
