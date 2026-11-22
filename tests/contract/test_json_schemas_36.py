"""Contract conformance tests for all 14 Draft 2020-12 JSON Schemas & allowlist (>= 36 checks).

Covers positive conformance across all 14 schemas, pure-stdlib RFC 3339 `date-time`
format checking, GBNF keyword safety on `c4_raw_reply.v1`, 10-processor / 30-code /
11-state cross-spec parity, digest conventions, and anti-leakage guarantees.
"""

from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any

import pytest

from parser_repair import ALLOWLIST_VERSION, RSIGMA_SCHEMA_VERSION, ZERO_SHA256_PREFIXED
from parser_repair.core.outbox import empty_timings_ms
from parser_repair.core.schemas import (
    SchemaRegistry,
    build_rfc3339_format_checker,
    canonical_json_bytes,
    sha256_hex,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.errors import JOB_STATES, REASON_CODES, ReasonCode, WorkbenchError

TS = "2026-11-23T00:00:00Z"
CASE_ID = "case-0123456789abcdef"
PROP_ID = "prop-0123456789abcdef"
EVENT_HEX = sha256_hex(b"event-line-1")
SHA_A = sha256_prefixed(b"artifact-a")
SHA_B = sha256_prefixed(b"artifact-b")

EXPECTED_14_TITLES: list[str] = sorted(
    [
        "Approval v1",
        "C4RawReply v1",
        "C4Request v1",
        "C5Rejection v1",
        "DeletionRecord v1",
        "DriftIncident v1",
        "EvidenceReceipt v1",
        "GateReport v2",
        "PatchProposal v1",
        "ReleaseManifest v1",
        "RepairCase v1",
        "ReplayReport v1",
        "RevocationRecord v1",
        "RunRecord v1",
    ]
)

GBNF_FORBIDDEN_KEYWORDS: set[str] = {
    "unevaluatedProperties",
    "if",
    "then",
    "else",
    "not",
    "propertyNames",
    "patternProperties",
}


def _valid_samples(schemas: SchemaRegistry) -> dict[str, dict[str, Any]]:
    raw_reply_schema = schemas.get_schema("c4_raw_reply.v1")
    return {
        "Approval v1": {
            "schema": "Approval v1",
            "approval_kind": "receipt",
            "job_id": "job-1",
            "producer": "C8 Report and approval",
            "created_at": TS,
            "approver": "alice",
            "receipt_sha256": SHA_A,
            "parser_sha256": None,
            "baseline_package_version": None,
            "baseline_git_commit": None,
            "report_sha256": SHA_B,
        },
        "C4RawReply v1": {
            "schema_version": "1.0.0",
            "kind": "patch",
            "ops": [
                {
                    "op": "replace",
                    "pipeline": "logs-cisco_asa.log-default",
                    "pointer": "/processors/0",
                    "processor": {
                        "grok": {
                            "field": "message",
                            "patterns": ["^%(?:ASA|FTD)-6-302013: %{GREEDYDATA:msg}$"],
                        }
                    },
                }
            ],
            "explanation": "Allow FTD prefix in addition to ASA.",
        },
        "C4Request v1": {
            "model": "Qwen3.8-27B-Q4_K_M",
            "temperature": 0,
            "seed": 42,
            "max_tokens": 2048,
            "stream": False,
            "cache_prompt": False,
            "chat_template_kwargs": {"enable_thinking": False},
            "messages": [
                {"role": "system", "content": "You are a parser repair proposer."},
                {"role": "user", "content": "<data kind=\"repair_case\">{}</data>"},
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "c4_raw_reply_v1",
                    "strict": True,
                    "schema": raw_reply_schema,
                },
            },
        },
        "C5Rejection v1": {
            "schema": "C5Rejection v1",
            "schema_version": "1.0.0",
            "job_id": "job-1",
            "producer": "C5 Linter",
            "created_at": TS,
            "case_id": CASE_ID,
            "attempt": 1,
            "reply_digest": SHA_A,
            "reply_bytes": 128,
            "reason_code": "unknown_key",
            "findings": [
                {
                    "code": "unknown_key",
                    "path": "/ops/0/processor/grok/<unknown:deadbeef>",
                    "detail": "Disallowed parameter key",
                }
            ],
            "findings_truncated": False,
        },
        "DeletionRecord v1": {
            "schema": "DeletionRecord v1",
            "job_id": None,
            "producer": "CLI",
            "created_at": TS,
            "operator": "alice",
            "retention_policy": "30-day-retention",
            "reason": "Scheduled 30-day retention purge",
            "deleted_items": [
                {
                    "artifact_class": "processed_cas",
                    "sha256": SHA_A,
                    "relative_path": f"var/cas/{SHA_A[7:9]}/{SHA_A[7:]}.bin",
                    "deleted_at": TS,
                }
            ],
        },
        "DriftIncident v1": {
            "schema": "DriftIncident v1",
            "job_id": None,
            "producer": "C1 Monitor",
            "created_at": TS,
            "case_id": CASE_ID,
            "stream": "cisco-asa",
            "base_sha256": SHA_A,
            "normalized_message_id": "ASA-6-302013",
            "raw_prefixes": ["FTD"],
            "parse_error_count": 4,
            "missing_critical_field_count": 4,
            "oracle_free_violation_count": 0,
            "total_events_seen": 100,
            "failing_event_ids": [EVENT_HEX],
            "reason_code": None,
        },
        "EvidenceReceipt v1": {
            "schema": "EvidenceReceipt v1",
            "job_id": "job-1",
            "attempt_no": 1,
            "method": "c4",
            "producer": "C6 Gates",
            "created_at": TS,
            "base_sha256": SHA_A,
            "candidate_sha256": SHA_B,
            "proposal_sha256": SHA_A,
            "gate_report_sha256": SHA_B,
            "oracle_sha256": SHA_A,
            "environment_sha256": SHA_B,
            "model_sha256": SHA_A,
            "prompt_sha256": SHA_B,
            "bundle_sha256": SHA_A,
        },
        "GateReport v2": {
            "schema": "GateReport v2",
            "job_id": "job-1",
            "producer": "C6 Gates",
            "created_at": TS,
            "case_id": CASE_ID,
            "proposal_sha256": SHA_A,
            "candidate_sha256": SHA_B,
            "replay_report_sha256": SHA_A,
            "scope": "held_out",
            "overall_pass": True,
            "gates": {
                "g1": {"status": "True", "old_events_checked": 5, "changed_count": 0},
                "g2": {
                    "status": "True",
                    "distinct_heldout_count": 3,
                    "field_f1": 1.0,
                    "missing_or_wrong_ref_fields": 0,
                    "added_critical_fields": 0,
                },
                "g3": {
                    "status": "N/A",
                    "deferred": True,
                    "ocsf_version": "1.9.0",
                    "class_uid": 4001,
                },
                "g4": {
                    "status": "True",
                    "vacuous": False,
                    "rsigma_version": RSIGMA_SCHEMA_VERSION,
                    "rules_evaluated": 15,
                    "lost_alerts": 0,
                    "added_alerts": 0,
                    "engine_errors": 0,
                    "per_event_verdicts": [
                        {
                            "event_id": EVENT_HEX,
                            "rule_id": "asa-001-tcp-conn-built",
                            "expected_alert": True,
                            "actual_alert": True,
                            "match": True,
                        }
                    ],
                },
                "g5": {
                    "status": "True",
                    "pipeline_errors": 0,
                    "undeclared_fields": 0,
                    "wrong_type_fields": 0,
                    "simulated_ingest_ran": True,
                    "destination_doc_count_post_check": 0,
                },
                "g6": {
                    "status": "True",
                    "copied_literals": [],
                    "broadened_captures": [],
                    "audit_required": False,
                },
            },
        },
        "PatchProposal v1": {
            "schema": "PatchProposal v1",
            "schema_version": "1.0.0",
            "job_id": "job-1",
            "producer": "C4 Proposer",
            "created_at": TS,
            "proposal_id": PROP_ID,
            "case_id": CASE_ID,
            "provenance": {
                "repairer": "c4",
                "attempt": 1,
                "model_id": "Qwen3.8-27B-Q4_K_M",
                "request_digest": SHA_A,
            },
            "kind": "patch",
            "ops": [
                {
                    "op": "replace",
                    "pipeline": "logs-cisco_asa.log-default",
                    "pointer": "/processors/0",
                    "processor": {"rename": {"field": "asa.action", "target_field": "event.action"}},
                }
            ],
            "explanation": "Rename drifted field to ECS event.action.",
        },
        "ReleaseManifest v1": {
            "schema": "ReleaseManifest v1",
            "job_id": "job-1",
            "producer": "C9 Activate/restore",
            "created_at": TS,
            "stream": "cisco-asa",
            "seq": 2,
            "action": "activate",
            "approval_sha256": SHA_A,
            "receipt_sha256": SHA_B,
            "parser_sha256": SHA_A,
            "restore_target_sha256": None,
            "parser_tag": "asa-v2",
            "event_id_count": 5,
            "readback_matched": True,
            "reason_code": None,
        },
        "RepairCase v1": {
            "schema": "RepairCase v1",
            "job_id": "job-1",
            "producer": "RepairCase builder",
            "created_at": TS,
            "case_id": CASE_ID,
            "stream": "cisco-asa",
            "base_pipeline": "logs-cisco_asa.log-default",
            "base_sha256": SHA_A,
            "allowlist_version": ALLOWLIST_VERSION,
            "pipeline_excerpt": [
                {
                    "pointer": "/processors/0",
                    "tag": "grok_asa",
                    "localized": True,
                    "editable_body": {"grok": {"field": "message", "patterns": ["%ASA-.*"]}},
                    "preserved_metadata_keys": ["if", "tag"],
                },
                {
                    "pointer": "/processors/1",
                    "tag": "date_parse",
                    "localized": False,
                    "editable_body": None,
                    "preserved_metadata_keys": [],
                },
            ],
            "suspects": [
                {"rank": 1, "pointer": "/processors/0", "divergence_kind": "pipeline_error"}
            ],
            "shown_failing": [
                {
                    "event_id": EVENT_HEX,
                    "device": "asa-fw-01",
                    "message": "%FTD-6-302013: Built outbound TCP connection",
                    "expected": {"event": {"code": "302013"}},
                }
            ],
            "shown_passing": [],
            "heldout_count": 3,
            "hints": ["Prefix changed from %ASA- to %FTD-"],
            "budgets": {"attempts_max": 3, "job_budget_s": 900, "input_token_budget": 14336},
        },
        "ReplayReport v1": {
            "schema": "ReplayReport v1",
            "job_id": "job-1",
            "producer": "C6/C7 Replay sandbox",
            "created_at": TS,
            "case_id": CASE_ID,
            "stream": "cisco-asa",
            "pipeline_sha256": SHA_A,
            "es_node": "eval-es",
            "simulate_mode": "non_verbose",
            "event_count": 1,
            "error_count": 0,
            "events": [
                {
                    "event_id": EVENT_HEX,
                    "status": "ok",
                    "output_fields": {"event": {"code": "302013"}},
                    "error_type": None,
                    "error_reason": None,
                }
            ],
        },
        "RevocationRecord v1": {
            "schema": "RevocationRecord v1",
            "job_id": None,
            "producer": "C8 Report and approval",
            "created_at": TS,
            "approval_sha256": SHA_A,
            "revoked_by": "alice",
            "reason": "Post-release outcome alarm triggered rollback",
            "triggered_refuse_run": True,
        },
        "RunRecord v1": {
            "schema": "RunRecord v1",
            "seq": 1,
            "prev_sha256": ZERO_SHA256_PREFIXED,
            "job_id": "job-1",
            "producer": "C6 Gates",
            "created_at": TS,
            "step": "gates_completed",
            "commit_sha": "abcdef123456",
            "bundle_sha256": SHA_A,
            "environment_sha256": SHA_B,
            "model_sha256": SHA_A,
            "method": "c4",
            "mode": "workflow",
            "seed": 42,
            "outcome": "passed",
            "raised_by": None,
            "reason_code": None,
            "cas_digests": [SHA_A],
            "tokens": {"prompt_tokens": 1000, "completion_tokens": 150, "total_tokens": 1150},
            "timings_ms": empty_timings_ms(total_ms=42.5, c6_sim_ms=10.0),
            "metrics": {"adapter_is_mock": True, "rsigma_is_mock": True, "field_f1": 1.0},
        },
    }


# ---------------------------------------------------------------------------
# 1. Registry, Manifest & Cross-Spec Parity (4 checks)
# ---------------------------------------------------------------------------


def test_registry_loads_exact_14_schemas(schemas: SchemaRegistry) -> None:
    assert schemas.list_schema_titles() == EXPECTED_14_TITLES
    assert len(schemas.list_schema_titles()) == 14


def test_registry_unknown_schema_raises_wrong_schema_version(schemas: SchemaRegistry) -> None:
    with pytest.raises(WorkbenchError) as exc_info:
        schemas.get_schema("NonExistent v99")
    assert exc_info.value.reason_code == ReasonCode.WRONG_SCHEMA_VERSION
    assert exc_info.value.http_status == 422

    with pytest.raises(WorkbenchError) as exc_val:
        schemas.validate("NonExistent v99", {})
    assert exc_val.value.reason_code == ReasonCode.WRONG_SCHEMA_VERSION


def test_specs_manifest_has_exact_16_files_posix_paths(schemas: SchemaRegistry) -> None:
    manifest = schemas.compute_specs_manifest()
    assert len(manifest) == 16
    assert "schema.sql" in manifest
    assert "allowlist-1.0.0.json" in manifest
    for rel_path, digest in manifest.items():
        assert "\\" not in rel_path
        assert re.fullmatch(r"^sha256:[0-9a-f]{64}$", digest) is not None


def test_cross_spec_parity_processors_reason_codes_and_job_states(
    schemas: SchemaRegistry,
    specs_dir: Path,
) -> None:
    # 10 processors parity: allowlist vs c4_raw_reply.v1 vs patch_proposal.v1
    allow_procs = set(schemas.allowlist["allowed_processors"].keys())
    assert len(allow_procs) == 10
    for schema_name in ("c4_raw_reply.v1", "patch_proposal.v1"):
        doc = schemas.get_schema(schema_name)
        proc_keys = {next(iter(branch["required"])) for branch in doc["$defs"]["processor"]["oneOf"]}
        assert proc_keys == allow_procs

    # 30 closed reason codes parity: errors.REASON_CODES vs run_record.v1.schema.json
    rr_schema = schemas.get_schema("run_record.v1")
    schema_codes = tuple(c for c in rr_schema["properties"]["reason_code"]["enum"] if c is not None)
    assert len(schema_codes) == 30
    assert schema_codes == REASON_CODES

    # 11 job states parity: errors.JOB_STATES vs schema.sql
    ddl_text = (specs_dir / "schema.sql").read_text(encoding="utf-8")
    for state in JOB_STATES:
        assert f"'{state}'" in ddl_text
    assert len(JOB_STATES) == 11


# ---------------------------------------------------------------------------
# 2. Positive Conformance Across ALL 14 Draft 2020-12 Schemas (14 checks)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("title", EXPECTED_14_TITLES)
def test_all_14_schemas_accept_valid_payloads(schemas: SchemaRegistry, title: str) -> None:
    samples = _valid_samples(schemas)
    schemas.validate(title, samples[title])


# ---------------------------------------------------------------------------
# 3. Pure-Stdlib RFC 3339 `date-time` Format Checker (8 checks)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "valid_ts",
    [
        "2026-11-23T00:00:00Z",
        "2026-11-23T12:34:56.789123+04:00",
        "2026-11-23t23:59:59z",
    ],
)
def test_rfc3339_accepts_valid_timestamps(valid_ts: str) -> None:
    checker = build_rfc3339_format_checker()
    checker.check(valid_ts, "date-time")


@pytest.mark.parametrize(
    "bad_ts",
    [
        "not-a-timestamp",
        "2026-11-23",
        "2026-11-23 00:00:00Z",
        "2026-02-30T00:00:00Z",
        "2026-11-23T25:00:00+25:00",
    ],
)
def test_rfc3339_rejects_invalid_timestamps_in_schema_validation(
    schemas: SchemaRegistry,
    bad_ts: str,
) -> None:
    sample = _valid_samples(schemas)["RevocationRecord v1"]
    sample["created_at"] = bad_ts
    with pytest.raises(WorkbenchError) as exc_info:
        schemas.validate("RevocationRecord v1", sample)
    assert exc_info.value.reason_code == ReasonCode.SCHEMA_VIOLATION


# ---------------------------------------------------------------------------
# 4. GBNF Safety of `c4_raw_reply.v1.schema.json` (2 checks)
# ---------------------------------------------------------------------------


def _walk_keys(node: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(node, dict):
        for k, v in node.items():
            found.add(str(k))
            found.update(_walk_keys(v))
    elif isinstance(node, list):
        for item in node:
            found.update(_walk_keys(item))
    return found


def test_c4_raw_reply_contains_zero_gbnf_incompatible_keywords(schemas: SchemaRegistry) -> None:
    raw_schema = schemas.get_schema("c4_raw_reply.v1")
    all_keys = _walk_keys(raw_schema)
    assert all_keys.isdisjoint(GBNF_FORBIDDEN_KEYWORDS)


def test_c4_raw_reply_excludes_adapter_injected_envelope_fields(schemas: SchemaRegistry) -> None:
    raw_schema = schemas.get_schema("c4_raw_reply.v1")
    for branch in raw_schema["oneOf"]:
        props = set(branch["properties"].keys())
        assert props.isdisjoint({"proposal_id", "case_id", "provenance", "job_id", "producer"})


# ---------------------------------------------------------------------------
# 5. Negative, Edge-Case & Anti-Leakage Contract Checks (14 checks)
# ---------------------------------------------------------------------------


def test_c5_rejection_root_pointer_empty_string_accepted_slash_rejected(
    schemas: SchemaRegistry,
) -> None:
    doc = _valid_samples(schemas)["C5Rejection v1"]
    doc["reason_code"] = "oversize"
    doc["findings"] = [{"code": "oversize", "path": "", "detail": "Reply exceeds 8192 bytes"}]
    schemas.validate("C5Rejection v1", doc)

    bad = copy.deepcopy(doc)
    bad["findings"][0]["path"] = "/"
    with pytest.raises(WorkbenchError):
        schemas.validate("C5Rejection v1", bad)


def test_c5_rejection_forbids_unsanitized_path_segments(schemas: SchemaRegistry) -> None:
    doc = _valid_samples(schemas)["C5Rejection v1"]
    doc["findings"][0]["path"] = "/ops/0/raw untrusted key!"
    with pytest.raises(WorkbenchError):
        schemas.validate("C5Rejection v1", doc)


def test_run_record_metrics_forbids_string_leakage_allows_bool_and_number(
    schemas: SchemaRegistry,
) -> None:
    doc = _valid_samples(schemas)["RunRecord v1"]
    doc["metrics"] = {"adapter_is_mock": True, "rsigma_is_mock": False, "ratio": 0.95, "note": None}
    schemas.validate("RunRecord v1", doc)

    bad = copy.deepcopy(doc)
    bad["metrics"]["adapter_mode"] = "mock"
    with pytest.raises(WorkbenchError):
        schemas.validate("RunRecord v1", bad)


def test_c4_request_forbids_null_optional_reasoning_keys(schemas: SchemaRegistry) -> None:
    doc = _valid_samples(schemas)["C4Request v1"]
    bad1 = copy.deepcopy(doc)
    bad1["reasoning_effort"] = None
    with pytest.raises(WorkbenchError):
        schemas.validate("C4Request v1", bad1)

    bad2 = copy.deepcopy(doc)
    bad2["chat_template_kwargs"] = None
    with pytest.raises(WorkbenchError):
        schemas.validate("C4Request v1", bad2)

    # Fallback gpt_oss_20b profile omits chat_template_kwargs and sets reasoning_effort="low":
    gpt_doc = copy.deepcopy(doc)
    del gpt_doc["chat_template_kwargs"]
    gpt_doc["reasoning_effort"] = "low"
    gpt_doc["max_tokens"] = 4096
    schemas.validate("C4Request v1", gpt_doc)


def test_gate_report_v2_enforces_g5_zero_docs_and_g6_closed_keys(schemas: SchemaRegistry) -> None:
    doc = _valid_samples(schemas)["GateReport v2"]
    bad_g5 = copy.deepcopy(doc)
    bad_g5["gates"]["g5"]["destination_doc_count_post_check"] = 1
    with pytest.raises(WorkbenchError):
        schemas.validate("GateReport v2", bad_g5)

    bad_g6 = copy.deepcopy(doc)
    bad_g6["gates"]["g6"]["extra_timeout_flag"] = True
    with pytest.raises(WorkbenchError):
        schemas.validate("GateReport v2", bad_g6)


def test_gate_report_v2_enforces_heldout_min_3_and_search_pass_zero(
    schemas: SchemaRegistry,
) -> None:
    doc = _valid_samples(schemas)["GateReport v2"]
    # held_out + g2 True with < 3 heldout lines rejected:
    bad_heldout = copy.deepcopy(doc)
    bad_heldout["gates"]["g2"]["distinct_heldout_count"] = 2
    with pytest.raises(WorkbenchError):
        schemas.validate("GateReport v2", bad_heldout)

    # search_pass requires distinct_heldout_count == 0:
    sp_ok = copy.deepcopy(doc)
    sp_ok["scope"] = "search_pass"
    sp_ok["gates"]["g2"]["distinct_heldout_count"] = 0
    schemas.validate("GateReport v2", sp_ok)

    sp_bad = copy.deepcopy(sp_ok)
    sp_bad["gates"]["g2"]["distinct_heldout_count"] = 1
    with pytest.raises(WorkbenchError):
        schemas.validate("GateReport v2", sp_bad)


def test_evidence_receipt_v1_conditional_model_and_prompt_digests(schemas: SchemaRegistry) -> None:
    doc = _valid_samples(schemas)["EvidenceReceipt v1"]
    bad_c4 = copy.deepcopy(doc)
    bad_c4["model_sha256"] = None
    with pytest.raises(WorkbenchError):
        schemas.validate("EvidenceReceipt v1", bad_c4)

    b1_ok = copy.deepcopy(doc)
    b1_ok["method"] = "b1_v1"
    b1_ok["model_sha256"] = None
    b1_ok["prompt_sha256"] = None
    schemas.validate("EvidenceReceipt v1", b1_ok)

    b1_bad = copy.deepcopy(b1_ok)
    b1_bad["model_sha256"] = SHA_A
    with pytest.raises(WorkbenchError):
        schemas.validate("EvidenceReceipt v1", b1_bad)


def test_repair_case_v1_anti_leakage_rejects_heldout_and_oracle_fields(
    schemas: SchemaRegistry,
) -> None:
    doc = _valid_samples(schemas)["RepairCase v1"]
    for forbidden_key in ("heldout_lines", "old_events", "oracle", "gold_pipeline"):
        leaked = copy.deepcopy(doc)
        leaked[forbidden_key] = []
        with pytest.raises(WorkbenchError):
            schemas.validate("RepairCase v1", leaked)


def test_drift_incident_v1_conditional_case_id_on_infra_reason(schemas: SchemaRegistry) -> None:
    doc = _valid_samples(schemas)["DriftIncident v1"]
    es_err_ok = copy.deepcopy(doc)
    es_err_ok["reason_code"] = "es_error"
    es_err_ok["case_id"] = None
    es_err_ok["normalized_message_id"] = "NONE"
    schemas.validate("DriftIncident v1", es_err_ok)

    es_err_bad = copy.deepcopy(es_err_ok)
    es_err_bad["case_id"] = CASE_ID
    with pytest.raises(WorkbenchError):
        schemas.validate("DriftIncident v1", es_err_bad)


def test_patch_proposal_v1_producer_repairer_binding(schemas: SchemaRegistry) -> None:
    doc = _valid_samples(schemas)["PatchProposal v1"]
    bad = copy.deepcopy(doc)
    bad["provenance"]["repairer"] = "b1_v1"
    bad["provenance"]["model_id"] = None
    bad["provenance"]["request_digest"] = None
    with pytest.raises(WorkbenchError):
        schemas.validate("PatchProposal v1", bad)


def test_approval_v1_baseline_variant_valid(schemas: SchemaRegistry) -> None:
    baseline = {
        "schema": "Approval v1",
        "approval_kind": "baseline",
        "job_id": None,
        "producer": "C8 Report and approval",
        "created_at": TS,
        "approver": "alice",
        "receipt_sha256": None,
        "parser_sha256": SHA_A,
        "baseline_package_version": "cisco_asa-2.18.0",
        "baseline_git_commit": "abcdef123456",
        "report_sha256": SHA_B,
    }
    schemas.validate("Approval v1", baseline)


def test_sha256_hex_vs_sha256_prefixed_format_separation() -> None:
    raw = sha256_hex(b"hello")
    pref = sha256_prefixed(b"hello")
    assert re.fullmatch(r"^[0-9a-f]{64}$", raw) is not None
    assert re.fullmatch(r"^sha256:[0-9a-f]{64}$", pref) is not None
    assert pref == f"sha256:{raw}"


def test_strip_es_pipeline_timestamps_preserves_original_and_normalizes_digest() -> None:
    p_a = {
        "description": "asa",
        "processors": [{"set": {"field": "a", "value": 1}}],
        "created_date_millis": 1700000000000,
        "modified_date_millis": 1700000005000,
    }
    p_b = {
        "description": "asa",
        "processors": [{"set": {"field": "a", "value": 1}}],
        "created_date_millis": 1800000000000,
        "modified_date_millis": 1800000009000,
    }
    clean_a = strip_es_pipeline_timestamps(p_a)
    clean_b = strip_es_pipeline_timestamps(p_b)
    assert "created_date_millis" in p_a
    assert "created_date_millis" not in clean_a
    assert canonical_json_bytes(clean_a) == canonical_json_bytes(clean_b)


def test_schema_validation_error_never_echoes_untrusted_secret_values(
    schemas: SchemaRegistry,
) -> None:
    canary = "SUPER_SECRET_RAW_LOG_CANARY_999111"
    doc = _valid_samples(schemas)["RevocationRecord v1"]
    doc["approval_sha256"] = canary
    with pytest.raises(WorkbenchError) as exc_info:
        schemas.validate("RevocationRecord v1", doc)
    assert canary not in exc_info.value.detail
    assert canary not in str(exc_info.value)
