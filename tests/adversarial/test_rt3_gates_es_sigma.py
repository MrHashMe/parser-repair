r"""Round 3 adversarial regression tests for C5, C6/C7 Gates (G2/G5/G6), RSigmaRunner & MockESAdapter.

Permanently guards all 11 RT3 findings (`CRIT-1`, `CRIT-3`, `HIGH-1`..`HIGH-8`, `MED-5`):
- CRIT-1: `_`-prefixed field smuggling blocked in C5, G2, and G5 (only `_ingest` skipped)
- CRIT-3: Java date `SSSSSS` & quoted literal tokens never raise unhandled `re.error`
- HIGH-1: G5 scalar-on-object & object-on-scalar mapping evasions caught (strict & non-strict)
- HIGH-2: G5 strict ISO dates, signed ES int bit-widths, finite floats, and ECS `*.port` 0..65535
- HIGH-3: G2 empty `expected: {}` fails closed & missing `critical_fields` falls back to defaults
- HIGH-4: G6 broadened capture unwrapping + `rename` chains, C5 Thompson optional-chain ReDoS,
  and C6 leading-prefix witness probes
- HIGH-5: RSigmaRunner full-span tokenizer, wildcards, hyphenated idents, `timeframe`, unknown
  modifiers fail-closed, stacked string modifiers, leaf-only keywords, `\Z`+`DOTALL`, empty `{}`
- HIGH-6: MockESAdapter `_set_dotted` / `_del_dotted` eliminate dotted-vs-nested shadowing
- HIGH-7: MockESAdapter `if` supports `@`/`-`, rejects unsupported ops, executes `on_failure` chains
- HIGH-8 & MED-5: MockESAdapter semantic fidelity across dissect, gsub, date, kv, json, grok, convert
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.adapters.es_mock import MockESAdapter, _del_dotted, _set_dotted
from parser_repair.adapters.llm_mock import _DYNAMIC_REDOS_PATTERN
from parser_repair.config import WorkbenchConfig
from parser_repair.core.c2_store import CaseBundle
from parser_repair.core.c5_linter import lint_raw_reply
from parser_repair.core.c6_c7_gates import (
    _check_docs_against_mapping,
    _extract_witness_probes,
    _validate_es_mapping_type,
    check_g6_static,
    evaluate_candidate,
    run_dynamic_redos_bank,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.rsigma_runner import RSigmaRunner, evaluate_sigma_rule
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_hex,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
    utc_now_iso,
)

_PIPELINE_ID = "logs-cisco_asa.log-default"
_CASE_ID = "case-0123456789abcdef"
_REQ_DIGEST = sha256_prefixed(b"rt3-request")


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


def _make_proposal(bundle: CaseBundle, ops: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema": "PatchProposal v1",
        "schema_version": "1.0.0",
        "job_id": "job-rt3-test",
        "producer": "C4 Proposer",
        "created_at": utc_now_iso(),
        "proposal_id": "prop-0123456789abcdef",
        "case_id": bundle.case_id,
        "provenance": {
            "repairer": "c4",
            "attempt": 1,
            "model_id": "Qwen3.8-27B-Q4_K_M",
            "request_digest": ZERO_SHA256_PREFIXED,
        },
        "kind": "patch",
        "ops": ops,
        "explanation": "RT3 adversarial candidate.",
    }


def _patch_bytes(ops: list[dict[str, Any]], explanation: str = "RT3 test patch.") -> bytes:
    return json.dumps(
        {
            "schema_version": "1.0.0",
            "kind": "patch",
            "ops": ops,
            "explanation": explanation,
        },
        separators=(",", ":"),
    ).encode("utf-8")


def _lint(
    raw: bytes,
    *,
    base_pipelines: dict[str, dict[str, Any]],
    schemas: SchemaRegistry,
    cas: CASStore,
) -> Any:
    return lint_raw_reply(
        raw,
        job_id="job-rt3-c5",
        case_id=_CASE_ID,
        attempt=1,
        producer="C4 Proposer",
        repairer="c4",
        model_id="Qwen3.8-27B-Q4_K_M",
        request_digest=_REQ_DIGEST,
        base_pipelines=base_pipelines,
        schemas=schemas,
        cas=cas,
    )


# ---------------------------------------------------------------------------
# CRIT-1: `_`-prefixed field smuggling blocked in C5, G2, and G5
# ---------------------------------------------------------------------------


def test_rt3_crit1_underscore_field_smuggling_blocked_in_c5_g2_and_g5(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_case01(project_root)
    orig_pat = base_body["processors"][0]["grok"]["patterns"][0]
    smuggled_pat = orig_pat.replace("%ASA-", "%(?<_smuggled_prefix>FTD)-")
    base_map = {bundle.base_pipeline: base_body}

    # 1. C5 rejects leading `_` in grok named captures, grok macros, field names, dissect & kv prefix
    smuggle_procs: list[dict[str, Any]] = [
        {"grok": {"field": "message", "patterns": [orig_pat, smuggled_pat]}},
        {"grok": {"field": "message", "patterns": ["%{WORD:_smuggled} %{GREEDYDATA:cisco.asa.msg}"]}},
        {"grok": {"field": "message", "patterns": ["(?P<_smuggled>FTD)"]}},
        {
            "grok": {
                "field": "message",
                "patterns": ["%{BAD_DEF}"],
                "pattern_definitions": {"BAD_DEF": "(?<_hidden>FTD)"},
            }
        },
        {"set": {"field": "_smuggled", "value": "oops"}},
        {"rename": {"field": "message", "target_field": "_smuggled"}},
        {"dissect": {"field": "message", "pattern": "%{_smuggled} %{rest}"}},
        {"kv": {"field": "message", "field_split": " ", "value_split": "=", "prefix": "_"}},
        {"kv": {"field": "message", "field_split": " ", "value_split": "=", "include_keys": ["_bad"]}},
    ]
    for proc in smuggle_procs:
        raw = _patch_bytes(
            [{"op": "replace", "pipeline": bundle.base_pipeline, "pointer": "/processors/0", "processor": proc}]
        )
        res = _lint(raw, base_pipelines=base_map, schemas=schemas, cas=cas)
        assert res.ok is False, f"Expected C5 rejection for {proc}"
        assert res.rejection["reason_code"] == "schema_violation"

    # 2. Defense-in-depth: even bypassing C5 directly into C6 Gates, G5 MUST reject `_smuggled_prefix`
    cand = copy.deepcopy(base_body)
    cand["processors"][0]["grok"]["patterns"] = [orig_pat, smuggled_pat]
    proposal = _make_proposal(
        bundle,
        [
            {
                "op": "replace",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/0",
                "processor": {"grok": {"field": "message", "patterns": [orig_pat, smuggled_pat]}},
            }
        ],
    )
    es = MockESAdapter(
        initial_pipelines={bundle.base_pipeline: base_body},
        index_mappings={bundle.index_name: bundle.index_mapping},
    )
    res_gate = evaluate_candidate(
        job_id="job-rt3-crit1",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=proposal,
        proposal_sha256=cas.put_json(proposal),
        candidate_pipeline=cand,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(cand))),
        es_read=ESReadClient(es),
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_gate.overall_pass is False
    assert res_gate.receipt is None
    assert res_gate.gate_report["gates"]["g5"]["status"] == "False"
    assert res_gate.gate_report["gates"]["g5"]["undeclared_fields"] >= 3

    # 3. Non-strict & empty mappings STILL reject top-level `_` keys while permitting `_ingest`
    es.set_index_mapping("idx-nonstrict", {"dynamic": True, "properties": {"message": {"type": "text"}}})
    pipe_both = {
        "processors": [
            {"grok": {"field": "message", "patterns": ["%{WORD:w}"], "trace_match": True}},
            {"set": {"field": "_smuggled", "value": "bad"}},
        ]
    }
    sim_ns = es.simulate_ingest_index("eval-es", "l15-g5-sim", "idx-nonstrict", pipe_both, [{"_source": {"message": "hi"}}])
    assert sim_ns["undeclared_fields"] == 1
    loc_u, loc_w = _check_docs_against_mapping(sim_ns["docs"], {"dynamic": True, "properties": {}})
    assert loc_u == 1 and loc_w == 0

    # `_ingest` alone MUST pass cleanly (e.g. trace_match)
    pipe_ingest_only = {"processors": [{"grok": {"field": "message", "patterns": ["%{WORD:w}"], "trace_match": True}}]}
    sim_ok = es.simulate_ingest_index("eval-es", "l15-g5-sim", "idx-nonstrict", pipe_ingest_only, [{"_source": {"message": "hi"}}])
    assert sim_ok["undeclared_fields"] == 0 and sim_ok["wrong_type_fields"] == 0


# ---------------------------------------------------------------------------
# CRIT-3: Java date `SSSSSS` & quoted literals never crash with `re.error`
# ---------------------------------------------------------------------------


def test_rt3_crit3_java_date_ssssss_and_quoted_literals_no_re_error_crash() -> None:
    es = MockESAdapter()

    # Microsecond SSSSSS format (previously crashed with `re.error: redefinition of group name 'f'`)
    p_micro = {"processors": [{"date": {"field": "ts", "formats": ["yyyy-MM-dd'T'HH:mm:ss.SSSSSSZ"]}}]}
    for raw_ts, expected_iso in (
        ("2026-11-23T10:15:30.123456Z", "2026-11-23T10:15:30.123Z"),
        ("2026-11-23T10:15:30.5Z", "2026-11-23T10:15:30.500Z"),
        ("2026-11-23T10:15:30.123456789Z", "2026-11-23T10:15:30.123Z"),
    ):
        sim = es.simulate_pipeline("eval-es", "l15-read", p_micro, [{"_source": {"ts": raw_ts}}])
        assert "error" not in sim["docs"][0], f"Unexpected failure on {raw_ts}: {sim}"
        assert sim["docs"][0]["doc"]["_source"]["@timestamp"] == expected_iso

    # Quoted literal matching a Java token ('HH') must stay literal, not become duplicate %H
    p_quoted = {"processors": [{"date": {"field": "ts", "formats": ["yyyy-MM-dd 'HH' HH:mm:ss"]}}]}
    sim_q = es.simulate_pipeline("eval-es", "l15-read", p_quoted, [{"_source": {"ts": "2026-11-23 HH 14:30:00"}}])
    assert "error" not in sim_q["docs"][0]
    assert sim_q["docs"][0]["doc"]["_source"]["@timestamp"] == "2026-11-23T14:30:00Z"

    # Intentionally repeated token format (yyyy-yyyy) MUST convert re.error to clean ES error, never crash
    p_dup_tok = {"processors": [{"date": {"field": "ts", "formats": ["yyyy-yyyy-MM-dd"]}}]}
    sim_dup = es.simulate_pipeline("eval-es", "l15-read", p_dup_tok, [{"_source": {"ts": "2026-2026-11-23"}}])
    assert "error" in sim_dup["docs"][0]
    assert sim_dup["docs"][0]["error"]["type"] == "illegal_argument_exception"


# ---------------------------------------------------------------------------
# HIGH-1: G5 scalar-on-object & object-on-scalar evasion blocked
# ---------------------------------------------------------------------------


def test_rt3_high1_g5_scalar_on_object_and_object_on_scalar_blocked() -> None:
    strict_mapping: dict[str, Any] = {
        "dynamic": "strict",
        "properties": {
            "source": {"properties": {"ip": {"type": "ip"}, "port": {"type": "integer"}}},
            "event": {"properties": {"code": {"type": "keyword"}}},
            "cisco": {"properties": {"asa": {"properties": {"severity": {"type": "keyword"}}}}},
            "message": {"type": "text"},
        },
    }
    nonstrict_mapping = copy.deepcopy(strict_mapping)
    nonstrict_mapping["dynamic"] = True

    es = MockESAdapter(index_mappings={"strict": strict_mapping, "nonstrict": nonstrict_mapping})

    # 1. Scalar-on-Object: `source="NOT_AN_OBJECT"`, `event=12345`, `cisco=True`
    scalar_on_obj_pipe = {
        "processors": [
            {"set": {"field": "source", "value": "NOT_AN_OBJECT"}},
            {"set": {"field": "event", "value": 12345}},
            {"set": {"field": "cisco", "value": True}},
        ]
    }
    for idx_name, mapping in (("strict", strict_mapping), ("nonstrict", nonstrict_mapping)):
        sim = es.simulate_ingest_index("eval-es", "l15-g5-sim", idx_name, scalar_on_obj_pipe, [{"_source": {"message": "x"}}])
        assert sim["wrong_type_fields"] == 3
        loc_u, loc_w = _check_docs_against_mapping(sim["docs"], mapping)
        assert loc_w == 3 and loc_u == 0

    # 2. Object-on-Scalar under non-strict mapping: `source.ip={"nested": "not-an-ip"}`
    obj_on_scalar_pipe = {"processors": [{"set": {"field": "source.ip.nested", "value": "not-an-ip"}}]}
    sim_oos = es.simulate_ingest_index("eval-es", "l15-g5-sim", "nonstrict", obj_on_scalar_pipe, [{"_source": {"message": "x"}}])
    assert sim_oos["wrong_type_fields"] == 1
    loc_u2, loc_w2 = _check_docs_against_mapping(sim_oos["docs"], nonstrict_mapping)
    assert loc_w2 == 1

    # 3. Empty dict leaf on scalar field also fails
    sim_empty_obj = [{"doc": {"_source": {"source": {"ip": {}}}}}]
    _, loc_w3 = _check_docs_against_mapping(sim_empty_obj, nonstrict_mapping)
    assert loc_w3 == 1


# ---------------------------------------------------------------------------
# HIGH-2: G5 impossible dates, int bit-widths, NaN, and invalid ECS ports
# ---------------------------------------------------------------------------


def test_rt3_high2_g5_impossible_dates_int_bounds_nan_and_ports() -> None:
    # Direct _validate_es_mapping_type checks
    assert _validate_es_mapping_type("2026-99-99T99:99:99Z", "date") is False
    assert _validate_es_mapping_type("2026-02-31T25:61:61+99:99", "date") is False
    assert _validate_es_mapping_type("2026-02-29T10:00:00Z", "date") is False
    assert _validate_es_mapping_type("2024-02-29T10:00:00Z", "date") is True
    assert _validate_es_mapping_type("2026-11-23", "date") is True

    assert _validate_es_mapping_type(127, "byte") is True
    assert _validate_es_mapping_type(-128, "byte") is True
    assert _validate_es_mapping_type(128, "byte") is False
    assert _validate_es_mapping_type(999999, "byte") is False
    assert _validate_es_mapping_type(32768, "short") is False
    assert _validate_es_mapping_type(10**20, "integer") is False
    assert _validate_es_mapping_type(2**63, "long") is False
    assert _validate_es_mapping_type(2**63 - 1, "long") is True

    assert _validate_es_mapping_type(float("nan"), "double") is False
    assert _validate_es_mapping_type(float("inf"), "float") is False
    assert _validate_es_mapping_type(float("-inf"), "double") is False
    assert _validate_es_mapping_type(3.14, "double") is True

    assert _validate_es_mapping_type(99999, "integer", "source.port") is False
    assert _validate_es_mapping_type(-1, "integer", "destination.port") is False
    assert _validate_es_mapping_type(443, "integer", "destination.port") is True
    assert _validate_es_mapping_type(0, "integer", "source.port") is True
    assert _validate_es_mapping_type(65535, "integer", "source.port") is True

    # End-to-end parity between MockESAdapter.simulate_ingest_index and _check_docs_against_mapping
    mapping = {
        "dynamic": "strict",
        "properties": {
            "@timestamp": {"type": "date"},
            "b": {"type": "byte"},
            "i": {"type": "integer"},
            "d": {"type": "double"},
            "source": {"properties": {"port": {"type": "integer"}}},
            "destination": {"properties": {"port": {"type": "integer"}}},
            "message": {"type": "text"},
        },
    }
    es = MockESAdapter(index_mappings={"idx": mapping})
    bad_pipe = {
        "processors": [
            {"set": {"field": "@timestamp", "value": "2026-99-99T99:99:99Z"}},
            {"set": {"field": "b", "value": 999999}},
            {"set": {"field": "i", "value": 10**20}},
            {"set": {"field": "d", "value": float("nan")}},
            {"set": {"field": "source.port", "value": 99999}},
            {"set": {"field": "destination.port", "value": -1}},
        ]
    }
    sim = es.simulate_ingest_index("eval-es", "l15-g5-sim", "idx", bad_pipe, [{"_source": {"message": "x"}}])
    assert sim["wrong_type_fields"] == 6
    _, loc_w = _check_docs_against_mapping(sim["docs"], mapping)
    assert loc_w == 6


# ---------------------------------------------------------------------------
# HIGH-3: G2 empty `expected: {}` vacuous pass & `_DEFAULT_CRITICAL_FIELDS` fallback
# ---------------------------------------------------------------------------


def test_rt3_high3_g2_empty_expected_oracle_and_default_critical_fields(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_case01(project_root)
    cand = copy.deepcopy(base_body)
    pat0 = cand["processors"][0]["grok"]["patterns"][0].replace("%ASA-", "%(?:ASA|FTD)-")
    cand["processors"][0]["grok"]["patterns"][0] = pat0
    proposal = _make_proposal(
        bundle,
        [
            {
                "op": "replace",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/0",
                "processor": {"grok": {"field": "message", "patterns": [pat0]}},
            }
        ],
    )
    es = MockESAdapter(
        initial_pipelines={bundle.base_pipeline: base_body},
        index_mappings={bundle.index_name: bundle.index_mapping},
    )
    es_read = ESReadClient(es)

    # 1. Setting heldout[0] oracle expected to `{}` MUST fail G2 (missing_or_wrong_ref_fields >= 1)
    ho_empty = copy.deepcopy(bundle.heldout_lines)
    ho_empty[0]["expected"] = {}
    oracle_empty = copy.deepcopy(bundle.oracle)
    if isinstance(oracle_empty.get("expected_by_event_id"), dict):
        oracle_empty["expected_by_event_id"][ho_empty[0]["event_id"]] = {}
    bundle_empty = CaseBundle(
        **{**bundle.__dict__, "heldout_lines": ho_empty, "oracle": oracle_empty}
    )
    res_empty = evaluate_candidate(
        job_id="job-rt3-high3-empty",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle_empty,
        proposal=proposal,
        proposal_sha256=cas.put_json(proposal),
        candidate_pipeline=cand,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(cand))),
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_empty.overall_pass is False
    assert res_empty.gate_report["gates"]["g2"]["status"] == "False"
    assert res_empty.gate_report["gates"]["g2"]["missing_or_wrong_ref_fields"] >= 1
    assert res_empty.receipt is None

    # 2. Omitting `critical_fields` from oracle falls back to _DEFAULT_CRITICAL_FIELDS
    oracle_no_crit = copy.deepcopy(bundle.oracle)
    oracle_no_crit.pop("critical_fields", None)
    bundle_no_crit = CaseBundle(**{**bundle.__dict__, "oracle": oracle_no_crit})
    cand_spurious = copy.deepcopy(cand)
    cand_spurious["processors"].append(
        {"set": {"field": "event.action", "value": "allow", "if": "ctx.message.contains('%FTD-')"}}
    )
    res_crit = evaluate_candidate(
        job_id="job-rt3-high3-crit",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle_no_crit,
        proposal=proposal,
        proposal_sha256=cas.put_json(proposal),
        candidate_pipeline=cand_spurious,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(cand_spurious))),
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_crit.gate_report["gates"]["g2"]["added_critical_fields"] >= 3
    assert res_crit.gate_report["gates"]["g2"]["status"] == "False"
    assert res_crit.overall_pass is False


# ---------------------------------------------------------------------------
# HIGH-4: G6 broadened_captures unwrapping/rename-chains + Thompson & prefixed ReDoS
# ---------------------------------------------------------------------------


def test_rt3_high4_g6_broadened_captures_and_thompson_prefixed_redos(
    project_root: Path,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_case01(project_root)
    crit = set(bundle.oracle["critical_fields"])

    # 1. Custom macro wrapping catch-all `(?:.+)` + chained custom macro `.{1,}`
    prop_custom = _make_proposal(
        bundle,
        [
            {
                "op": "replace",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/0",
                "processor": {
                    "grok": {
                        "field": "message",
                        "patterns": [r"%{SNEAKY:source.ip} %{CHAIN:destination.ip}"],
                        "pattern_definitions": {
                            "SNEAKY": r"(?:.+)",
                            "INNER": r".{1,}",
                            "CHAIN": r"(?:%{INNER})",
                        },
                    }
                },
            }
        ],
    )
    _, broad1 = check_g6_static(
        proposal=prop_custom,
        candidate_pipeline=base_body,
        shown_failing=bundle.shown_failing,
        critical_fields=crit,
    )
    assert any("SNEAKY:source.ip" in b for b in broad1)
    assert any("CHAIN:destination.ip" in b for b in broad1)

    # 2. Raw negated class / grouped / quantified named captures on critical fields
    prop_raw = _make_proposal(
        bundle,
        [
            {
                "op": "replace",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/0",
                "processor": {
                    "grok": {
                        "field": "message",
                        "patterns": [
                            r"(?<source.ip>[^\s/]+) (?<destination.ip>(?:.+)) (?<user.name>.{1,})"
                        ],
                    }
                },
            }
        ],
    )
    _, broad2 = check_g6_static(
        proposal=prop_raw,
        candidate_pipeline=base_body,
        shown_failing=bundle.shown_failing,
        critical_fields=crit,
    )
    assert any("wildcard:source.ip" in b for b in broad2)
    assert any("wildcard:destination.ip" in b for b in broad2)
    assert any("wildcard:user.name" in b for b in broad2)

    # 3. Temp field + rename chain (`%{DATA:cisco.asa.reason}` + `rename -> tmp2 -> source.ip`)
    prop_rename = _make_proposal(
        bundle,
        [
            {
                "op": "insert",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/2",
                "processor": {"rename": {"field": "tmp2", "target_field": "source.ip"}},
            },
            {
                "op": "insert",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/1",
                "processor": {"rename": {"field": "cisco.asa.reason", "target_field": "tmp2"}},
            },
            {
                "op": "replace",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/0",
                "processor": {"grok": {"field": "message", "patterns": [r"%{DATA:cisco.asa.reason}"]}},
            },
        ],
    )
    _, broad3 = check_g6_static(
        proposal=prop_rename,
        candidate_pipeline=base_body,
        shown_failing=bundle.shown_failing,
        critical_fields=crit,
    )
    assert any("DATA:cisco.asa.reason->source.ip" in b for b in broad3)

    # 3b. Proposal inserts ONLY `rename tmp_raw -> source.ip` onto an EXISTING broad capture
    existing_broad_pipe = {
        "description": "existing broad capture",
        "processors": [
            {"grok": {"field": "message", "patterns": [r"%{DATA:tmp_raw}"]}},
            {"rename": {"field": "tmp_raw", "target_field": "source.ip"}},
        ],
    }
    prop_rename_only = _make_proposal(
        bundle,
        [
            {
                "op": "insert",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/1",
                "processor": {"rename": {"field": "tmp_raw", "target_field": "source.ip"}},
            },
        ],
    )
    _, broad3b = check_g6_static(
        proposal=prop_rename_only,
        candidate_pipeline=existing_broad_pipe,
        shown_failing=bundle.shown_failing,
        critical_fields=crit,
    )
    assert any("DATA:tmp_raw->source.ip" in b for b in broad3b)

    # 4. C5 statically rejects `>= 8` consecutive overlapping optional atoms (Thompson bomb)
    prefixed_thompson = "^XY" + ("z?" * 28) + ("z" * 28) + "Q$"
    raw_bomb = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/0",
                "processor": {"gsub": {"field": "message", "pattern": prefixed_thompson, "replacement": ""}},
            }
        ]
    )
    res_c5 = _lint(raw_bomb, base_pipelines={bundle.base_pipeline: base_body}, schemas=schemas, cas=cas)
    assert res_c5.ok is False and res_c5.rejection["reason_code"] == "redos_risk"

    # Disjoint optional atoms + authorized _DYNAMIC_REDOS_PATTERN still pass C5
    for ok_pat in ("a?b?c?d?e?f?g?h?", _DYNAMIC_REDOS_PATTERN):
        raw_ok = _patch_bytes(
            [
                {
                    "op": "replace",
                    "pipeline": bundle.base_pipeline,
                    "pointer": "/processors/0",
                    "processor": {"gsub": {"field": "message", "pattern": ok_pat, "replacement": ""}},
                }
            ]
        )
        assert _lint(raw_ok, base_pipelines={bundle.base_pipeline: base_body}, schemas=schemas, cas=cas).ok is True

    # 5. C6 witness probes include leading literal prefix `"XY"` & kill prefixed ReDoS bombs
    witnesses = _extract_witness_probes(prefixed_thompson)
    assert any(w.startswith("XYzzzz") for w in witnesses)
    ok_t, failed_t = run_dynamic_redos_bank(
        {"processors": [{"gsub": {"field": "message", "pattern": prefixed_thompson, "replacement": ""}}]},
        timeout_s=0.5,
    )
    assert ok_t is False and any("redos_timeout" in f for f in failed_t)

    prefixed_alt_bomb = "^XY" + ("(?:z|zz)" * 32) + "Q$"
    ok_a, failed_a = run_dynamic_redos_bank(
        {"processors": [{"gsub": {"field": "message", "pattern": prefixed_alt_bomb, "replacement": ""}}]},
        timeout_s=0.5,
    )
    assert ok_a is False and any("redos_timeout" in f for f in failed_a)


# ---------------------------------------------------------------------------
# HIGH-5: RSigmaRunner tokenizer, quantifiers, hyphenated idents, modifiers, keywords
# ---------------------------------------------------------------------------


def test_rt3_high5_rsigma_runner_engine_hardening(tmp_path: Path) -> None:
    # 1. Trailing garbage in condition rejected with ValueError (never silently dropped)
    with pytest.raises(ValueError):
        evaluate_sigma_rule(
            {"detection": {"sel": {"a": 1}, "condition": "sel!@#"}},
            {"a": 1},
        )

    # 2. Wildcard prefix quantifiers (`1 of *_sel`, `all of *`)
    rule_wc1 = {
        "detection": {
            "a_sel": {"x": 1},
            "b_sel": {"x": 2},
            "condition": "1 of *_sel",
        }
    }
    assert evaluate_sigma_rule(rule_wc1, {"x": 2}) is True
    assert evaluate_sigma_rule(rule_wc1, {"x": 9}) is False

    rule_wc_all = {
        "detection": {
            "s1": {"a": 1},
            "s2": {"b": 2},
            "condition": "all of *",
        }
    }
    assert evaluate_sigma_rule(rule_wc_all, {"a": 1, "b": 2}) is True
    assert evaluate_sigma_rule(rule_wc_all, {"a": 1, "b": 9}) is False

    # 3. Hyphenated identifier starting with keyword (`not-found`) is NOT split into `not found`
    rule_hyph = {
        "detection": {
            "not-found": {"status": 404},
            "found": {"status": 200},
            "condition": "not-found",
        }
    }
    assert evaluate_sigma_rule(rule_hyph, {"status": 404}) is True
    assert evaluate_sigma_rule(rule_hyph, {"status": 200}) is False

    # 4. `timeframe` inside detection is ignored by `all of them` / `1 of them`
    rule_tf = {
        "detection": {
            "sel": {"a": 1},
            "timeframe": "5m",
            "condition": "all of them",
        }
    }
    assert evaluate_sigma_rule(rule_tf, {"a": 1}) is True

    # 5. Unsupported modifier (`|gt`) fails closed with ValueError (and engine_errors == 1)
    rule_gt = {
        "detection": {
            "sel": {"destination.port|gt": 1024},
            "condition": "sel",
        }
    }
    with pytest.raises(ValueError):
        evaluate_sigma_rule(rule_gt, {"destination": {"port": 8080}})
    with pytest.raises(ValueError):
        evaluate_sigma_rule(rule_gt, {})

    gt_file = tmp_path / "gt.yml"
    gt_file.write_text(
        "title: GT\nid: gt-1\ndetection:\n  sel:\n    destination.port|gt: 1024\n  condition: sel\n",
        encoding="utf-8",
    )
    res_gt = RSigmaRunner(rsigma_bin="__offline__").evaluate(
        rules_path=gt_file,
        expected_events=[(sha256_hex(b"e1"), {"destination": {"port": 8080}})],
        actual_events=[(sha256_hex(b"e1"), {"destination": {"port": 8080}})],
    )
    assert res_gt.engine_errors == 1

    # 6. Stacked string modifiers applied conjunctively (`|contains|endswith`)
    rule_stack = {
        "detection": {
            "sel": {"msg|contains|endswith": "abc"},
            "condition": "sel",
        }
    }
    assert evaluate_sigma_rule(rule_stack, {"msg": "xxabc_NOT_END"}) is False
    assert evaluate_sigma_rule(rule_stack, {"msg": "xxabc"}) is True

    # 7. Dict actual values rejected (no `str(dict)` coercion); bare keywords scan leaf values only
    rule_dict = {"detection": {"sel": {"source|contains": "ip"}, "condition": "sel"}}
    assert evaluate_sigma_rule(rule_dict, {"source": {"ip": "1.2.3.4"}}) is False

    rule_kw = {"detection": {"kw": ["source"], "condition": "kw"}}
    assert evaluate_sigma_rule(rule_kw, {"source": {"ip": "1.2.3.4"}}) is False
    rule_kw_val = {"detection": {"kw": ["1.2.3.4"], "condition": "kw"}}
    assert evaluate_sigma_rule(rule_kw_val, {"source": {"ip": "1.2.3.4"}}) is True

    # 8. Wildcard `\Z` + `re.DOTALL` (no trailing newline bypass; matches across newlines)
    rule_nl1 = {"detection": {"sel": {"msg": "foo?"}, "condition": "sel"}}
    assert evaluate_sigma_rule(rule_nl1, {"msg": "foob\n"}) is False
    assert evaluate_sigma_rule(rule_nl1, {"msg": "foob"}) is True

    rule_nl2 = {"detection": {"sel": {"msg": "foo*"}, "condition": "sel"}}
    assert evaluate_sigma_rule(rule_nl2, {"msg": "foo\nbar"}) is True

    # 9. Empty `{}` selection returns False (not vacuously True)
    rule_empty = {"detection": {"sel": {}, "condition": "sel"}}
    assert evaluate_sigma_rule(rule_empty, {"a": 1}) is False


# ---------------------------------------------------------------------------
# HIGH-6: MockESAdapter dotted-vs-nested shadowing eliminated
# ---------------------------------------------------------------------------


def test_rt3_high6_mock_es_dotted_vs_nested_shadowing_eliminated() -> None:
    es = MockESAdapter()

    # 1. `convert` in-place on flat dotted key removes stale flat key so downstream reads updated int
    p_conv = {
        "processors": [
            {"convert": {"field": "source.port", "type": "integer"}},
            {"set": {"field": "copied_port", "copy_from": "source.port"}},
        ]
    }
    sim1 = es.simulate_pipeline("eval-es", "l15-read", p_conv, [{"_source": {"source.port": "443"}}])
    src1 = sim1["docs"][0]["doc"]["_source"]
    assert "source.port" not in src1
    assert src1["source"]["port"] == 443
    assert src1["copied_port"] == 443

    # 2. `json(add_to_root=True)` flat dotted key overwritten by `set` removes stale flat key
    p_json = {
        "processors": [
            {"json": {"field": "raw", "add_to_root": True}},
            {"set": {"field": "source.ip", "value": "192.168.1.1"}},
            {"set": {"field": "copied_ip", "copy_from": "source.ip"}},
        ]
    }
    sim2 = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        p_json,
        [{"_source": {"raw": '{"source.ip": "NOT-AN-IP"}'}}],
    )
    src2 = sim2["docs"][0]["doc"]["_source"]
    assert "source.ip" not in src2
    assert src2["source"]["ip"] == "192.168.1.1"
    assert src2["copied_ip"] == "192.168.1.1"

    # 3. Direct `_set_dotted` & `_del_dotted` clean both flat and nested representations
    doc: dict[str, Any] = {"source.ip": "stale", "source": {"ip": "nested", "port": 80}}
    assert _del_dotted(doc, "source.ip") is True
    assert "source.ip" not in doc and "ip" not in doc["source"]
    assert doc["source"]["port"] == 80
    doc2: dict[str, Any] = {"a.b": "old"}
    _set_dotted(doc2, "a.b", "new")
    assert "a.b" not in doc2 and doc2["a"]["b"] == "new"


# ---------------------------------------------------------------------------
# HIGH-7: MockESAdapter `if` expressions & `on_failure` execution
# ---------------------------------------------------------------------------


def test_rt3_high7_mock_es_if_expressions_and_on_failure_chains() -> None:
    es = MockESAdapter()

    # 1. `@` and `-` supported in `ctx` paths (`ctx['@timestamp'] == null`, `ctx['my-key']?.contains(...)`)
    p_if = {
        "processors": [
            {"set": {"field": "hit_ts", "value": True, "if": "ctx['@timestamp'] == null"}},
            {"set": {"field": "hit_dash", "value": True, "if": "ctx['my-key']?.contains('ok')"}},
        ]
    }
    src = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        p_if,
        [{"_source": {"m": "hi", "my-key": "status=ok"}}],
    )["docs"][0]["doc"]["_source"]
    assert src["hit_ts"] is True
    assert src["hit_dash"] is True

    # 2. Unsupported operator (`ctx.port > 1024`) raises `script_exception` instead of silent False
    p_bad_if = {"processors": [{"set": {"field": "x", "value": 1, "if": "ctx.port > 1024"}}]}
    res_bad = es.simulate_pipeline("eval-es", "l15-read", p_bad_if, [{"_source": {"port": 8080}}])
    assert "error" in res_bad["docs"][0]
    assert res_bad["docs"][0]["error"]["type"] == "script_exception"

    # 3. Processor-level `on_failure` runs on `_ProcessorError` and lets pipeline continue
    p_proc_of = {
        "processors": [
            {
                "grok": {
                    "field": "message",
                    "patterns": ["^NEVER_MATCH$"],
                    "tag": "strict_grok",
                    "on_failure": [
                        {"set": {"field": "error.handled", "value": True}},
                        {"set": {"field": "error.msg", "value": "{{_ingest.on_failure_message}}"}},
                    ],
                }
            },
            {"set": {"field": "after_ran", "value": True}},
        ]
    }
    res_pof = es.simulate_pipeline("eval-es", "l15-read", p_proc_of, [{"_source": {"message": "hello"}}])
    assert "error" not in res_pof["docs"][0]
    src_pof = res_pof["docs"][0]["doc"]["_source"]
    assert src_pof["error"]["handled"] is True
    assert "do not match" in src_pof["error"]["msg"]
    assert src_pof["after_ran"] is True

    # 4. Pipeline-level `on_failure` runs when a processor fails without local handler
    p_pipe_of = {
        "processors": [
            {"grok": {"field": "message", "patterns": ["^NEVER_MATCH$"]}},
            {"set": {"field": "should_not_run", "value": True}},
        ],
        "on_failure": [
            {"set": {"field": "pipeline_caught", "value": True}},
        ],
    }
    res_pipe_of = es.simulate_pipeline("eval-es", "l15-read", p_pipe_of, [{"_source": {"message": "hello"}}])
    assert "error" not in res_pipe_of["docs"][0]
    src_pipe_of = res_pipe_of["docs"][0]["doc"]["_source"]
    assert src_pipe_of["pipeline_caught"] is True
    assert "should_not_run" not in src_pipe_of


# ---------------------------------------------------------------------------
# HIGH-8 & MED-5: MockESAdapter 10-processor semantic fidelity
# ---------------------------------------------------------------------------


def test_rt3_high8_and_med5_mock_es_processor_semantic_fidelity(
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    es = MockESAdapter()

    # 1. dissect: named refs `%{?k}=%{&k}` AND preserving initial assignment before `%{+k}`
    p_dissect = {
        "processors": [
            {"dissect": {"field": "m1", "pattern": "%{?k}=%{&k}"}},
            {"dissect": {"field": "m2", "pattern": "%{ts} %{+ts}", "append_separator": " "}},
        ]
    }
    src_d = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        p_dissect,
        [{"_source": {"m1": "action=deny", "m2": "Nov 23"}}],
    )["docs"][0]["doc"]["_source"]
    assert src_d["action"] == "deny"
    assert "&k" not in src_d
    assert src_d["ts"] == "Nov 23"

    # 2. gsub: Java `$1`..`$9` / `${1}` / `\$` AND `target_field`
    p_gsub = {
        "processors": [
            {
                "gsub": {
                    "field": "raw",
                    "target_field": "swapped",
                    "pattern": r"([a-z]+):(\d+)",
                    "replacement": r"$2-$1",
                }
            },
            {
                "gsub": {
                    "field": "price",
                    "pattern": r"(\d+)",
                    "replacement": r"\$${1}",
                }
            },
        ]
    }
    src_g = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        p_gsub,
        [{"_source": {"raw": "host:443", "price": "50"}}],
    )["docs"][0]["doc"]["_source"]
    assert src_g["raw"] == "host:443"
    assert src_g["swapped"] == "443-host"
    assert src_g["price"] == "$50"

    # 3. date: timezone (`Asia/Dubai`), `output_format`, leap day `Feb 29`, date-only `strict_date_optional_time`, `EEE` & `X`
    p_date = {
        "processors": [
            {
                "date": {
                    "field": "dubai_ts",
                    "formats": ["yyyy-MM-dd HH:mm:ss"],
                    "timezone": "Asia/Dubai",
                    "target_field": "d_dubai",
                }
            },
            {
                "date": {
                    "field": "dubai_ts",
                    "formats": ["yyyy-MM-dd HH:mm:ss"],
                    "timezone": "Asia/Dubai",
                    "output_format": "yyyy/MM/dd HH:mm",
                    "target_field": "d_fmt",
                }
            },
            {
                "date": {
                    "field": "leap_ts",
                    "formats": ["MMM dd HH:mm:ss"],
                    "target_field": "d_leap",
                }
            },
            {
                "date": {
                    "field": "date_only",
                    "formats": ["strict_date_optional_time"],
                    "target_field": "d_only",
                }
            },
            {
                "date": {
                    "field": "rfc_ts",
                    "formats": ["EEE MMM dd HH:mm:ss yyyy X"],
                    "target_field": "d_eee",
                }
            },
        ]
    }
    src_dt = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        p_date,
        [
            {
                "_source": {
                    "dubai_ts": "2026-11-23 10:00:00",
                    "leap_ts": "Feb 29 05:12:33",
                    "date_only": "2026-11-23",
                    "rfc_ts": "Mon Nov 23 10:00:00 2026 +04",
                }
            }
        ],
    )["docs"][0]["doc"]["_source"]
    assert src_dt["d_dubai"] == "2026-11-23T06:00:00Z"
    assert src_dt["d_fmt"] == "2026/11/23 06:00"
    assert src_dt["d_leap"] == "2024-02-29T05:12:33Z"
    assert src_dt["d_only"] == "2026-11-23T00:00:00Z"
    assert src_dt["d_eee"] == "2026-11-23T06:00:00Z"

    # 4. kv: mid-token apostrophe (`O'Brien`), `strip_brackets=False`, duplicate keys
    p_kv = {
        "processors": [
            {
                "kv": {
                    "field": "m_apos",
                    "field_split": " ",
                    "value_split": "=",
                    "target_field": "kv1",
                }
            },
            {
                "kv": {
                    "field": "m_nostrip",
                    "field_split": " ",
                    "value_split": "=",
                    "strip_brackets": False,
                    "target_field": "kv2",
                }
            },
            {
                "kv": {
                    "field": "m_dups",
                    "field_split": " ",
                    "value_split": "=",
                    "target_field": "kv3",
                }
            },
        ]
    }
    src_kv = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        p_kv,
        [
            {
                "_source": {
                    "m_apos": "user=O'Brien dst=1.2.3.4 action=allow",
                    "m_nostrip": 'a="quoted" b=[br]',
                    "m_dups": "tag=one tag=two tag=three",
                }
            }
        ],
    )["docs"][0]["doc"]["_source"]
    assert src_kv["kv1"] == {"user": "O'Brien", "dst": "1.2.3.4", "action": "allow"}
    assert src_kv["kv2"] == {"a": '"quoted"', "b": "[br]"}
    assert src_kv["kv3"] == {"tag": ["one", "two", "three"]}

    # 5. json: reject NaN even when strict_json_parsing=False, honor allow_duplicate_keys=False, deep-merge
    sim_nan = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        {"processors": [{"json": {"field": "raw", "strict_json_parsing": False}}]},
        [{"_source": {"raw": '{"x": NaN}'}}],
    )
    assert "error" in sim_nan["docs"][0]

    sim_dup = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        {"processors": [{"json": {"field": "raw", "allow_duplicate_keys": False}}]},
        [{"_source": {"raw": '{"k": 1, "k": 2}'}}],
    )
    assert "error" in sim_dup["docs"][0]

    src_merge = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        {
            "processors": [
                {"json": {"field": "raw", "add_to_root": True, "add_to_root_conflict_strategy": "merge"}}
            ]
        },
        [{"_source": {"raw": '{"source":{"nat":{"port":443}}}', "source": {"nat": {"ip": "198.51.100.1"}}}}],
    )["docs"][0]["doc"]["_source"]
    assert src_merge["source"]["nat"] == {"ip": "198.51.100.1", "port": 443}

    # 6. grok: compressed IPv6 (`2001:db8::1`) matches AND passes C5 static ReDoS
    p_v6 = {"processors": [{"grok": {"field": "message", "patterns": ["src=%{IPV6:source.ip} dst=%{IP:destination.ip}"]}}]}
    sim_v6 = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        p_v6,
        [{"_source": {"message": "src=2001:db8::1 dst=::ffff:192.0.2.1"}}],
    )
    assert "error" not in sim_v6["docs"][0]
    assert sim_v6["docs"][0]["doc"]["_source"]["source"]["ip"] == "2001:db8::1"
    assert sim_v6["docs"][0]["doc"]["_source"]["destination"]["ip"] == "::ffff:192.0.2.1"

    raw_v6 = _patch_bytes(
        [{"op": "replace", "pipeline": _PIPELINE_ID, "pointer": "/processors/0", "processor": p_v6["processors"][0]}]
    )
    res_v6_c5 = _lint(raw_v6, base_pipelines={_PIPELINE_ID: {"processors": [{"set": {"field": "x", "value": "1"}}]}}, schemas=schemas, cas=cas)
    assert res_v6_c5.ok is True

    # 7. convert: numeric bool mapping + JSON serialization for dict/list -> string
    p_conv = {
        "processors": [
            {"convert": {"field": "n1", "type": "boolean"}},
            {"convert": {"field": "n0", "type": "boolean"}},
            {"convert": {"field": "obj", "type": "string"}},
        ]
    }
    src_c = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        p_conv,
        [{"_source": {"n1": 1, "n0": 0, "obj": {"a": 1, "ok": True}}}],
    )["docs"][0]["doc"]["_source"]
    assert src_c["n1"] is True
    assert src_c["n0"] is False
    assert src_c["obj"] == '{"a":1,"ok":true}'
    assert json.loads(src_c["obj"]) == {"a": 1, "ok": True}
