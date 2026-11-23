"""Unit & branch tests for C6/C7 deterministic replay sandbox and gates G1–G6."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core.c2_store import CaseBundle
from parser_repair.core.c6_c7_gates import (
    DYNAMIC_PROBE_CLASSES,
    PROBE_SIZE_BYTES,
    _expand_grok_to_regex,
    _json_value_equal,
    _validate_es_mapping_type,
    check_g6_static,
    compute_bundle_sha256,
    evaluate_candidate,
    generate_redos_probes,
    resolve_environment_sha256,
    run_post_release_replay,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
    utc_now_iso,
)
from parser_repair.errors import ReasonCode, WorkbenchError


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


def _make_fixed_case01(base_body: dict[str, Any], bundle: CaseBundle) -> tuple[dict[str, Any], dict[str, Any]]:
    cand = copy.deepcopy(base_body)
    pat0 = cand["processors"][0]["grok"]["patterns"][0].replace("%ASA-", "%(?:ASA|FTD)-")
    cand["processors"][0]["grok"]["patterns"][0] = pat0
    proposal = {
        "schema": "PatchProposal v1",
        "schema_version": "1.0.0",
        "job_id": "job-test-01",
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
        "ops": [
            {
                "op": "replace",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/0",
                "processor": {
                    "grok": {
                        "field": "message",
                        "patterns": [pat0],
                    }
                },
            }
        ],
        "explanation": "Allow both ASA and FTD prefixes.",
    }
    return cand, proposal


def _make_es(bundle: CaseBundle, base_body: dict[str, Any]) -> tuple[MockESAdapter, ESReadClient]:
    adapter = MockESAdapter(
        initial_pipelines={bundle.base_pipeline: base_body},
        index_mappings={bundle.index_name: bundle.index_mapping},
    )
    return adapter, ESReadClient(adapter)


def test_evaluate_candidate_held_out_happy_path_and_method_receipt_pins(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_case01(project_root)
    cand, proposal = _make_fixed_case01(base_body, bundle)
    _, es_read = _make_es(bundle, base_body)
    rsigma = RSigmaRunner()

    prop_sha = cas.put_json(proposal)
    cand_sha = sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(cand)))
    model_sha = "sha256:" + "a" * 64
    prompt_sha = "sha256:" + "b" * 64

    # C4 method -> non-null model_sha256 & prompt_sha256 in EvidenceReceipt v1
    res_c4 = evaluate_candidate(
        job_id="job-c4-happy",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=proposal,
        proposal_sha256=prop_sha,
        candidate_pipeline=cand,
        candidate_sha256=cand_sha,
        es_read=es_read,
        rsigma=rsigma,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
        model_sha256=model_sha,
        prompt_sha256=prompt_sha,
    )
    assert res_c4.overall_pass is True
    assert res_c4.inconclusive is False
    assert res_c4.redos_timed_out is False
    assert res_c4.receipt is not None and res_c4.receipt_sha256 is not None
    assert res_c4.receipt["model_sha256"] == model_sha
    assert res_c4.receipt["prompt_sha256"] == prompt_sha
    assert res_c4.gate_report["gates"]["g1"]["status"] == "True"
    assert res_c4.gate_report["gates"]["g2"]["status"] == "True"
    assert res_c4.gate_report["gates"]["g2"]["distinct_heldout_count"] == 3
    assert res_c4.gate_report["gates"]["g3"] == {
        "status": "N/A",
        "deferred": True,
        "ocsf_version": "1.9.0",
        "class_uid": 4001,
    }
    assert res_c4.gate_report["gates"]["g4"]["status"] == "True"
    assert res_c4.gate_report["gates"]["g4"]["vacuous"] is False
    assert res_c4.gate_report["gates"]["g5"]["status"] == "True"
    assert res_c4.gate_report["gates"]["g5"]["destination_doc_count_post_check"] == 0
    assert res_c4.gate_report["gates"]["g6"]["status"] == "True"
    assert cas.exists(res_c4.replay_report_sha256)
    assert cas.exists(res_c4.gate_report_sha256)
    assert cas.exists(res_c4.receipt_sha256)

    # b1_v1 and manual methods -> model_sha256 & prompt_sha256 MUST be null in EvidenceReceipt v1
    for non_c4_method in ("b1_v1", "manual"):
        res_other = evaluate_candidate(
            job_id=f"job-{non_c4_method}-happy",
            attempt_no=1,
            method=non_c4_method,
            scope="held_out",
            bundle=bundle,
            proposal=proposal,
            proposal_sha256=prop_sha,
            candidate_pipeline=cand,
            candidate_sha256=cand_sha,
            es_read=es_read,
            rsigma=rsigma,
            schemas=schemas,
            cas=cas,
            config=workbench_config,
            model_sha256=model_sha,  # intentionally passed; must be forced to None!
            prompt_sha256=prompt_sha,
        )
        assert res_other.overall_pass is True
        assert res_other.receipt is not None
        assert res_other.receipt["model_sha256"] is None
        assert res_other.receipt["prompt_sha256"] is None


def test_search_pass_enforces_zero_heldout_and_no_receipt(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_case01(project_root)
    cand, proposal = _make_fixed_case01(base_body, bundle)
    _, es_read = _make_es(bundle, base_body)

    # Poison heldout_lines so any accidental evaluation of heldout_lines would fail G2!
    poisoned_bundle = CaseBundle(
        **{
            **bundle.__dict__,
            "heldout_lines": [
                {
                    "event_id": "f" * 64,
                    "device": "poison",
                    "message": "UNPARSEABLE POISON LINE",
                    "expected": {"event": {"code": "999999"}},
                }
            ],
        }
    )

    res = evaluate_candidate(
        job_id="job-search-pass",
        attempt_no=1,
        method="b1_v1",
        scope="search_pass",
        bundle=poisoned_bundle,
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
    assert res.overall_pass is True
    assert res.gate_report["scope"] == "search_pass"
    assert res.gate_report["gates"]["g2"]["distinct_heldout_count"] == 0
    assert res.receipt is None
    assert res.receipt_sha256 is None


def test_g1_zero_old_events_and_regression_fail_closed(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_case01(project_root)
    cand, proposal = _make_fixed_case01(base_body, bundle)
    _, es_read = _make_es(bundle, base_body)
    prop_sha = cas.put_json(proposal)
    cand_sha = sha256_prefixed(canonical_json_bytes(cand))

    # 1. Zero old events MUST fail G1 closed
    empty_old_bundle = CaseBundle(**{**bundle.__dict__, "old_events": []})
    res_empty = evaluate_candidate(
        job_id="job-g1-empty",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=empty_old_bundle,
        proposal=proposal,
        proposal_sha256=prop_sha,
        candidate_pipeline=cand,
        candidate_sha256=cand_sha,
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_empty.gate_report["gates"]["g1"]["status"] == "False"
    assert res_empty.gate_report["gates"]["g1"]["old_events_checked"] == 0
    assert res_empty.overall_pass is False

    # 2. Candidate replacing %ASA- with %FTD- only breaks legacy old events -> G1 False
    broken_old_cand = copy.deepcopy(base_body)
    broken_old_cand["processors"][0]["grok"]["patterns"][0] = base_body["processors"][0]["grok"][
        "patterns"
    ][0].replace("%ASA-", "%FTD-")
    res_reg = evaluate_candidate(
        job_id="job-g1-reg",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=proposal,
        proposal_sha256=prop_sha,
        candidate_pipeline=broken_old_cand,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(broken_old_cand)),
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_reg.gate_report["gates"]["g1"]["status"] == "False"
    assert res_reg.gate_report["gates"]["g1"]["changed_count"] == len(bundle.old_events)
    assert res_reg.overall_pass is False

    # 3. Cached old outputs mismatch also triggers G1 False
    tampered_cache = {
        ev["event_id"]: {"event": {"code": "WRONG"}} for ev in bundle.old_events
    }
    res_cache = evaluate_candidate(
        job_id="job-g1-cache",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=proposal,
        proposal_sha256=prop_sha,
        candidate_pipeline=cand,
        candidate_sha256=cand_sha,
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
        cached_old_outputs=tampered_cache,
    )
    assert res_cache.gate_report["gates"]["g1"]["status"] == "False"
    assert res_cache.gate_report["gates"]["g1"]["changed_count"] == len(bundle.old_events)


def test_g2_inconclusive_under_3_distinct_heldout_and_duplicate_lines(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_case01(project_root)
    cand, proposal = _make_fixed_case01(base_body, bundle)
    _, es_read = _make_es(bundle, base_body)
    prop_sha = cas.put_json(proposal)
    cand_sha = sha256_prefixed(canonical_json_bytes(cand))

    # Case A: only 2 held-out lines -> Inconclusive
    two_held = CaseBundle(**{**bundle.__dict__, "heldout_lines": bundle.heldout_lines[:2]})
    res2 = evaluate_candidate(
        job_id="job-g2-two",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=two_held,
        proposal=proposal,
        proposal_sha256=prop_sha,
        candidate_pipeline=cand,
        candidate_sha256=cand_sha,
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res2.inconclusive is True
    assert res2.overall_pass is False
    assert res2.gate_report["gates"]["g2"]["status"] == "Inconclusive"
    assert res2.gate_report["gates"]["g2"]["distinct_heldout_count"] == 2
    assert res2.gate_report["gates"]["g2"]["field_f1"] is None
    assert res2.receipt is None

    # Case B: 3 entries with duplicate identical message -> only 1 distinct -> Inconclusive
    dup_line = copy.deepcopy(bundle.heldout_lines[0])
    dup_held = CaseBundle(
        **{
            **bundle.__dict__,
            "heldout_lines": [
                {**dup_line, "event_id": "1" * 64},
                {**dup_line, "event_id": "2" * 64},
                {**dup_line, "event_id": "3" * 64},
            ],
        }
    )
    res_dup = evaluate_candidate(
        job_id="job-g2-dup",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=dup_held,
        proposal=proposal,
        proposal_sha256=prop_sha,
        candidate_pipeline=cand,
        candidate_sha256=cand_sha,
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_dup.inconclusive is True
    assert res_dup.gate_report["gates"]["g2"]["distinct_heldout_count"] == 1


def test_g2_json_type_strictness_and_added_critical_field(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_case01(project_root)
    cand, proposal = _make_fixed_case01(base_body, bundle)
    _, es_read = _make_es(bundle, base_body)
    prop_sha = cas.put_json(proposal)

    # 1. Remove destination.port convert -> stays string "3389" instead of int 3389 -> G2 & G5 fail
    str_port_cand = copy.deepcopy(cand)
    str_port_cand["processors"] = [
        p for p in str_port_cand["processors"] if p.get("convert", {}).get("field") != "destination.port"
    ]
    res_type = evaluate_candidate(
        job_id="job-g2-strport",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=proposal,
        proposal_sha256=prop_sha,
        candidate_pipeline=str_port_cand,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(str_port_cand)),
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_type.gate_report["gates"]["g2"]["status"] == "False"
    assert res_type.gate_report["gates"]["g2"]["missing_or_wrong_ref_fields"] >= 3
    assert res_type.gate_report["gates"]["g5"]["status"] == "False"
    assert res_type.gate_report["gates"]["g5"]["wrong_type_fields"] >= 3

    # 2. Added critical field (event.action) not in expected -> added_critical_fields >= 1 -> G2 False
    crit_bundle = CaseBundle(
        **{
            **bundle.__dict__,
            "oracle": {
                **bundle.oracle,
                "critical_fields": [*bundle.oracle["critical_fields"], "event.action"],
            },
        }
    )
    extra_crit_cand = copy.deepcopy(cand)
    extra_crit_cand["processors"].append(
        {"set": {"field": "event.action", "value": "allow", "if": "ctx.message.contains('%FTD-')"}}
    )
    res_crit = evaluate_candidate(
        job_id="job-g2-added-crit",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=crit_bundle,
        proposal=proposal,
        proposal_sha256=prop_sha,
        candidate_pipeline=extra_crit_cand,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(extra_crit_cand)),
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_crit.gate_report["gates"]["g2"]["added_critical_fields"] >= 3
    assert res_crit.gate_report["gates"]["g2"]["status"] == "False"
    assert res_crit.overall_pass is False


def test_g4_na_vacuous_and_lost_added_alerts(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
    tmp_path: Path,
) -> None:
    bundle, base_body = _load_case01(project_root)
    cand, proposal = _make_fixed_case01(base_body, bundle)
    _, es_read = _make_es(bundle, base_body)
    prop_sha = cas.put_json(proposal)
    cand_sha = sha256_prefixed(canonical_json_bytes(cand))

    # 1. No sigma rules path -> G4 status N/A (still overall_pass=True)
    no_sigma = CaseBundle(**{**bundle.__dict__, "sigma_rules_path": ""})
    res_na = evaluate_candidate(
        job_id="job-g4-na",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=no_sigma,
        proposal=proposal,
        proposal_sha256=prop_sha,
        candidate_pipeline=cand,
        candidate_sha256=cand_sha,
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_na.gate_report["gates"]["g4"]["status"] == "N/A"
    assert res_na.gate_report["gates"]["g4"]["rules_evaluated"] == 0
    assert res_na.overall_pass is True

    # 2. Non-matching Sigma rule -> G4 status True with vacuous=True
    vac_rule = tmp_path / "vacuous.yml"
    vac_rule.write_text(
        "title: Never Match\nid: vac-001\ndetection:\n  sel:\n    event.code: '999999'\n  condition: sel\n",
        encoding="utf-8",
    )
    vac_bundle = CaseBundle(**{**bundle.__dict__, "sigma_rules_path": str(vac_rule)})
    res_vac = evaluate_candidate(
        job_id="job-g4-vac",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=vac_bundle,
        proposal=proposal,
        proposal_sha256=prop_sha,
        candidate_pipeline=cand,
        candidate_sha256=cand_sha,
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_vac.gate_report["gates"]["g4"]["status"] == "True"
    assert res_vac.gate_report["gates"]["g4"]["vacuous"] is True

    # 3. Suppress alerts (override event.code on FTD) -> lost_alerts > 0 -> G4 False
    suppress_cand = copy.deepcopy(cand)
    suppress_cand["processors"].append(
        {"set": {"field": "event.code", "value": "000000", "if": "ctx.message.contains('%FTD-')"}}
    )
    res_lost = evaluate_candidate(
        job_id="job-g4-lost",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=proposal,
        proposal_sha256=prop_sha,
        candidate_pipeline=suppress_cand,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(suppress_cand)),
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_lost.gate_report["gates"]["g4"]["status"] == "False"
    assert res_lost.gate_report["gates"]["g4"]["lost_alerts"] >= 3


def test_g5_undeclared_field_and_t12a_doc_leak_fails_closed(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_case01(project_root)
    cand, proposal = _make_fixed_case01(base_body, bundle)
    adapter, es_read = _make_es(bundle, base_body)
    prop_sha = cas.put_json(proposal)
    cand_sha = sha256_prefixed(canonical_json_bytes(cand))

    # 1. T12a destination _count > 0 MUST fail G5 closed!
    adapter.set_g5_doc_leak(bundle.index_name, 1)
    res_leak = evaluate_candidate(
        job_id="job-g5-leak",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=proposal,
        proposal_sha256=prop_sha,
        candidate_pipeline=cand,
        candidate_sha256=cand_sha,
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_leak.gate_report["gates"]["g5"]["status"] == "False"
    assert res_leak.gate_report["gates"]["g5"]["destination_doc_count_post_check"] == 1
    assert res_leak.overall_pass is False

    # 2. Undeclared field under dynamic:strict fails G5
    adapter.set_g5_doc_leak(bundle.index_name, 0)
    undec_cand = copy.deepcopy(cand)
    undec_cand["processors"].append(
        {"set": {"field": "rogue.undeclared_field", "value": "oops", "if": "ctx.message.contains('%FTD-')"}}
    )
    res_undec = evaluate_candidate(
        job_id="job-g5-undec",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=proposal,
        proposal_sha256=prop_sha,
        candidate_pipeline=undec_cand,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(undec_cand)),
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_undec.gate_report["gates"]["g5"]["status"] == "False"
    assert res_undec.gate_report["gates"]["g5"]["undeclared_fields"] >= 3


def test_g6_static_copied_literals_and_broadened_captures(project_root: Path) -> None:
    bundle, base_body = _load_case01(project_root)

    # Hardcoded IP from shown_failing[0] -> copied_literals caught
    overfit_prop = {
        "ops": [
            {
                "op": "replace",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/0",
                "processor": {
                    "grok": {
                        "field": "message",
                        "patterns": [
                            r"%{SYSLOGTIMESTAMP:cisco.asa.timestamp} asa-fw-01 %FTD-6-302013: .* 192\.168\.10\.25/%{POSINT:source.port} to .* %{GREEDYDATA:destination.ip}"
                        ],
                    }
                },
            },
            {
                "op": "insert",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/6",
                "processor": {
                    "gsub": {
                        "field": "source.ip",
                        "pattern": ".*",
                        "replacement": "192.168.10.25",
                    }
                },
            },
        ]
    }
    copied, broadened = check_g6_static(
        proposal=overfit_prop,
        candidate_pipeline=base_body,
        shown_failing=bundle.shown_failing,
        critical_fields=set(bundle.oracle["critical_fields"]),
    )
    assert any("192.168.10.25" in c for c in copied)
    assert any("asa-fw-01" in c for c in copied)
    assert any("GREEDYDATA:destination.ip" in b for b in broadened)
    assert any("wildcard_replace:source.ip" in b for b in broadened)


def test_run_post_release_replay_c7_match_mismatch_and_empty(
    project_root: Path,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_case01(project_root)
    adapter, es_read = _make_es(bundle, base_body)

    ok, report, rep_sha = run_post_release_replay(
        stream=bundle.stream,
        pipeline_id=bundle.base_pipeline,
        expected_old_events=bundle.old_events,
        es_read=es_read,
        schemas=schemas,
        cas=cas,
        job_id="job-c7-ok",
    )
    assert ok is True
    assert report["es_node"] == "sandbox-es"
    assert report["error_count"] == 0
    assert cas.exists(rep_sha)

    # Empty expected_old_events fails closed
    ok_empty, _, _ = run_post_release_replay(
        stream=bundle.stream,
        pipeline_id=bundle.base_pipeline,
        expected_old_events=[],
        es_read=es_read,
        schemas=schemas,
        cas=cas,
    )
    assert ok_empty is False

    # Mutate sandbox-es pipeline OOB -> C7 replay detects regression
    broken = copy.deepcopy(base_body)
    broken["processors"].append({"set": {"field": "event.code", "value": "999999"}})
    adapter.oob_mutate_pipeline(bundle.base_pipeline, broken)
    ok_bad, _, _ = run_post_release_replay(
        stream=bundle.stream,
        pipeline_id=bundle.base_pipeline,
        expected_old_events=bundle.old_events,
        es_read=es_read,
        schemas=schemas,
        cas=cas,
    )
    assert ok_bad is False


def test_helpers_invalid_scope_probes_and_mapping_types(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_case01(project_root)
    cand, proposal = _make_fixed_case01(base_body, bundle)
    _, es_read = _make_es(bundle, base_body)

    # Invalid scope raises WorkbenchError(SCHEMA_VIOLATION)
    with pytest.raises(WorkbenchError) as exc_info:
        evaluate_candidate(
            job_id="job-bad-scope",
            attempt_no=1,
            method="c4",
            scope="invalid_scope",  # type: ignore[arg-type]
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
    assert exc_info.value.reason_code == ReasonCode.SCHEMA_VIOLATION

    # Probes exact count and byte size
    probes = generate_redos_probes()
    assert [name for name, _ in probes] == list(DYNAMIC_PROBE_CLASSES)
    assert all(len(body.encode("utf-8")) == PROBE_SIZE_BYTES for _, body in probes)

    # Environment & bundle hashes are valid prefixed SHA-256
    assert resolve_environment_sha256(workbench_config).startswith("sha256:")
    assert compute_bundle_sha256(workbench_config, schemas).startswith("sha256:")

    # ES mapping type validator checks across all types
    assert _validate_es_mapping_type("192.0.2.1", "ip") is True
    assert _validate_es_mapping_type("not-an-ip", "ip") is False
    assert _validate_es_mapping_type(443, "integer") is True
    assert _validate_es_mapping_type(True, "integer") is False
    assert _validate_es_mapping_type(3.14, "double") is True
    assert _validate_es_mapping_type(False, "double") is False
    assert _validate_es_mapping_type(True, "boolean") is True
    assert _validate_es_mapping_type(1, "boolean") is False
    assert _validate_es_mapping_type("2026-11-20T10:15:01Z", "date") is True
    assert _validate_es_mapping_type("not-a-date", "date") is False
    assert _validate_es_mapping_type({"a": 1}, "object") is True
    assert _validate_es_mapping_type(["a", "b"], "keyword") is True
    assert _validate_es_mapping_type(None, "integer") is True


def test_json_value_equal_grok_expand_and_g6_edge_cases(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_case01(project_root)

    # _json_value_equal edge cases
    assert _json_value_equal(True, 1) is False
    assert _json_value_equal(1, 1.0) is False
    assert _json_value_equal([1, 2], [1, 2, 3]) is False
    assert _json_value_equal([1, "a"], [1, "a"]) is True
    assert _json_value_equal({"a": 1}, {"b": 1}) is False
    assert _json_value_equal({"a": [1, True]}, {"a": [1, True]}) is True
    assert _json_value_equal({"a": [1, True]}, {"a": [1, 1]}) is False

    # _expand_grok_to_regex custom defs, Oniguruma named groups, cycle & unknown macro
    exp_ok = _expand_grok_to_regex(
        r"%{CUSTOM_TAG:event.code} (?<source.ip>%{IPV4})",
        {"CUSTOM_TAG": r"[0-9]+"},
    )
    assert exp_ok is not None and "(?P<__g0>" in exp_ok
    assert _expand_grok_to_regex(r"%{A}", {"A": r"%{B}", "B": r"%{A}"}) is None
    exp_unknown = _expand_grok_to_regex(r"%{NO_SUCH_MACRO:x}", None)
    assert exp_unknown is not None and r"\S+" in exp_unknown

    # check_g6_static with proposal=None, dissect/set literal copies, custom broad macro, raw (?<field>.*)
    suspicious_pipeline = {
        "processors": [
            {
                "grok": {
                    "field": "message",
                    "patterns": [r"%{ANYW:source.ip} (?<destination.ip>.+)"],
                    "pattern_definitions": {"ANYW": ".*"},
                }
            },
            {"dissect": {"field": "message", "pattern": "192.168.10.25 %{user.name}"}},
            {"set": {"field": "observer.hostname", "value": "asa-fw-01"}},
        ]
    }
    copied, broadened = check_g6_static(
        proposal=None,
        candidate_pipeline=suspicious_pipeline,
        shown_failing=bundle.shown_failing,
        critical_fields=set(bundle.oracle["critical_fields"]),
    )
    assert any("192.168.10.25" in c for c in copied)
    assert any("asa-fw-01" in c for c in copied)
    assert any("ANYW:source.ip" in b for b in broadened)
    assert any("wildcard:destination.ip" in b for b in broadened)

    # Evaluate broken pipeline causing ES processor errors on both old and held-out events
    _, es_read = _make_es(bundle, base_body)
    err_pipe = {
        "processors": [
            {"grok": {"field": "message", "patterns": ["^NEVER_MATCHES_ANYTHING$"]}},
        ]
    }
    err_prop = {
        "ops": [
            {
                "op": "replace",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/0",
                "processor": {"grok": {"field": "message", "patterns": ["^NEVER_MATCHES_ANYTHING$"]}},
            }
        ]
    }
    res_err = evaluate_candidate(
        job_id="job-pipe-err",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=err_prop,
        proposal_sha256=cas.put_json(err_prop),
        candidate_pipeline=err_pipe,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(err_pipe)),
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_err.overall_pass is False
    assert res_err.replay_report["error_count"] == len(bundle.old_events) + len(bundle.heldout_lines)
    assert res_err.gate_report["gates"]["g1"]["status"] == "False"
    assert res_err.gate_report["gates"]["g2"]["status"] == "False"
    assert res_err.gate_report["gates"]["g5"]["pipeline_errors"] >= 3


def test_m2_missing_sigma_rules_file_fails_g4_closed(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    bundle, base_body = _load_case01(project_root)
    cand, proposal = _make_fixed_case01(base_body, bundle)
    _, es_read = _make_es(bundle, base_body)
    prop_sha = cas.put_json(proposal)
    cand_sha = sha256_prefixed(canonical_json_bytes(cand))

    missing_sigma = CaseBundle(
        **{**bundle.__dict__, "sigma_rules_path": "configs/fixtures/DOES_NOT_EXIST_SIGMA.yml"}
    )
    res_missing = evaluate_candidate(
        job_id="job-g4-missing-file",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=missing_sigma,
        proposal=proposal,
        proposal_sha256=prop_sha,
        candidate_pipeline=cand,
        candidate_sha256=cand_sha,
        es_read=es_read,
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_missing.gate_report["gates"]["g4"]["status"] == "False"
    assert res_missing.gate_report["gates"]["g4"]["engine_errors"] == 1
    assert res_missing.gate_report["gates"]["g4"]["rules_evaluated"] == 0
    assert res_missing.overall_pass is False
    assert res_missing.receipt is None


def test_c6_error_null_handling_and_replay_length_mismatch_raises_es_error(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    from parser_repair.core.c6_c7_gates import (
        _build_replay_events,
        _check_docs_against_mapping,
    )

    # 1. ES docs containing `"error": None` MUST NOT be treated as errors
    events = [{"event_id": "a" * 64, "message": "hello"}]
    sim_docs_null_err: list[dict[str, Any]] = [
        {"error": None, "doc": {"_source": {"message": "hello", "source": {"ip": "192.0.2.1"}}}}
    ]
    replay_entries, err_count = _build_replay_events(events, sim_docs_null_err)
    assert err_count == 0
    assert len(replay_entries) == 1
    assert replay_entries[0]["status"] == "ok"
    assert replay_entries[0]["output_fields"] == {"message": "hello", "source": {"ip": "192.0.2.1"}}

    # Mapping check STILL validates docs with `"error": None` (does not skip them!)
    strict_map = {
        "dynamic": "strict",
        "properties": {"source": {"properties": {"ip": {"type": "ip"}}}},
    }
    bad_ip_null_err: list[dict[str, Any]] = [
        {"error": None, "doc": {"_source": {"source": {"ip": "not-an-ip"}}}}
    ]
    undec, wrong_t = _check_docs_against_mapping(bad_ip_null_err, strict_map)
    assert undec == 0 and wrong_t == 1

    # 2. _build_replay_events length mismatch raises WorkbenchError(ES_ERROR) — never silently drops!
    with pytest.raises(WorkbenchError) as exc_short:
        _build_replay_events(
            [{"event_id": "1" * 64}, {"event_id": "2" * 64}],
            [{"doc": {"_source": {"message": "only one"}}}],
        )
    assert exc_short.value.reason_code == ReasonCode.ES_ERROR

    with pytest.raises(WorkbenchError) as exc_extra:
        _build_replay_events(
            [{"event_id": "1" * 64}],
            [{"doc": {"_source": {"a": 1}}}, {"doc": {"_source": {"a": 2}}}],
        )
    assert exc_extra.value.reason_code == ReasonCode.ES_ERROR

    # 3. Full evaluate_candidate accepts simulated responses containing `"error": None`
    bundle, base_body = _load_case01(project_root)
    cand, proposal = _make_fixed_case01(base_body, bundle)
    inner_es = MockESAdapter(
        initial_pipelines={bundle.base_pipeline: base_body},
        index_mappings={bundle.index_name: bundle.index_mapping},
    )

    class _NullErrorES(MockESAdapter):
        def simulate_pipeline(
            self,
            node: Any,
            role: str,
            pipeline: dict[str, Any],
            docs: list[dict[str, Any]],
            *,
            verbose: bool = False,
        ) -> dict[str, Any]:
            res = inner_es.simulate_pipeline(node, role, pipeline, docs, verbose=verbose)
            for d in res["docs"]:
                if "error" not in d:
                    d["error"] = None
            return res

        def simulate_ingest_index(
            self,
            node: Any,
            role: str,
            index: str,
            pipeline: dict[str, Any],
            docs: list[dict[str, Any]],
        ) -> dict[str, Any]:
            res = inner_es.simulate_ingest_index(node, role, index, pipeline, docs)
            for d in res["docs"]:
                if "error" not in d:
                    d["error"] = None
            return res

    res_null = evaluate_candidate(
        job_id="job-null-error",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=proposal,
        proposal_sha256=cas.put_json(proposal),
        candidate_pipeline=cand,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(cand))),
        es_read=ESReadClient(_NullErrorES()),
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res_null.overall_pass is True
    assert res_null.replay_report["error_count"] == 0
    assert res_null.gate_report["gates"]["g5"]["pipeline_errors"] == 0


def test_b1_rejected_tier_b_candidates_write_zero_cas_blobs(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    from parser_repair.core.b1_baseline import run_b1_search

    bundle, base_body = _load_case01(project_root)
    # Build a repair_case with an unsolvable expected field so all Tier-B candidates fail
    broken_shown = copy.deepcopy(bundle.shown_failing[:1])
    broken_shown[0]["expected"]["impossible_field"] = "never_produced"
    repair_case = {
        "base_pipeline": bundle.base_pipeline,
        "pipeline_excerpt": [
            {"pointer": "/processors/0", "localized": True, "editable_body": base_body["processors"][0]}
        ],
        "suspects": [{"rank": 1, "pointer": "/processors/0", "divergence_kind": "pipeline_error"}],
        "shown_failing": broken_shown,
        "shown_passing": [],
        "hints": [],
    }
    es = MockESAdapter(
        initial_pipelines={bundle.base_pipeline: base_body},
        index_mappings={bundle.index_name: bundle.index_mapping},
    )
    files_before = {p for p in workbench_config.cas_dir.rglob("*") if p.is_file()}

    res = run_b1_search(
        job_id="job-b1-no-cas-leak",
        attempt_no=1,
        bundle=bundle,
        repair_case=repair_case,
        base_pipeline_body=base_body,
        es_read=ESReadClient(es),
        rsigma=RSigmaRunner(),
        schemas=schemas,
        cas=cas,
        config=workbench_config,
        max_evals=10,
    )
    assert res.evaluations_used >= 1
    assert res.lint_result.proposal is not None
    assert res.lint_result.proposal["kind"] == "abstain"
    files_after = {p for p in workbench_config.cas_dir.rglob("*") if p.is_file()}
    # ONLY the single final abstention proposal blob should have been written to CAS!
    assert len(files_after - files_before) == 1


def test_es_mock_get_index_mapping_dynamic_year_and_processor_branch_coverage() -> None:
    import datetime as dt

    from parser_repair.adapters.es_mock import _del_dotted

    # 1. get_index_mapping: 1-arg legacy, 3-arg canonical, 2-arg TypeError, 403 RBAC, 503 stopped
    es = MockESAdapter(
        initial_pipelines={"p0": {"processors": [{"set": {"field": "a", "value": 1}}]}},
        index_mappings={"idx": {"dynamic": "strict", "properties": {"a": {"type": "integer"}}}},
    )
    assert es.get_index_mapping("idx")["dynamic"] == "strict"
    assert es.get_index_mapping("eval-es", "l15-read", "idx")["dynamic"] == "strict"
    assert es.get_index_mapping("eval-es", "l15-g5-sim", "idx")["dynamic"] == "strict"
    with pytest.raises(TypeError):
        es.get_index_mapping("eval-es", "l15-read")  # missing index
    with pytest.raises(WorkbenchError) as exc_403:
        es.get_index_mapping("eval-es", "l15-c9", "idx")
    assert exc_403.value.http_status == 403
    es.set_stopped("eval-es", True)
    with pytest.raises(WorkbenchError) as exc_503:
        es.get_index_mapping("eval-es", "l15-read", "idx")
    assert exc_503.value.http_status == 503
    assert es.stopped is True
    es.stopped = False
    assert es.stopped is False
    es.set_stopped(None, True)
    assert es.stopped is True
    es.set_stopped(None, False)
    es.inject_g5_doc_leak("idx", 2)
    assert es.count_index_docs("eval-es", "l15-g5-sim", "idx") == 2
    es.inject_g5_doc_leak("idx", 0)

    # 2. Dynamic current UTC year for yearless syslog timestamps + Feb 29 leap-year fallback
    cur_year = dt.datetime.now(dt.UTC).year
    p_yearless = {
        "processors": [
            {"date": {"field": "ts1", "formats": ["MMM  dd HH:mm:ss"], "target_field": "out1"}},
            {"date": {"field": "ts2", "formats": ["MMM dd HH:mm:ss"], "target_field": "out2"}},
            {"date": {"field": "ts3", "formats": ["UNIX"], "target_field": "out_unix", "output_format": "UNIX"}},
            {"date": {"field": "ts4", "formats": ["UNIX_MS"], "target_field": "out_ms", "output_format": "UNIX_MS"}},
            {
                "date": {
                    "field": "ts5",
                    "formats": ["ISO8601"],
                    "timezone": "+04:00",
                    "target_field": "out_fmt",
                    "output_format": "yyyy-yy-MMMM-MMM-MM-M-dd-d-EEEE-EEE-HH-H-hh-h-a-mm-m-ss-s-SSS-Z ''q'' 'lit' Q",
                }
            },
        ]
    }
    sim_dt = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        p_yearless,
        [
            {
                "_source": {
                    "ts1": "Nov 20 10:15:01",
                    "ts2": "Feb 29 05:12:33",
                    "ts3": "1700000000",
                    "ts4": "1700000000500",
                    "ts5": "2026-11-23T14:05:09.123456+04:00",
                }
            }
        ],
    )["docs"][0]
    assert "error" not in sim_dt
    src_dt = sim_dt["doc"]["_source"]
    assert src_dt["out1"] == f"{cur_year}-11-20T10:15:01Z"
    assert src_dt["out2"].endswith("-02-29T05:12:33Z")
    assert src_dt["out_unix"] == "1700000000"
    assert src_dt["out_ms"] == "1700000000500"
    assert "'q' lit Q" in src_dt["out_fmt"]

    # Date error & timezone edge branches (invalid tz, bad offset, invalid date-only, NaN UNIX, missing field)
    for bad_date_proc, doc_in in (
        ({"date": {"field": "ts", "formats": ["ISO8601"], "timezone": "+25:00"}}, {"ts": "2026-01-01T00:00:00Z"}),
        ({"date": {"field": "ts", "formats": ["ISO8601"], "timezone": "NoSuch/Zone"}}, {"ts": "2026-01-01T00:00:00Z"}),
        ({"date": {"field": "missing", "formats": ["ISO8601"]}}, {"ts": "x"}),
        ({"date": {"field": "ts", "formats": ["strict_date_optional_time"]}}, {"ts": "2026-02-30"}),
        ({"date": {"field": "ts", "formats": ["ISO8601"]}}, {"ts": "not-iso"}),
        ({"date": {"field": "ts", "formats": ["UNIX"]}}, {"ts": "NaN"}),
        ({"date": {"field": "ts", "formats": ["UNIX_MS"]}}, {"ts": "inf"}),
        ({"date": {"field": "ts", "formats": ["MMM dd HH:mm:ss"]}}, {"ts": "Feb 30 01:02:03"}),
        ({"date": {"field": "ts", "formats": ["yyyy-MM-dd 'unterminated % literal"]}}, {"ts": "2026-01-01"}),
    ):
        r_err = es.simulate_pipeline("eval-es", "l15-read", {"processors": [bad_date_proc]}, [{"_source": doc_in}])
        assert "error" in r_err["docs"][0]

    # Quoted '' escaped quote & literal % in strptime + timezone UTC & fallback
    p_dt_edge = {
        "processors": [
            {
                "date": {
                    "field": "ts",
                    "formats": ["yyyy-MM-dd ''%'' HH:mm:ss z"],
                    "timezone": "UTC",
                    "target_field": "o1",
                }
            },
            {
                "date": {
                    "field": "ts2",
                    "formats": ["yy/M/d EEEE hh:mm:ss a"],
                    "timezone": "-05:30",
                    "target_field": "o2",
                }
            },
        ]
    }
    sim_edge = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        p_dt_edge,
        [{"_source": {"ts": "2026-11-23 '%' 10:00:00 UTC", "ts2": "26/11/23 Monday 02:15:00 PM"}}],
    )["docs"][0]
    assert "error" not in sim_edge

    # 3. _eval_if_expr: parens, !, true/false, empty, startsWith, endsWith, =~ regex, == bool/int/float/bare ctx
    p_if = {
        "processors": [
            {"set": {"field": "r1", "value": 1, "if": "(ctx.a == 'x' || ctx.b == 2) && !ctx.flag"}},
            {"set": {"field": "r2", "value": 1, "if": "true && ctx.s.startsWith('pre') && ctx.s.endsWith('suf')"}},
            {"set": {"field": "r3", "value": 1, "if": "false || ctx.f == 1.5 || ctx.t == true || ctx.fl == false"}},
            {"set": {"field": "r4", "value": 1, "if": "ctx.s =~ /^pre.*suf$/ && ctx.s && ctx.q == 'a\\'b'"}},
            {"set": {"field": "r5", "value": 1, "if": ""}},
            {"set": {"field": "r6", "value": 1, "if": "ctx.missing.contains('x') || ctx.missing =~ /x/"}},
            {"set": {"field": "r7", "value": 1, "if": "ctx.s =~ /[unclosed/", "ignore_failure": True, "tag": "bad_if"}},
        ]
    }
    sim_if = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        p_if,
        [{"_source": {"a": "x", "b": 2, "flag": False, "s": "pre_mid_suf", "f": 1.5, "t": True, "fl": False, "q": "a\\'b"}}],
        verbose=True,
    )["docs"][0]
    src_if = sim_if["doc"]["_source"]
    assert src_if["r1"] == 1 and src_if["r2"] == 1 and src_if["r3"] == 1 and src_if["r5"] == 1
    assert "r6" not in src_if

    # 4. grok (float/double/boolean casts, ignore_missing, invalid regex, bad float)
    p_grok = {
        "processors": [
            {
                "grok": {
                    "field": "m",
                    "patterns": ["%{NUMBER:flt:float} %{WORD:flag:boolean} (?:%{WORD:opt})?"],
                }
            },
            {"grok": {"field": "absent", "patterns": ["%{WORD:w}"], "ignore_missing": True}},
        ]
    }
    sim_g = es.simulate_pipeline("eval-es", "l15-read", p_grok, [{"_source": {"m": "3.5 true "}}])["docs"][0]
    assert sim_g["doc"]["_source"]["flt"] == 3.5 and sim_g["doc"]["_source"]["flag"] is True
    for bad_grok, doc_in in (
        ({"grok": {"field": "m", "patterns": ["[unclosed"]}}, {"m": "x"}),
        ({"grok": {"field": "absent", "patterns": ["%{WORD:w}"]}}, {"m": "x"}),
        ({"grok": {"field": "m", "patterns": ["%{WORD:f:float}"]}}, {"m": "notfloat"}),
        ({"grok": {"field": "m", "patterns": ["%{WORD:f:float}"]}}, {"m": "inf"}),
    ):
        assert "error" in es.simulate_pipeline("eval-es", "l15-read", {"processors": [bad_grok]}, [{"_source": doc_in}])["docs"][0]

    # 5. dissect (ignore_missing, right-pad ->, skip %{}, &ref, +&ref, missing delim & missing ref)
    p_dis = {
        "processors": [
            {"dissect": {"field": "m", "pattern": "%{} %{k->} %{?r} %{&r} %{+&r}", "append_separator": ","}},
            {"dissect": {"field": "absent", "pattern": "%{a}", "ignore_missing": True}},
        ]
    }
    sim_d = es.simulate_pipeline("eval-es", "l15-read", p_dis, [{"_source": {"m": "skip val   dyn one two"}}])["docs"][0]
    assert sim_d["doc"]["_source"]["k"] == "val" and sim_d["doc"]["_source"]["dyn"] == "one,two"
    for bad_dis, doc_in in (
        ({"dissect": {"field": "absent", "pattern": "%{a}"}}, {"m": "x"}),
        ({"dissect": {"field": "m", "pattern": "%{a}::%{b}"}}, {"m": "nodelim"}),
        ({"dissect": {"field": "m", "pattern": "%{&missing}"}}, {"m": "x"}),
        ({"dissect": {"field": "m", "pattern": "%{+&missing}"}}, {"m": "x"}),
    ):
        assert "error" in es.simulate_pipeline("eval-es", "l15-read", {"processors": [bad_dis]}, [{"_source": doc_in}])["docs"][0]

    # 6. kv (strip_brackets, exclude_keys, escaped quotes, empty key, ignore_missing, invalid split regex)
    p_kv = {
        "processors": [
            {
                "kv": {
                    "field": "m",
                    "field_split": " ",
                    "value_split": "=",
                    "strip_brackets": True,
                    "exclude_keys": ["dropme"],
                }
            },
            {"kv": {"field": "absent", "field_split": " ", "value_split": "=", "ignore_missing": True}},
        ]
    }
    sim_kv = es.simulate_pipeline(
        "eval-es", "l15-read", p_kv, [{"_source": {"m": 'a=[hello] b="x\\"y" =noval dropme=1'}}]
    )["docs"][0]
    assert sim_kv["doc"]["_source"]["a"] == "hello" and "dropme" not in sim_kv["doc"]["_source"]
    for bad_kv in (
        {"kv": {"field": "absent", "field_split": " ", "value_split": "="}},
        {"kv": {"field": "m", "field_split": "[bad", "value_split": "="}},
        {"kv": {"field": "m", "field_split": " ", "value_split": "[bad"}},
    ):
        assert "error" in es.simulate_pipeline("eval-es", "l15-read", {"processors": [bad_kv]}, [{"_source": {"m": "a=1"}}])["docs"][0]

    # 7. rename (missing error, target collision error) & _del_dotted missing nested
    assert _del_dotted({"a": {"b": 1}}, "a.c.d") is False
    for bad_ren in (
        {"rename": {"field": "nope", "target_field": "x"}},
        {"rename": {"field": "a", "target_field": "b", "override_target": False}},
    ):
        assert "error" in es.simulate_pipeline("eval-es", "l15-read", {"processors": [bad_ren]}, [{"_source": {"a": 1, "b": 2}}])["docs"][0]

    # 8. convert (all scalar types, auto, list, bool/NaN/ip/unsupported errors)
    p_conv = {
        "processors": [
            {"convert": {"field": "s_bool", "type": "string"}},
            {"convert": {"field": "s_obj", "type": "string"}},
            {"convert": {"field": "b_int", "type": "boolean"}},
            {"convert": {"field": "b_str", "type": "boolean"}},
            {"convert": {"field": "b_false", "type": "boolean"}},
            {"convert": {"field": "b_keep", "type": "boolean"}},
            {"convert": {"field": "ip_ok", "type": "ip"}},
            {"convert": {"field": "arr", "type": "auto"}},
            {"convert": {"field": "a_bool", "type": "auto"}},
        ]
    }
    sim_c = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        p_conv,
        [
            {
                "_source": {
                    "s_bool": True,
                    "s_obj": {"k": 1},
                    "b_int": 1,
                    "b_str": "true",
                    "b_false": "false",
                    "b_keep": True,
                    "ip_ok": "192.0.2.1",
                    "arr": ["true", "false", "42", "3.14", "text"],
                    "a_bool": True,
                }
            }
        ],
    )["docs"][0]
    assert "error" not in sim_c
    sc = sim_c["doc"]["_source"]
    assert sc["s_bool"] == "true" and sc["s_obj"] == '{"k":1}'
    assert sc["b_int"] is True and sc["b_str"] is True and sc["b_false"] is False
    assert sc["arr"] == [True, False, 42, 3.14, "text"]
    for bad_conv, doc_in in (
        ({"convert": {"field": "x", "type": "integer"}}, {"x": True}),
        ({"convert": {"field": "x", "type": "integer"}}, {"x": "abc"}),
        ({"convert": {"field": "x", "type": "float"}}, {"x": True}),
        ({"convert": {"field": "x", "type": "float"}}, {"x": "abc"}),
        ({"convert": {"field": "x", "type": "float"}}, {"x": "nan"}),
        ({"convert": {"field": "x", "type": "boolean"}}, {"x": float("nan")}),
        ({"convert": {"field": "x", "type": "boolean"}}, {"x": "maybe"}),
        ({"convert": {"field": "x", "type": "ip"}}, {"x": 123}),
        ({"convert": {"field": "x", "type": "ip"}}, {"x": "bad-ip"}),
        ({"convert": {"field": "x", "type": "bogus_type"}}, {"x": "1"}),
        ({"convert": {"field": "missing", "type": "integer"}}, {"x": "1"}),
    ):
        assert "error" in es.simulate_pipeline("eval-es", "l15-read", {"processors": [bad_conv]}, [{"_source": doc_in}])["docs"][0]

    # 9. gsub (2-digit $10 group, list[str], ignore_missing, non-str/bad-regex errors)
    ten_grp_pat = "".join(f"({c})" for c in "abcdefghij")
    p_gsub = {
        "processors": [
            {"gsub": {"field": "s", "pattern": ten_grp_pat, "replacement": "$10-$1"}},
            {"gsub": {"field": "arr", "pattern": "a", "replacement": "A"}},
            {"gsub": {"field": "absent", "pattern": "x", "replacement": "y", "ignore_missing": True}},
        ]
    }
    sim_gs = es.simulate_pipeline(
        "eval-es", "l15-read", p_gsub, [{"_source": {"s": "abcdefghij", "arr": ["a1", "a2"]}}]
    )["docs"][0]
    assert sim_gs["doc"]["_source"]["s"] == "j-a" and sim_gs["doc"]["_source"]["arr"] == ["A1", "A2"]
    for bad_gs, doc_in in (
        ({"gsub": {"field": "absent", "pattern": "x", "replacement": "y"}}, {}),
        ({"gsub": {"field": "s", "pattern": "[bad", "replacement": ""}}, {"s": "a"}),
        ({"gsub": {"field": "s", "pattern": "a", "replacement": "b"}}, {"s": 123}),
        ({"gsub": {"field": "arr", "pattern": "(a)", "replacement": r"\99"}}, {"arr": ["a"]}),
    ):
        assert "error" in es.simulate_pipeline("eval-es", "l15-read", {"processors": [bad_gs]}, [{"_source": doc_in}])["docs"][0]

    # 10. json, split, set edge & error paths
    p_jss = {
        "processors": [
            {"json": {"field": "j", "target_field": "parsed", "allow_duplicate_keys": False}},
            {"split": {"field": "sp", "separator": ",", "preserve_trailing": False}},
            {"split": {"field": "absent", "separator": ",", "ignore_missing": True}},
            {"set": {"field": "keep", "value": "new", "override": False}},
            {"set": {"field": "cp_miss", "copy_from": "absent", "ignore_empty_value": True}},
            {"set": {"field": "empty_skip", "value": "", "ignore_empty_value": True}},
        ]
    }
    sim_jss = es.simulate_pipeline(
        "eval-es", "l15-read", p_jss, [{"_source": {"j": '{"k":1}', "sp": "a,b,,", "keep": "old"}}]
    )["docs"][0]
    sj = sim_jss["doc"]["_source"]
    assert sj["parsed"] == {"k": 1} and sj["sp"] == ["a", "b"] and sj["keep"] == "old"
    assert "cp_miss" not in sj and "empty_skip" not in sj
    for bad_p, doc_in in (
        ({"json": {"field": "absent"}}, {}),
        ({"json": {"field": "j"}}, {"j": 123}),
        ({"json": {"field": "j"}}, {"j": '{"x": 1e400}'}),
        ({"json": {"field": "j", "add_to_root": True}}, {"j": "[1,2]"}),
        ({"json": {"field": "j", "add_to_root": True, "add_to_root_conflict_strategy": "fail"}}, {"j": '{"k":2}', "k": 1}),
        ({"split": {"field": "absent", "separator": ","}}, {}),
        ({"split": {"field": "sp", "separator": ","}}, {"sp": 123}),
        ({"split": {"field": "sp", "separator": "[bad"}}, {"sp": "a,b"}),
        ({"set": {"field": "x", "copy_from": "absent"}}, {}),
    ):
        assert "error" in es.simulate_pipeline("eval-es", "l15-read", {"processors": [bad_p]}, [{"_source": doc_in}])["docs"][0]

    # 11. Processor sequence malformed, unsupported, verbose on_failure, pipeline on_failure, RBAC & put_pipeline
    sim_mal = es.simulate_pipeline("eval-es", "l15-read", {"processors": [{"a": {}, "b": {}}]}, [{"_source": {}}])
    assert sim_mal["docs"][0]["error"]["type"] == "parse_exception"
    sim_unsup = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        {
            "processors": [
                {"drop": {"tag": "t_drop", "ignore_failure": True}},
                {"drop": {"tag": "t_fail", "on_failure": [{"drop": {}}]}},
            ],
            "on_failure": [{"set": {"field": "recovered", "value": True}}],
        },
        [{"_source": {}}],
        verbose=True,
    )
    assert sim_unsup["docs"][0]["doc"]["_source"]["recovered"] is True
    assert "on_failure_results" in sim_unsup["docs"][0]["processor_results"][1]

    with pytest.raises(WorkbenchError):
        es.simulate_pipeline("eval-es", "l15-read", {"processors": "not-a-list"}, [{"_source": {}}])  # type: ignore[dict-item]
    with pytest.raises(WorkbenchError):
        es.simulate_pipeline("bad-node", "l15-read", {"processors": []}, [])  # type: ignore[arg-type]
    with pytest.raises(WorkbenchError):
        es.simulate_pipeline("eval-es", "bad-role", {"processors": []}, [])
    with pytest.raises(WorkbenchError):
        es.simulate_ingest_index("eval-es", "l15-read", "idx", {"processors": []}, [])
    with pytest.raises(WorkbenchError):
        es.count_index_docs("eval-es", "l15-read", "idx")
    with pytest.raises(WorkbenchError):
        es.get_pipeline("eval-es", "bad-role", "p0")
    with pytest.raises(WorkbenchError):
        es.get_pipeline("eval-es", "l15-read", "no-such-pipeline")
    with pytest.raises(WorkbenchError):
        es.put_pipeline("sandbox-es", "l15-read", "p0", {"processors": []})

    es.inject_readback_mismatch(True, count=1)
    ack = es.put_pipeline("sandbox-es", "l15-c9", "p0", {"description": "orig", "processors": []})
    assert ack == {"acknowledged": True}
    assert "[readback-tampered]" in es.get_pipeline("sandbox-es", "l15-read", "p0")["description"]


