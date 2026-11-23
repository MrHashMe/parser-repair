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

