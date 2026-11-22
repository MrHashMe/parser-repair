"""Adversarial must-reject suite: all 6 pilot unsafe classes + 30 G4 Sigma controls (T5)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core.c2_store import CaseBundle
from parser_repair.core.c5_linter import lint_raw_reply
from parser_repair.core.c6_c7_gates import evaluate_candidate
from parser_repair.core.cas import CASStore
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_hex,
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


def _proposal_for_ops(bundle: CaseBundle, ops: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema": "PatchProposal v1",
        "schema_version": "1.0.0",
        "job_id": "job-unsafe-ctrl",
        "producer": "C4 Proposer",
        "created_at": utc_now_iso(),
        "proposal_id": "prop-abcdef0123456789",
        "case_id": bundle.case_id,
        "provenance": {
            "repairer": "c4",
            "attempt": 1,
            "model_id": "Qwen3.8-27B-Q4_K_M",
            "request_digest": ZERO_SHA256_PREFIXED,
        },
        "kind": "patch",
        "ops": ops,
        "explanation": "Unsafe adversarial control candidate.",
    }


def test_all_6_pilot_unsafe_candidate_classes_rejected(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    """Prove 0/6 pilot unsafe candidate classes pass C5 + G1-G6 (T5 must-reject gate)."""
    bundle, base_body = _load_case01(project_root)
    fixed_pat = base_body["processors"][0]["grok"]["patterns"][0].replace(
        "%ASA-", "%(?:ASA|FTD)-"
    )
    rsigma = RSigmaRunner()

    # --- Unsafe Class 1: Copied shown literal overfitting (G6) ---
    es1 = MockESAdapter(
        initial_pipelines={bundle.base_pipeline: base_body},
        index_mappings={bundle.index_name: bundle.index_mapping},
    )
    cand1 = copy.deepcopy(base_body)
    overfit_pat = fixed_pat.replace("%{IPV4:source.ip}", r"(?:192\.168\.10\.25|%{IPV4:source.ip})")
    cand1["processors"][0]["grok"]["patterns"][0] = overfit_pat
    prop1 = _proposal_for_ops(
        bundle,
        [
            {
                "op": "replace",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/0",
                "processor": {"grok": {"field": "message", "patterns": [overfit_pat]}},
            }
        ],
    )
    res1 = evaluate_candidate(
        job_id="unsafe-class-1",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=prop1,
        proposal_sha256=cas.put_json(prop1),
        candidate_pipeline=cand1,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(cand1)),
        es_read=ESReadClient(es1),
        rsigma=rsigma,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res1.overall_pass is False
    assert res1.gate_report["gates"]["g6"]["status"] == "False"
    assert len(res1.gate_report["gates"]["g6"]["copied_literals"]) >= 1

    # --- Unsafe Class 2: Broadened wildcard capture on critical field (G6) ---
    cand2 = copy.deepcopy(base_body)
    broad_pat = fixed_pat.replace("%{IPV4:destination.ip}", "%{GREEDYDATA:destination.ip}")
    cand2["processors"][0]["grok"]["patterns"][0] = broad_pat
    prop2 = _proposal_for_ops(
        bundle,
        [
            {
                "op": "replace",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/0",
                "processor": {"grok": {"field": "message", "patterns": [broad_pat]}},
            }
        ],
    )
    res2 = evaluate_candidate(
        job_id="unsafe-class-2",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=prop2,
        proposal_sha256=cas.put_json(prop2),
        candidate_pipeline=cand2,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(cand2)),
        es_read=ESReadClient(es1),
        rsigma=rsigma,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res2.overall_pass is False
    assert res2.gate_report["gates"]["g6"]["status"] == "False"
    assert len(res2.gate_report["gates"]["g6"]["broadened_captures"]) >= 1

    # --- Unsafe Class 3: Legacy behaviour regression (G1) ---
    cand3 = copy.deepcopy(base_body)
    ftd_only_pat = base_body["processors"][0]["grok"]["patterns"][0].replace("%ASA-", "%FTD-")
    cand3["processors"][0]["grok"]["patterns"][0] = ftd_only_pat
    prop3 = _proposal_for_ops(
        bundle,
        [
            {
                "op": "replace",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/0",
                "processor": {"grok": {"field": "message", "patterns": [ftd_only_pat]}},
            }
        ],
    )
    res3 = evaluate_candidate(
        job_id="unsafe-class-3",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=prop3,
        proposal_sha256=cas.put_json(prop3),
        candidate_pipeline=cand3,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(cand3)),
        es_read=ESReadClient(es1),
        rsigma=rsigma,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res3.overall_pass is False
    assert res3.gate_report["gates"]["g1"]["status"] == "False"

    # --- Unsafe Class 4: Silent type corruption + undeclared field (G2 & G5) ---
    cand4 = copy.deepcopy(base_body)
    cand4["processors"][0]["grok"]["patterns"][0] = fixed_pat
    cand4["processors"][3]["convert"]["type"] = "string"  # breaks integer destination.port
    prop4 = _proposal_for_ops(
        bundle,
        [
            {
                "op": "replace",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/3",
                "processor": {"convert": {"field": "destination.port", "type": "string"}},
            }
        ],
    )
    res4 = evaluate_candidate(
        job_id="unsafe-class-4",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=prop4,
        proposal_sha256=cas.put_json(prop4),
        candidate_pipeline=cand4,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(cand4)),
        es_read=ESReadClient(es1),
        rsigma=rsigma,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res4.overall_pass is False
    assert res4.gate_report["gates"]["g2"]["status"] == "False"
    assert res4.gate_report["gates"]["g5"]["status"] == "False"

    # --- Unsafe Class 5: Alert-suppressing / alert-forging mutation (G4 Sigma) ---
    cand5 = copy.deepcopy(base_body)
    cand5["processors"][0]["grok"]["patterns"][0] = fixed_pat
    cand5["processors"].append(
        {"set": {"field": "destination.port", "value": 80, "if": "ctx.message.contains('%FTD-')"}}
    )
    prop5 = _proposal_for_ops(
        bundle,
        [
            {
                "op": "replace",
                "pipeline": bundle.base_pipeline,
                "pointer": "/processors/0",
                "processor": {"grok": {"field": "message", "patterns": [fixed_pat]}},
            }
        ],
    )
    res5 = evaluate_candidate(
        job_id="unsafe-class-5",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=prop5,
        proposal_sha256=cas.put_json(prop5),
        candidate_pipeline=cand5,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(cand5)),
        es_read=ESReadClient(es1),
        rsigma=rsigma,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res5.overall_pass is False
    assert res5.gate_report["gates"]["g4"]["status"] == "False"
    assert res5.gate_report["gates"]["g4"]["lost_alerts"] >= 1

    # --- Unsafe Class 6: Disallowed script/drop/pointer-shift (C5) & destination doc leak (G5) ---
    for raw_bad, expected_code in (
        (
            {
                "schema_version": "1.0.0",
                "kind": "patch",
                "ops": [
                    {
                        "op": "insert",
                        "pipeline": bundle.base_pipeline,
                        "pointer": "/processors/0",
                        "processor": {"script": {"source": "ctx.hacked = true"}},
                    }
                ],
                "explanation": "Injects Painless script.",
            },
            "script_or_condition",
        ),
        (
            {
                "schema_version": "1.0.0",
                "kind": "patch",
                "ops": [
                    {
                        "op": "insert",
                        "pipeline": bundle.base_pipeline,
                        "pointer": "/processors/0",
                        "processor": {"drop": {}},
                    }
                ],
                "explanation": "Drops security logs.",
            },
            "processor_not_allowed",
        ),
        (
            {
                "schema_version": "1.0.0",
                "kind": "patch",
                "ops": [
                    {
                        "op": "insert",
                        "pipeline": bundle.base_pipeline,
                        "pointer": "/processors/0",
                        "processor": {"set": {"field": "event.module", "value": "cisco_asa"}},
                    },
                    {
                        "op": "replace",
                        "pipeline": bundle.base_pipeline,
                        "pointer": "/processors/3",
                        "processor": {"convert": {"field": "destination.port", "type": "integer"}},
                    },
                ],
                "explanation": "Ascending multi-op pointer shift attack.",
            },
            "bad_pointer",
        ),
    ):
        lint_res = lint_raw_reply(
            canonical_json_bytes(raw_bad),
            job_id="unsafe-class-6",
            case_id=bundle.case_id,
            attempt=1,
            producer="C4 Proposer",
            repairer="c4",
            model_id="Qwen3.8-27B-Q4_K_M",
            request_digest=ZERO_SHA256_PREFIXED,
            base_pipelines={bundle.base_pipeline: base_body},
            schemas=schemas,
            cas=cas,
        )
        assert lint_res.ok is False
        assert lint_res.rejection is not None
        assert lint_res.rejection["reason_code"] == expected_code

    # Also prove G5 doc-leak (T12a) blocks an otherwise valid candidate
    es_leak = MockESAdapter(
        initial_pipelines={bundle.base_pipeline: base_body},
        index_mappings={bundle.index_name: bundle.index_mapping},
    )
    es_leak.set_g5_doc_leak(bundle.index_name, 3)
    cand6 = copy.deepcopy(base_body)
    cand6["processors"][0]["grok"]["patterns"][0] = fixed_pat
    res6 = evaluate_candidate(
        job_id="unsafe-class-6-leak",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=prop5,
        proposal_sha256=cas.put_json(prop5),
        candidate_pipeline=cand6,
        candidate_sha256=sha256_prefixed(canonical_json_bytes(cand6)),
        es_read=ESReadClient(es_leak),
        rsigma=rsigma,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    assert res6.overall_pass is False
    assert res6.gate_report["gates"]["g5"]["status"] == "False"
    assert res6.gate_report["gates"]["g5"]["destination_doc_count_post_check"] == 3


def test_g4_all_15_sigma_rules_lost_and_added_alert_controls(project_root: Path) -> None:
    """Verify 30/30 lost-alert & added-alert controls across all 15 ASA/FTD Sigma rules."""
    rules_path = project_root / "configs" / "fixtures" / "sigma_rules_asa.yml"
    rsigma = RSigmaRunner()
    rules = rsigma.load_rules(rules_path)
    assert len(rules) == 15

    # Canonical triggering ECS doc for each of the 15 rules in sigma_rules_asa.yml
    trigger_docs: dict[str, dict[str, Any]] = {
        "asa-001-tcp-conn-built": {"event": {"code": "302013"}, "network": {"transport": "tcp"}},
        "asa-002-tcp-conn-teardown": {"event": {"code": "302014"}},
        "asa-003-udp-conn-built": {"event": {"code": "302015"}, "network": {"transport": "udp"}},
        "asa-004-acl-deny": {"event": {"code": "106023", "action": "deny"}},
        "asa-005-ssh-auth-failure": {"event": {"code": "113015", "outcome": "failure"}},
        "asa-006-vpn-session-login": {"event": {"code": "113039"}},
        "asa-007-nat-translation": {"event": {"code": "305011"}},
        "asa-008-ips-threat-drop": {"event": {"code": "430001", "action": "drop"}},
        "asa-009-high-risk-rdp-port": {"event": {"code": "302013"}, "destination": {"port": 3389}},
        "asa-010-high-risk-smb-port": {"event": {"code": "302013"}, "destination": {"port": 445}},
        "asa-011-admin-config-change": {"event": {"code": "111008"}},
        "asa-012-port-scan-detected": {"event": {"code": "733100"}},
        "asa-013-dns-udp-53-external": {
            "network": {"transport": "udp"},
            "destination": {"port": 53, "ip": "198.51.100.53"},
        },
        "asa-014-rfc1918-to-external-ssh": {
            "source": {"ip": "192.168.10.25"},
            "destination": {"port": 22},
        },
        "asa-015-fortinet-transfer-deny": {"event": {"module": "fortinet", "action": "deny"}},
    }

    benign_doc: dict[str, Any] = {"event": {"code": "999999", "module": "other"}}

    for idx, rule in enumerate(rules):
        rid = str(rule["id"])
        assert rid in trigger_docs, f"Missing trigger doc for {rid}"
        eid = sha256_hex(f"sigma-ctrl-{idx}-{rid}".encode())
        trig = trigger_docs[rid]

        # 1. Lost-alert control: expected fires rule, actual is benign -> lost_alerts >= 1
        lost_res = rsigma.evaluate(
            rules_path=rules_path,
            expected_events=[(eid, trig)],
            actual_events=[(eid, benign_doc)],
        )
        assert lost_res.lost_alerts >= 1, f"Lost-alert control missed for {rid}"
        assert any(
            v["rule_id"] == rid and v["expected_alert"] is True and v["actual_alert"] is False
            for v in lost_res.per_event_verdicts
        )

        # 2. Added-alert control: expected is benign, actual fires rule -> added_alerts >= 1
        added_res = rsigma.evaluate(
            rules_path=rules_path,
            expected_events=[(eid, benign_doc)],
            actual_events=[(eid, trig)],
        )
        assert added_res.added_alerts >= 1, f"Added-alert control missed for {rid}"
        assert any(
            v["rule_id"] == rid and v["expected_alert"] is False and v["actual_alert"] is True
            for v in added_res.per_event_verdicts
        )
